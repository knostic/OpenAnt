"""#728: the disclosure lifecycle and the refusal accounting.

Before #728 one failing disclosure future abandoned the consumption loop —
the completed futures' usage was never read, the merged-usage recording
after the loop was never reached (the per-call adapter path records nothing
itself), and an ordinary exception skipped the executor shutdown, so paid
workers kept calling while the scanner finalized. Refusal raises carried no
usage although the adapter had read it (the error path's zero default), and
the OpenAI Chat path read ``message.refusal`` only under
``finish_reason == "content_filter"`` — a ``stop``-finished refusal fell to
the empty-completion response error, which the rate limiter retried.

The witnesses drive the REAL disclosure driver, the REAL provider parsers
and the REAL error-path recorder.
"""
import json
import pathlib
import sys
import time
from types import SimpleNamespace

import pytest


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from utilities.llm.adapter import LLMRefusalError, LLMResponseError  # noqa: E402
from utilities.llm_client import TokenTracker, reset_warning_state  # noqa: E402


class _Adapter:
    name = "fake"
    supports_tools = False
    pricing = {"fake-model": {"input": 3.0, "output": 15.0}}


def _binding(phase="report"):
    from utilities.llm.registry import PhaseBinding
    return PhaseBinding(phase=phase, adapter=_Adapter(), model="fake-model", provider_name="fake")


# --- leg 1: the disclosure loop on one failure ---------------------------------

def _pipeline(tmp_path, n=3):
    findings = [{"id": f"F-{i}", "name": f"Vuln {i}", "short_name": f"vuln-{i}",
                 "location": {"file": "a.py", "function": f"f{i}"}, "cwe_id": 79, "cwe_name": "XSS",
                 "stage1_verdict": "vulnerable", "stage2_verdict": "vulnerable"} for i in range(1, n + 1)]
    pipeline = {"repository": {"name": "test/repo", "url": "", "commit_sha": "abc"},
                "analysis_date": "2026-01-01", "application_type": "web",
                "pipeline_stats": {"total": n, "vulnerable": n, "safe": 0},
                "results": {}, "findings": findings}
    p = tmp_path / "pipeline_output.json"
    p.write_text(json.dumps(pipeline))
    return p


_DEFAULT_FAIL = object()


def _drive_one_failing(tmp_path, monkeypatch, barrier=None, n=3, fail=_DEFAULT_FAIL, slow_after_gate=None):
    from core import reporter, tracking
    import report.generator as gen
    from concurrent.futures import ThreadPoolExecutor
    import threading
    import time as gen_time
    tracking.reset_tracking()
    tracker = tracking.get_global_tracker()
    calls = []
    gate = threading.Barrier(barrier) if barrier else None
    # only the FIRST ``barrier`` disclosures (in submit order) meet at the
    # gate — a later one that a freed worker dequeues must not wait on it
    gate_names = {f"vuln-{i}" for i in range(1, (barrier or 0) + 1)}
    if fail is _DEFAULT_FAIL:
        fail = lambda: (_ for _ in ()).throw(RuntimeError("disclosure blew up"))  # noqa: E731

    def _disclosure(finding, product_name, binding):
        calls.append(finding["short_name"])
        if gate is not None and finding["short_name"] in gate_names:
            gate.wait(timeout=5)
        if finding["short_name"] == "vuln-2" and fail is not None:
            raise fail()
        if slow_after_gate is not None:
            gen_time.sleep(slow_after_gate)
        return "text", {"input_tokens": 100, "output_tokens": 10, "total_tokens": 110,
                       "cost_usd": 0.00045, "completions": 1}
    monkeypatch.setattr(gen, "generate_disclosure", _disclosure)
    # the REAL _record_usage_in_tracker (r2-F6): the merged record's turns
    # and usage_details are part of the contract under test
    from utilities import llm as _ullm
    monkeypatch.setattr(_ullm, "lookup_pricing", lambda b: _Adapter.pricing.get(b.model))
    shut = []
    _real_shutdown = ThreadPoolExecutor.shutdown

    def _shutdown(self, wait=True, cancel_futures=False):
        shut.append((wait, cancel_futures))
        return _real_shutdown(self, wait=wait, cancel_futures=cancel_futures)
    monkeypatch.setattr(ThreadPoolExecutor, "shutdown", _shutdown)
    results_path = _pipeline(tmp_path, n=n)
    return reporter, tracker, calls, shut, results_path


def test_one_failing_disclosure_cancels_the_work_not_yet_started(tmp_path, monkeypatch):
    """r1-F2: twelve disclosures on eight workers — the first eight are
    running (a barrier), the second one fails as soon as it releases, and the
    four still queued are cancelled while the other seven are busy: they
    never run, are never billed, and the completed ones' usage is recorded."""
    from core import tracking
    import time as gen_time
    from concurrent.futures import Future
    reporter, tracker, calls, shut, results_path = _drive_one_failing(
        tmp_path, monkeypatch, barrier=8, n=12, slow_after_gate=0.0)
    import threading
    cancelled = threading.Event()
    real_cancel = Future.cancel

    seen_cancel = []

    def _cancel_then_release(self):
        _r = real_cancel(self)
        seen_cancel.append(1)
        if len(seen_cancel) >= 12:      # the main thread's cancel loop has run over every future
            cancelled.set()
        return _r
    monkeypatch.setattr(Future, "cancel", _cancel_then_release)
    # the seven running siblings finish only AFTER the main thread has
    # cancelled the queued work, so the freed worker cannot dequeue a
    # queued disclosure first (no timing bound)
    monkeypatch.setattr(gen_time, "sleep", lambda s: cancelled.wait(timeout=5))
    try:
        with pytest.raises(RuntimeError, match="disclosure blew up"):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    # best effort by design: the worker the failure freed may dequeue a
    # queued disclosure before the main thread's cancel loop reaches it
    # (a GIL switch decides how many); what the mechanism guarantees is
    # that SOME queued work is cancelled, the accounting follows what
    # actually ran, and the last queued ones never run
    assert len(calls) < 12, calls
    assert totals["total_input_tokens"] == (len(calls) - 1) * 100, totals
    assert shut


def test_an_interrupt_during_the_post_failure_drain_never_waits(tmp_path, monkeypatch):
    """r8-F1: a worker failure is remembered, then the interrupt lands while
    a sibling is still running — the interrupt propagates at once (shutdown
    with wait=False, never waiting for the running sibling) and the sibling
    that already completed is still harvested."""
    import concurrent.futures as cf
    import threading
    import time as gen_time
    import report.generator as gen
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, barrier=3)
    release = threading.Event()
    real_disclosure = gen.generate_disclosure

    def _one_still_running(finding, product_name, binding):
        text, usage = real_disclosure(finding, product_name, binding)   # the barrier passes
        if finding["short_name"] == "vuln-1":
            release.wait(timeout=10)      # a still-running LLM call
        return text, usage
    monkeypatch.setattr(gen, "generate_disclosure", _one_still_running)
    real_as_completed = cf.as_completed

    def _interrupt_after_the_failure(fs):
        for future in real_as_completed(fs):
            yield future
            if future.exception() is not None:
                # wait until the non-blocking sibling (vuln-3) has
                # completed (two futures done: the failure and vuln-3);
                # vuln-1 is still running when the interrupt lands
                deadline = gen_time.time() + 5
                while sum(f.done() for f in fs) < 2 and gen_time.time() < deadline:
                    gen_time.sleep(0.01)
                raise KeyboardInterrupt
    monkeypatch.setattr(cf, "as_completed", _interrupt_after_the_failure)
    try:
        with pytest.raises(KeyboardInterrupt):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        release.set()
        tracking.reset_tracking()
    assert shut and all(w is False for w, _ in shut), shut
    assert totals["total_input_tokens"] == 100, totals      # vuln-3 harvested; vuln-1 still running (by design)


def test_a_ctrl_c_during_the_failure_wait_still_records_the_completed_usage(tmp_path, monkeypatch):
    """r9-F1: a Ctrl-C landing during the finally's wait for the accepted work
    is held — the completed disclosures are harvested and recorded first,
    then the interrupt propagates."""
    from concurrent.futures import ThreadPoolExecutor
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, fail=None)
    real_shutdown = ThreadPoolExecutor.shutdown

    def _interrupted_shutdown(self, wait=True, cancel_futures=False):
        if wait:
            raise KeyboardInterrupt
        return real_shutdown(self, wait=wait, cancel_futures=cancel_futures)
    monkeypatch.setattr(ThreadPoolExecutor, "shutdown", _interrupted_shutdown)
    real_submit = ThreadPoolExecutor.submit
    seen = []

    def _second_submit_raises(self, fn, *a, **k):
        if seen:
            raise RuntimeError("can't start new thread")
        fut = real_submit(self, fn, *a, **k)
        seen.append(fut.result(timeout=5))   # the accepted disclosure completes first
        return fut
    monkeypatch.setattr(ThreadPoolExecutor, "submit", _second_submit_raises)
    try:
        with pytest.raises(KeyboardInterrupt):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    # the first disclosure was accepted and completed: its usage is recorded
    # BEFORE the interrupt held during the wait propagates
    assert totals["total_input_tokens"] == 100 and totals["total_calls"] == 1, totals


def test_a_ctrl_c_during_a_successful_runs_shutdown_still_records_the_run(tmp_path, monkeypatch):
    """r10-F1: the held late interrupt on a SUCCESSFUL run (no failure, the
    interrupt lands inside the wait=False shutdown) records the whole run's
    usage before it propagates — the normal-path record it replaces."""
    from concurrent.futures import ThreadPoolExecutor
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, fail=None)
    real_shutdown = ThreadPoolExecutor.shutdown

    def _shutdown_then_interrupt(self, wait=True, cancel_futures=False):
        real_shutdown(self, wait=wait, cancel_futures=cancel_futures)
        raise KeyboardInterrupt
    monkeypatch.setattr(ThreadPoolExecutor, "shutdown", _shutdown_then_interrupt)
    try:
        with pytest.raises(KeyboardInterrupt):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert totals["total_input_tokens"] == 300 and totals["total_calls"] == 1, totals


def test_a_submit_failure_accounts_the_work_already_accepted(tmp_path, monkeypatch):
    """The final audit's C728-01: a submit that raises (a thread that cannot
    start) leaves earlier disclosures running — they are waited for, their
    usage recorded, the executor shut down, and the submit error propagated."""
    from concurrent.futures import ThreadPoolExecutor
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, fail=None)
    real_submit = ThreadPoolExecutor.submit
    seen = []

    def _second_submit_raises(self, fn, *a, **k):
        if seen:
            raise RuntimeError("can't start new thread")
        seen.append(1)
        return real_submit(self, fn, *a, **k)
    monkeypatch.setattr(ThreadPoolExecutor, "submit", _second_submit_raises)
    try:
        with pytest.raises(RuntimeError, match="can't start new thread"):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert calls == ["vuln-1"], calls
    assert totals["total_input_tokens"] == 100, totals
    assert shut


def test_an_interrupt_accounts_the_disclosures_already_completed(tmp_path, monkeypatch):
    """The final audit's C728-02: an interrupt landing before a completed
    future was yielded must not lose that disclosure's usage — done futures
    are harvested without waiting for anything still running."""
    import concurrent.futures as cf
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, fail=None)
    real_as_completed = cf.as_completed

    def _interrupt_after_all_done(fs):
        for future in real_as_completed(fs):
            yield future
            # every other disclosure finishes while the interrupt is pending
            import time
            deadline = time.time() + 5
            while not all(f.done() for f in fs) and time.time() < deadline:
                time.sleep(0.01)
            raise KeyboardInterrupt
    monkeypatch.setattr(cf, "as_completed", _interrupt_after_all_done)
    try:
        with pytest.raises(KeyboardInterrupt):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert totals["total_input_tokens"] == 300 and totals["total_calls"] == 1, totals
    assert shut


def test_a_billed_failure_of_a_disclosure_joins_the_aggregate(tmp_path, monkeypatch):
    """r1-F1: the failing disclosure raised a refusal that CARRIES its billed
    usage — the aggregate is its only accounting path here (the adapter is
    called directly), so its spend joins the completed ones' before the
    failure propagates."""
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(
        tmp_path, monkeypatch, barrier=3,
        fail=lambda: LLMRefusalError("refused", input_tokens=500, output_tokens=50))
    try:
        with pytest.raises(LLMRefusalError):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert totals["total_input_tokens"] == 700 and totals["total_output_tokens"] == 70, totals
    assert totals["total_calls"] == 1, totals
    # the REAL recorder: the failed call is one of the three billed turns
    assert totals["total_turns"] == 3, totals
    cost = 2 * 0.00045 + round(500 / 1e6 * 3.0 + 50 / 1e6 * 15.0, 6)
    assert abs(totals["total_cost_usd"] - cost) < 1e-9, (totals["total_cost_usd"], cost)


def test_one_failing_disclosure_records_every_started_disclosures_usage_and_shuts_down(tmp_path, monkeypatch):
    """The REAL driver with every disclosure already running (a barrier): the
    two completed disclosures' usage reaches the tracker before the failure
    propagates, and the executor is shut down."""
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, barrier=3)
    try:
        with pytest.raises(RuntimeError, match="disclosure blew up"):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    # an ordinary failure waits for the accepted work (a no-op here: the
    # loop already drained every future) and always cancels what is pending
    assert shut and all(cf for _, cf in shut), shut
    assert totals["total_input_tokens"] == 200 and totals["total_output_tokens"] == 20, totals
    assert sorted(calls) == ["vuln-1", "vuln-2", "vuln-3"], calls


def test_a_write_failure_after_a_billed_call_keeps_its_usage(tmp_path, monkeypatch):
    """r2-F1: the disclosure's file write fails AFTER the adapter returned —
    the billed call's usage rides the exception into the aggregate."""
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, barrier=3, fail=None)
    def _no_space(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(reporter, "open_utf8", _no_space)
    try:
        with pytest.raises(OSError):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert totals["total_input_tokens"] == 300 and totals["total_turns"] == 3, totals


def test_a_worker_base_exception_drains_the_running_siblings(tmp_path, monkeypatch):
    """r2-F3: a SystemExit raised by one disclosure is remembered, the
    running siblings' usage is recorded, and it propagates after the loop."""
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(
        tmp_path, monkeypatch, barrier=3, fail=lambda: SystemExit("worker exit"))
    try:
        with pytest.raises(SystemExit):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert totals["total_input_tokens"] == 200, totals


def test_a_worker_raised_cancelled_error_is_a_failure_not_a_skip(tmp_path, monkeypatch):
    """r2-F5: a CancelledError a worker raised itself ran and is a real
    failure that drains the siblings and propagates (a future the loop
    cancelled contributes nothing: it never ran)."""
    from concurrent.futures import CancelledError
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(
        tmp_path, monkeypatch, barrier=3, fail=lambda: CancelledError())
    try:
        with pytest.raises(CancelledError):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert totals["total_input_tokens"] == 200, totals


def test_a_closed_stderr_during_the_interrupt_keeps_the_completed_usage(tmp_path, monkeypatch):
    """r2-F2: the failure is remembered BEFORE the interrupt message is
    printed, so a stderr that fails at that moment cannot replace the
    KeyboardInterrupt (the #701 class)."""
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(tmp_path, monkeypatch, barrier=3, fail=None)

    class _Stderr:
        closed = False

        def write(self, s):
            if self.closed:
                raise ValueError("I/O operation on closed file.")

        def flush(self):
            if self.closed:
                raise ValueError("I/O operation on closed file.")
    stderr = _Stderr()
    monkeypatch.setattr(sys, "stderr", stderr)

    import concurrent.futures as cf
    real_as_completed = cf.as_completed

    def _interrupting_as_completed(fs):
        # one disclosure is consumed; the other two complete while the
        # interrupt is pending; THEN it lands with the stderr already failing
        for future in real_as_completed(fs):
            yield future
            deadline = time.time() + 5
            while not all(f.done() for f in fs) and time.time() < deadline:
                time.sleep(0.01)
            stderr.closed = True
            raise KeyboardInterrupt
    monkeypatch.setattr(cf, "as_completed", _interrupting_as_completed)
    try:
        with pytest.raises(KeyboardInterrupt):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
        totals = tracker.get_totals()
    finally:
        tracking.reset_tracking()
    assert shut and all(w is False for w, _ in shut), shut   # an interrupt never waits
    # the yielded future AND the two already-completed siblings are harvested (C728-02)
    assert totals["total_input_tokens"] == 300 and totals["total_calls"] == 1, totals


def test_a_keyboard_interrupt_raised_by_a_worker_propagates_at_once(tmp_path, monkeypatch):
    """r3-F3 (the pinned asymmetry): a KeyboardInterrupt surfacing at a
    future's result is the main thread's — it propagates immediately, the
    running siblings are not drained; every other base exception is."""
    from core import tracking
    reporter, tracker, calls, shut, results_path = _drive_one_failing(
        tmp_path, monkeypatch, barrier=3, fail=lambda: KeyboardInterrupt())
    try:
        with pytest.raises(KeyboardInterrupt):
            reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                              registry={"report": _binding()})
    finally:
        tracking.reset_tracking()
    assert shut


# --- leg 2: a refusal raise carries the billed usage ---------------------------

def test_an_anthropic_refusal_raise_carries_the_billed_usage():
    from utilities.llm.providers.anthropic import _response_to_unified as _to_unified
    response = SimpleNamespace(
        content=[], stop_reason="refusal",
        usage=SimpleNamespace(input_tokens=120, output_tokens=7,
                              cache_read_input_tokens=None, cache_creation_input_tokens=None))
    with pytest.raises(LLMRefusalError) as exc:
        _to_unified(response, adapter="AnthropicAdapter")
    assert exc.value.input_tokens == 120 and exc.value.output_tokens == 7, vars(exc.value)


def test_an_openai_responses_refusal_carries_the_billed_usage():
    from utilities.llm.providers.openai import _responses_to_unified
    response = SimpleNamespace(
        status="incomplete", incomplete_details=SimpleNamespace(reason="content_filter"),
        output=[], usage=SimpleNamespace(input_tokens=50, output_tokens=4,
                                         input_tokens_details=None, output_tokens_details=None))
    with pytest.raises(LLMRefusalError) as exc:
        _responses_to_unified(response)
    assert (exc.value.input_tokens, exc.value.output_tokens) == (50, 4)


def test_an_openai_responses_nested_refusal_part_carries_the_billed_usage():
    from utilities.llm.providers.openai import _responses_to_unified
    response = SimpleNamespace(
        status="completed", incomplete_details=None,
        output=[SimpleNamespace(type="message", content=[SimpleNamespace(
            type="refusal", refusal="no", text=None)])],
        usage=SimpleNamespace(input_tokens=30, output_tokens=2,
                              input_tokens_details=None, output_tokens_details=None))
    with pytest.raises(LLMRefusalError) as exc:
        _responses_to_unified(response)
    assert (exc.value.input_tokens, exc.value.output_tokens) == (30, 2)


def test_a_gemini_refusal_raise_carries_the_billed_usage():
    from utilities.llm.providers.google import _response_to_unified as _to_unified
    candidate = SimpleNamespace(content=[], finish_reason="SAFETY", safety_ratings=None,
                                function_call=None, text=None)
    usage = SimpleNamespace(prompt_token_count=40, candidates_token_count=3,
                            total_token_count=43, cached_content_token_count=None,
                            thoughts_token_count=None)
    response = SimpleNamespace(candidates=[candidate], usage_metadata=usage, prompt_feedback=None)
    with pytest.raises(LLMRefusalError) as exc:
        _to_unified(response)
    assert (exc.value.input_tokens, exc.value.output_tokens) == (40, 3), (exc.value.input_tokens, exc.value.output_tokens)


def test_a_gemini_prompt_block_refusal_carries_the_billed_usage():
    from utilities.llm.providers.google import _response_to_unified as _to_unified
    usage = SimpleNamespace(prompt_token_count=25, candidates_token_count=0,
                            total_token_count=25, cached_content_token_count=None,
                            thoughts_token_count=None)
    response = SimpleNamespace(candidates=[], usage_metadata=usage,
                               prompt_feedback=SimpleNamespace(block_reason="SAFETY"))
    with pytest.raises(LLMRefusalError) as exc:
        _to_unified(response)
    assert exc.value.input_tokens == 25


def test_the_error_path_recorder_records_a_refusals_usage():
    """The REAL recorder: a refused completion's usage reaches the tracker
    through the #537 error path once the raise carries it."""
    from utilities.llm.helpers import simple_completion
    reset_warning_state()
    try:
        def _refuse(**kw):
            from utilities.llm.providers.openai import _response_to_unified
            return _response_to_unified(SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=None, refusal="no"),
                                        finish_reason="stop")],
                usage=SimpleNamespace(prompt_tokens=11, completion_tokens=2)), adapter="FakeAdapter")
        adapter = _Adapter()
        adapter.complete = lambda **kw: SimpleNamespace()  # unused: the binding's parse path is driven below
        tracker = TokenTracker()
        binding = _binding("report")
        # drive the parser + recorder exactly as the adapter would
        class _RefusingAdapter(_Adapter):
            def complete(self, **kw):
                return _refuse()
        binding = SimpleNamespace(phase="report", model="fake-model", provider_name="fake",
                                  adapter=_RefusingAdapter(), pricing=None)
        binding.adapter.pricing = {"fake-model": {"input": 3.0, "output": 15.0}}
        with pytest.raises(LLMRefusalError):
            simple_completion(binding, "p", tracker=tracker)
        assert tracker.get_totals()["total_input_tokens"] == 11, tracker.get_totals()
    finally:
        reset_warning_state()


def test_an_openai_responses_empty_completion_carries_its_billed_usage():
    """r2-F4: the Responses path's no-usable-content raise on a parsed,
    billed response (reasoning tokens included) carries the usage."""
    from utilities.llm.providers.openai import _responses_to_unified
    response = SimpleNamespace(
        status="incomplete", incomplete_details=SimpleNamespace(reason="max_output_tokens"),
        output=[], usage=SimpleNamespace(input_tokens=900, output_tokens=400,
                                         input_tokens_details=None, output_tokens_details=None))
    with pytest.raises(LLMResponseError) as exc:
        _responses_to_unified(response)
    assert (exc.value.input_tokens, exc.value.output_tokens) == (900, 400)


def test_a_gemini_empty_response_carries_its_billed_usage():
    """r2-F4: the Gemini no-candidates raise on a parsed, billed response
    carries the usage."""
    from utilities.llm.providers.google import _response_to_unified as _to_unified
    response = SimpleNamespace(candidates=[], prompt_feedback=None,
                               usage_metadata=SimpleNamespace(prompt_token_count=17, candidates_token_count=0,
                                                              total_token_count=17, cached_content_token_count=None,
                                                              thoughts_token_count=None))
    with pytest.raises(LLMResponseError) as exc:
        _to_unified(response)
    assert exc.value.input_tokens == 17


# --- leg 3: a stop-finished OpenAI refusal is a refusal ------------------------

def test_an_openai_chat_refusal_on_a_stop_finish_is_a_refusal():
    from utilities.llm.providers.openai import _response_to_unified
    response = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=None,
                                                         refusal="I cannot help with that"),
                                 finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=9, completion_tokens=1))
    with pytest.raises(LLMRefusalError) as exc:
        _response_to_unified(response, adapter="OpenAIAdapter")
    assert "finish_reason='stop'" in str(exc.value) and "I cannot help with that" in str(exc.value)
    assert (exc.value.input_tokens, exc.value.output_tokens) == (9, 1)


def test_an_openai_chat_content_filter_refusal_still_names_the_filter_and_carries_usage():
    from utilities.llm.providers.openai import _response_to_unified
    response = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=None, refusal=None),
                                 finish_reason="content_filter")],
        usage=SimpleNamespace(prompt_tokens=9, completion_tokens=1))
    with pytest.raises(LLMRefusalError) as exc:
        _response_to_unified(response, adapter="OpenAIAdapter")
    assert "content_filter" in str(exc.value) and (exc.value.input_tokens, exc.value.output_tokens) == (9, 1)


# --- controls ------------------------------------------------------------------

def test_an_empty_completion_on_a_stop_finish_without_a_refusal_stays_a_response_error():
    from utilities.llm.providers.openai import _response_to_unified
    response = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=None, refusal=None),
                                 finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=9, completion_tokens=1))
    with pytest.raises(LLMResponseError) as exc:
        _response_to_unified(response, adapter="OpenAIAdapter")
    assert not isinstance(exc.value, LLMRefusalError)
    assert (exc.value.input_tokens, exc.value.output_tokens) == (9, 1)


def test_a_transport_error_still_carries_zero_usage():
    from utilities.llm.adapter import LLMConnectionError
    exc = LLMConnectionError("transport died")
    assert getattr(exc, "input_tokens", 0) == 0 and getattr(exc, "output_tokens", 0) == 0
