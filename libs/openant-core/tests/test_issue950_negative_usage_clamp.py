"""#950: a negative provider token count on a failed disclosure call no longer
zeroes the merged usage.

Before: ``LLMResponseError.__init__`` kept a negative ``input_tokens`` as the
provider sent it; the disclosure loop's two gates extract it into the merged
usage, and a net-negative merged total made ``_record_usage_in_tracker`` skip the
whole record - the siblings' legitimate spend included. The #727 clamp existed only
on the persisted-history reader.
"""
import json
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import report.generator as gen  # noqa: E402
from core import reporter, tracking  # noqa: E402
from utilities.llm.adapter import LLMResponseError  # noqa: E402
from utilities.llm.registry import PhaseBinding  # noqa: E402


class _Adapter:
    name = "fake"
    supports_tools = False
    pricing = {"fake-model": {"input": 3.0, "output": 15.0}}


def _pipeline(tmp_path, names):
    findings = [{"id": f"F-{i}", "name": f"Vuln {i}", "short_name": n,
                 "location": {"file": "a.py", "function": f"f{i}"}, "cwe_id": 79, "cwe_name": "XSS",
                 "stage1_verdict": "vulnerable", "stage2_verdict": "vulnerable"}
                for i, n in enumerate(names, 1)]
    pipeline = {"repository": {"name": "test/repo", "url": "", "commit_sha": "abc"},
                "analysis_date": "2026-01-01", "application_type": "web",
                "pipeline_stats": {"total": len(findings), "vulnerable": len(findings), "safe": 0},
                "results": {}, "findings": findings}
    p = tmp_path / "pipeline_output.json"
    p.write_text(json.dumps(pipeline))
    return p


def _run(tmp_path, monkeypatch, generator):
    tracking.reset_tracking()
    monkeypatch.setattr(gen, "generate_disclosure", generator)
    from utilities import llm as _ullm
    monkeypatch.setattr(_ullm, "lookup_pricing", lambda b: _Adapter.pricing.get(b.model))
    binding = PhaseBinding(phase="report", adapter=_Adapter(), model="fake-model", provider_name="fake")
    results_path = _pipeline(tmp_path, ["vuln-1", "vuln-2"])
    out = tmp_path / "disclosures"
    reporter.generate_disclosure_docs(str(results_path), str(out), registry={"report": binding})


def test_the_error_clamps_negative_counts_and_keeps_positive_ones():
    err = LLMResponseError("x", input_tokens=-50, output_tokens=20)
    assert (err.input_tokens, err.output_tokens) == (0, 20)
    ok = LLMResponseError("y", input_tokens=7, output_tokens=3)
    assert (ok.input_tokens, ok.output_tokens) == (7, 3)
    none = LLMResponseError("z")
    assert (none.input_tokens, none.output_tokens) == (0, 0)


def test_a_negative_count_on_a_failed_call_does_not_drop_the_siblings_spend(tmp_path, monkeypatch):
    """The #728 lifecycle with one billed failure carrying input -250 / output 20
    beside a sibling's 100 / 10: at the base the merged total is negative and the
    whole record is skipped; the clamp keeps the sibling's spend."""
    def _generator(finding, _product, _binding):
        if finding["short_name"] == "vuln-2":
            raise LLMResponseError("refused", input_tokens=-250, output_tokens=20)
        return "text", {"input_tokens": 100, "output_tokens": 10, "total_tokens": 110,
                        "cost_usd": 0.00045, "completions": 1}

    import pytest
    with pytest.raises(LLMResponseError):
        _run(tmp_path, monkeypatch, _generator)
    recorded = [c for c in tracking.get_global_tracker().calls]
    assert sum(c["input_tokens"] for c in recorded) == 100, recorded  # the sibling's spend survives


def test_an_ordinary_failure_keeps_its_own_usage(tmp_path, monkeypatch):
    """The control: a failed call with ordinary positive counts is recorded
    with its siblings as before."""
    def _generator(finding, _product, _binding):
        if finding["short_name"] == "vuln-2":
            raise LLMResponseError("refused", input_tokens=30, output_tokens=5)
        return "text", {"input_tokens": 100, "output_tokens": 10, "total_tokens": 110,
                        "cost_usd": 0.00045, "completions": 1}

    import pytest
    with pytest.raises(LLMResponseError):
        _run(tmp_path, monkeypatch, _generator)
    recorded = [c for c in tracking.get_global_tracker().calls]
    assert sum(c["input_tokens"] for c in recorded) == 130, recorded


def test_a_negative_count_on_a_successful_call_does_not_drop_the_siblings_spend(tmp_path, monkeypatch):
    """The r1 catch: the same merge receives a provider-reported negative on a
    SUCCESSFUL call; the builder (_extract_usage, the one both paths use) clamps
    it, so the siblings' spend survives. Drives the REAL generate_disclosure
    through an adapter that reports the negative on its second call."""
    from utilities.llm import CompletionResult, TextBlock

    class _NegAdapter(_Adapter):
        supports_tools = False

        def __init__(self):
            self.turn = 0

        def complete(self, **kwargs):
            self.turn += 1
            if self.turn == 2:
                return CompletionResult(content=(TextBlock("d"),), input_tokens=-250, output_tokens=20, stop_reason="end_turn")
            return CompletionResult(content=(TextBlock("d"),), input_tokens=100, output_tokens=10, stop_reason="end_turn")

    tracking.reset_tracking()
    from utilities import llm as _ullm
    monkeypatch.setattr(_ullm, "lookup_pricing", lambda b: _Adapter.pricing.get(b.model))
    binding = PhaseBinding(phase="report", adapter=_NegAdapter(), model="fake-model", provider_name="fake")
    results_path = _pipeline(tmp_path, ["vuln-1", "vuln-2"])
    reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"), registry={"report": binding})
    recorded = [c for c in tracking.get_global_tracker().calls]
    assert sum(c["input_tokens"] for c in recorded) == 100, recorded


# ---------------------------------------------------------------------------
# PR#971 review F1: the clamp must be LOUD. At the base a negative count made
# the record read ``cost_incomplete`` (price_usage's ``_billed_input < 0``
# branch — mislabeled as a cache kind, but set); the clamp alone runs BEFORE
# price_usage and so produced a complete-looking $0 record with no field,
# counter or stderr marker. A clamped count is the #605 accounting-error kind.
# ---------------------------------------------------------------------------
import io  # noqa: E402
import contextlib  # noqa: E402

import pytest  # noqa: E402

from core.tracking import cost_marker  # noqa: E402
from utilities import llm_client  # noqa: E402
from utilities.llm.adapter import LLMRefusalError  # noqa: E402

_P = {"input": 3.0, "output": 15.0, "cache_read": 0.1, "cache_write": 1.25}


def _totals():
    return llm_client.get_global_tracker().get_totals()


@pytest.mark.parametrize("counts", [(-250, 20), (-1, -1), (100, -10)],
                         ids=["neg-input", "unknown-sentinel", "neg-output"])
def test_a_clamped_count_marks_the_usage_dict_and_ticks_the_counter(counts):
    """The builder: a clamped record is never ``cost_incomplete``-absent. The
    kind is the existing #605/#699 one (``accounting_errors``, the
    incomplete_markers spelling), the module counter carries it to the step
    report / scan aggregate, and the human Cost: marker is non-empty."""
    tracking.reset_tracking()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        u = gen._extract_usage(counts[0], counts[1], "m", None, _P)
    assert (u["input_tokens"], u["output_tokens"]) == (max(0, counts[0]), max(0, counts[1]))
    assert u.get("cost_incomplete") is True, u
    assert u.get("accounting_errors") == 1, u
    assert "unpriced_models" not in u and "unpriced_cache_models" not in u, u  # not a pricing gap
    assert _totals().get("accounting_errors") == 1, _totals()
    assert _totals()["cost_incomplete"] is True  # the counter implies the flag (#699, round 2)
    assert cost_marker(u) != ""
    assert "negative token count" in err.getvalue(), err.getvalue()


def test_a_clean_count_leaves_no_mark_and_no_counter():
    """The control: positive / None counts keep the exact pre-#626 four-key
    shape (present-only), tick nothing and print nothing."""
    tracking.reset_tracking()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        u = gen._extract_usage(100, 10, "m", None, _P)
        z = gen._extract_usage(None, 0, "m", None, _P)
    assert set(u) == {"input_tokens", "output_tokens", "total_tokens", "cost_usd"}, u
    assert set(z) == {"input_tokens", "output_tokens", "total_tokens", "cost_usd"}, z
    assert "accounting_errors" not in _totals()
    assert err.getvalue() == ""


def test_the_error_constructor_ticks_the_counter_when_it_clamps():
    """The constructor site is load-bearing on its own: the reporter's
    billed-failure gate reads the attributes AFTER the clamp, so a -250/0 raise
    reads 0/0 there and is never extracted — the mark must be made here."""
    tracking.reset_tracking()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        e = LLMResponseError("refused", input_tokens=-250, output_tokens=0)
    assert (e.input_tokens, e.output_tokens) == (0, 0)
    assert not (e.input_tokens or e.output_tokens or e.usage_details)  # the gate skips it
    assert _totals().get("accounting_errors") == 1, _totals()
    assert "LLMResponseError" in err.getvalue() and "input=-250" in err.getvalue(), err.getvalue()
    # the subclass names itself; a clean construction ticks nothing
    with contextlib.redirect_stderr(err):
        LLMRefusalError("blocked", input_tokens=5, output_tokens=-1)
        LLMResponseError("plain", input_tokens=7, output_tokens=3)
        LLMResponseError("none")
    assert _totals().get("accounting_errors") == 2, _totals()
    assert "LLMRefusalError" in err.getvalue()


def test_the_merge_sums_the_kind_and_hardens_the_flag():
    tracking.reset_tracking()
    clean = {"input_tokens": 100, "output_tokens": 10, "total_tokens": 110, "cost_usd": 0.00045}
    marked = {"input_tokens": 0, "output_tokens": 20, "total_tokens": 20, "cost_usd": 0.0003,
              "accounting_errors": 1}  # ids-without-flag: the flag hardens, as for the other two kinds
    m = gen._merge_usage([clean, marked, dict(marked)])
    assert m.get("accounting_errors") == 2 and m.get("cost_incomplete") is True, m
    assert "unpriced_models" not in m and "unpriced_cache_models" not in m
    c = gen._merge_usage([clean, dict(clean)])
    assert "accounting_errors" not in c and "cost_incomplete" not in c, c


def test_the_lifecycle_surfaces_the_mark_on_the_result_and_the_totals(tmp_path, monkeypatch):
    """The r1 witness end to end: a successful call reporting -250/20 beside
    a 100/10 sibling. The siblings' spend survives (the #950 fix) AND the
    report's usage reads incomplete, the tracker totals carry the kind, and
    the stderr Cost: line carries the marker — never a complete-looking record."""
    from utilities.llm import CompletionResult, TextBlock

    class _NegAdapter(_Adapter):
        def __init__(self):
            self.turn = 0

        def complete(self, **kwargs):
            self.turn += 1
            if self.turn == 2:
                return CompletionResult(content=(TextBlock("d"),), input_tokens=-250, output_tokens=20, stop_reason="end_turn")
            return CompletionResult(content=(TextBlock("d"),), input_tokens=100, output_tokens=10, stop_reason="end_turn")

    tracking.reset_tracking()
    from utilities import llm as _ullm
    monkeypatch.setattr(_ullm, "lookup_pricing", lambda b: _Adapter.pricing.get(b.model))
    binding = PhaseBinding(phase="report", adapter=_NegAdapter(), model="fake-model", provider_name="fake")
    results_path = _pipeline(tmp_path, ["vuln-1", "vuln-2"])
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        result = reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                                   registry={"report": binding})
    recorded = tracking.get_global_tracker().calls
    assert sum(c["input_tokens"] for c in recorded) == 100, recorded
    assert result.usage.cost_incomplete is True, result.usage
    assert result.usage.unpriced_models == [] and result.usage.unpriced_cache_models == []
    assert _totals().get("accounting_errors") == 1, _totals()
    cost_line = [ln for ln in err.getvalue().splitlines() if ln.strip().startswith("Cost:")]
    assert cost_line and "incomplete" in cost_line[0], err.getvalue()


def test_the_failed_call_lifecycle_ticks_the_counter_too(tmp_path, monkeypatch):
    """The #950 shape itself (a billed failure carrying -250/20): the
    siblings' spend survives AND the run carries the accounting-error kind."""
    def _generator(finding, _product, _binding):
        if finding["short_name"] == "vuln-2":
            raise LLMResponseError("refused", input_tokens=-250, output_tokens=20)
        return "text", {"input_tokens": 100, "output_tokens": 10, "total_tokens": 110,
                        "cost_usd": 0.00045, "completions": 1}

    with pytest.raises(LLMResponseError):
        _run(tmp_path, monkeypatch, _generator)
    recorded = tracking.get_global_tracker().calls
    assert sum(c["input_tokens"] for c in recorded) == 100, recorded
    assert _totals().get("accounting_errors") == 1, _totals()


# ---------------------------------------------------------------------------
# PR#971 round 2: the mark must reach the GLOBAL surfaces too. ``get_totals``
# derived ``cost_incomplete`` from the two PRICING kinds alone and appended the
# #605 counter as a separate key, so one scan gave two answers: the step
# report / ReportResult said incomplete while ``get_totals`` /
# ``tracking.get_usage()`` (the scan envelope, the step snapshot, run_traced's
# footnote → run_cve_batch's CSV column, the Go cost label) said complete.
# #699's invariant — "both markers, never one without the other" — holds at
# the source now: the counter implies the flag.
# ---------------------------------------------------------------------------

def test_the_counter_alone_derives_the_global_flag():
    """The unit, independent of the clamp: one #605 tick (a hand-off failure,
    not a negative count) flips the tracker's own flag on BOTH reconciliation
    dicts and on the UsageInfo every envelope reads — with no pricing gap
    claimed (the id lists stay empty)."""
    tracking.reset_tracking()
    llm_client.record_accounting_error()
    totals = _totals()
    assert totals.get("accounting_errors") == 1, totals
    assert totals["cost_incomplete"] is True, totals
    assert totals["unpriced_models"] == [] and "unpriced_cache_models" not in totals
    summary = llm_client.get_global_tracker().get_summary()
    assert summary["cost_incomplete"] is True and summary.get("accounting_errors") == 1, summary
    info = tracking.get_usage()
    assert info.cost_incomplete is True and info.unpriced_models == [], info
    assert info.to_dict()["cost_incomplete"] is True
    assert cost_marker(info) != ""


def test_a_clean_tracker_keeps_the_false_flag_and_the_absent_key():
    """The control: the per-scan reset zeroes the counter, the flag reads
    False and the present-only key is absent — the clean-run shape is
    byte-identical on both dicts."""
    tracking.reset_tracking()
    totals = _totals()
    summary = llm_client.get_global_tracker().get_summary()
    assert totals["cost_incomplete"] is False and "accounting_errors" not in totals, totals
    assert summary["cost_incomplete"] is False and "accounting_errors" not in summary, summary
    assert tracking.get_usage().cost_incomplete is False


def test_the_lifecycle_gives_one_answer_on_every_surface(tmp_path, monkeypatch):
    """The cross-surface witness: the real generator with a -250/20 success
    inside ``step_context`` — the report result, the step report, the
    tracker totals, ``get_usage`` and the run_traced → run_cve_batch CSV
    chain all read incomplete (no surface reads a complete-looking record)."""
    from core.step_report import step_context
    from utilities.autopatcher.tools.run_cve_batch import parse_trace_summary
    from utilities.llm import CompletionResult, TextBlock

    class _NegAdapter(_Adapter):
        def __init__(self):
            self.turn = 0

        def complete(self, **kwargs):
            self.turn += 1
            if self.turn == 2:
                return CompletionResult(content=(TextBlock("d"),), input_tokens=-250, output_tokens=20, stop_reason="end_turn")
            return CompletionResult(content=(TextBlock("d"),), input_tokens=100, output_tokens=10, stop_reason="end_turn")

    tracking.reset_tracking()
    from utilities import llm as _ullm
    monkeypatch.setattr(_ullm, "lookup_pricing", lambda b: _Adapter.pricing.get(b.model))
    binding = PhaseBinding(phase="report", adapter=_NegAdapter(), model="fake-model", provider_name="fake")
    results_path = _pipeline(tmp_path, ["vuln-1", "vuln-2"])
    with contextlib.redirect_stderr(io.StringIO()), step_context("report", str(tmp_path)):
        result = reporter.generate_disclosure_docs(str(results_path), str(tmp_path / "disclosures"),
                                                   registry={"report": binding})
    step = json.loads((tmp_path / "report.report.json").read_text())["token_usage"]
    totals = _totals()
    info = tracking.get_usage()
    assert result.usage.cost_incomplete is True
    assert step.get("cost_incomplete") is True and step.get("accounting_error") is True, step
    assert totals["cost_incomplete"] is True and totals.get("accounting_errors") == 1, totals
    assert info.cost_incomplete is True and info.unpriced_models == [], info
    # the batch CSV chain: run_traced prints its footnote iff cost_marker(usage.to_dict())
    # is non-empty; run_cve_batch's parser turns that line into the column.
    assert cost_marker(info.to_dict()) != ""
    block = ("Trace Summary\nLLM calls      2\nTokens         130\nCost           $0.00\n"
             "Cost completeness: incomplete — 1 unpriced model(s); the Cost above is an under-count\n")
    assert parse_trace_summary(block)["cost_incomplete"] is True
