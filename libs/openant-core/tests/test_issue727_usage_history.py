"""#727: usage history survives resume and retry on both enhance modes and
on verify.

Before #727 the single-shot enhance producer wrote ``llm_context`` with no
usage field, so its checkpoint persisted no usage block (the writer's usage
block read the agentic-shaped sources only), and the single-shot resume path
restored the completed units' context without folding their historical spend
into the tracker — a resume dropped every restored unit's spend. A verify
retry overwrote the prior attempt's usage record in the checkpoint (the
writers built the row from the current result only), so the NEXT resume
orphaned the earlier attempt — the #609 class the agentic enhance fixed
with ``prior_spend``.

The witnesses drive the REAL producer, the REAL checkpoint writer, the REAL
single-shot resume path and the REAL verify batch writers over a real
``StepCheckpoint`` directory.
"""
import json
import math
import pathlib
import sys
from types import SimpleNamespace


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from utilities import context_enhancer  # noqa: E402
from utilities.finding_verifier import FindingVerifier  # noqa: E402
from utilities.llm_client import TokenTracker, get_global_tracker, reset_warning_state  # noqa: E402

_PRICING = {"fake-model": {"input": 3.0, "output": 15.0}}
_NEW_IN, _NEW_OUT = 120, 30
_NEW_COST = round(_NEW_IN / 1e6 * 3.0 + _NEW_OUT / 1e6 * 15.0, 6)   # 0.00081
_PRIOR_IN, _PRIOR_OUT = 50, 10
_PRIOR_COST = round(_PRIOR_IN / 1e6 * 3.0 + _PRIOR_OUT / 1e6 * 15.0, 6)   # 0.0003


def _cost_eq(a, b):
    return math.isclose(a, b, abs_tol=1e-9)


class _Adapter:
    name = "fake"
    supports_tools = False
    pricing = _PRICING


def _binding(supports_tools=False):
    from utilities.llm.registry import PhaseBinding
    adapter = _Adapter()
    adapter.supports_tools = supports_tools
    return PhaseBinding(phase="verify" if supports_tools else "enhance", adapter=adapter,
                        model="fake-model", provider_name="fake")


def _fake_simple_text(binding, prompt, *, max_tokens=4096, tracker=None, **kw):
    """One billed single-shot call that returns a well-formed analysis."""
    tracker.record_call(model="fake-model", input_tokens=_NEW_IN, output_tokens=_NEW_OUT, pricing=_PRICING["fake-model"])
    return json.dumps({"missing_dependencies": [], "additional_callers": [], "data_flow": {"inputs": []},
                       "imports": [], "reasoning": "r", "confidence": 0.9, "security_classification": "neutral"})


def _unit(uid):
    return {"id": uid, "unit_type": "function",
            "code": {"primary_origin": {"file_path": "a.py", "function_name": uid}, "primary_code": "def f(): ..."},
            "metadata": {"direct_calls": [], "direct_callers": []}}


def _read_row(cp_dir, uid):
    from core.checkpoint import id_keyed_checkpoint_map
    return json.loads(pathlib.Path(id_keyed_checkpoint_map(str(cp_dir))[uid]).read_text())


def _write_row(cp_dir, uid, ctx, unit=None):
    """A persisted single-shot row in the shape the fix's writer produces:
    the context (with the producer's own per-call usage inside it) and the
    writer's merged usage block at the row's top level — the block every
    resume reader folds."""
    row = {"id": uid, "context_key": "llm_context", "llm_context": ctx, "code": unit["code"] if unit else None}
    if unit is None:
        row.pop("code")
    if ctx.get("usage"):
        # the writer's row-level block: the three numbers and the #216 key
        # always present, the cache kind present-only
        row["usage"] = {**ctx["usage"], "unpriced_models": list(ctx["usage"].get("unpriced_models", []))}
    (pathlib.Path(cp_dir) / f"{uid}.json").write_text(json.dumps(row))


def _ctx_with_usage(usage, error=None):
    ctx = {"missing_dependencies": [], "additional_callers": [], "data_flow": {}, "imports": [],
           "reasoning": "r", "confidence": 0.9, "security_classification": "neutral"}
    if usage:
        ctx["usage"] = usage
    if error:
        ctx["error"] = error
    return ctx


# --- leg 1: the single-shot producer persists and the resume folds ----------

def test_single_shot_enhance_persists_the_units_own_usage(tmp_path, monkeypatch):
    """The REAL producer and the REAL writer: a billed single-shot call
    lands on the unit's llm_context and in its checkpoint's usage block."""
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    unit = _unit("u1")
    enh.enhance_unit(unit, {"u1": unit})
    ctx = unit["llm_context"]
    assert "usage" in ctx, ctx
    assert (ctx["usage"]["input_tokens"], ctx["usage"]["output_tokens"]) == (_NEW_IN, _NEW_OUT)
    assert _cost_eq(ctx["usage"]["cost_usd"], _NEW_COST)
    enh._save_unit_checkpoint(unit, str(tmp_path), context_key="llm_context")
    row = _read_row(tmp_path, "u1")
    assert "usage" in row, row
    assert (row["usage"]["input_tokens"], row["usage"]["output_tokens"]) == (_NEW_IN, _NEW_OUT)
    assert _cost_eq(row["usage"]["cost_usd"], _NEW_COST)
    assert row["usage"]["unpriced_models"] == []      # priced: no unpriced id
    assert "unpriced_cache_models" not in row["usage"]  # present-only kind


def test_single_shot_resume_folds_the_restored_usage_into_the_tracker(tmp_path, monkeypatch):
    """The REAL single-shot resume: two completed rows carrying their
    historical spend are restored, one unit is enhanced fresh — the
    tracker's totals carry restored + fresh, and the #281 phase baseline
    is refreshed after the injection."""
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 0.00045}))
    _write_row(cp_dir, "u2", _ctx_with_usage({"input_tokens": 200, "output_tokens": 20, "cost_usd": 0.0009}))
    # the #281 baseline refresh reads the scan-level tracker (tracking.get_usage),
    # so this witness runs on the global tracker exactly as a scan does
    from core import tracking
    from utilities.llm_client import get_global_tracker
    tracking.reset_tracking()
    try:
        enh = context_enhancer.ContextEnhancer(binding=_binding())
        tracker = get_global_tracker()
        baseline = {"usage": None}
        dataset = {"units": [_unit("u1"), _unit("u2"), _unit("u3")]}
        enh.enhance_dataset(dataset, workers=1, checkpoint_path=str(cp_dir), phase_baseline=baseline)
        totals = tracker.get_totals()
        assert totals["total_input_tokens"] == 300 + _NEW_IN, totals
        assert totals["total_output_tokens"] == 30 + _NEW_OUT, totals
        assert _cost_eq(totals["total_cost_usd"], 0.00135 + _NEW_COST), totals
        # the baseline the caller's delta reads is AFTER the injection (#281):
        # it holds the restored spend, so the "Enhance" delta is the fresh
        # unit's own spend alone (420 - 300)
        assert baseline["usage"] is not None
        assert baseline["usage"].total_input_tokens == 300
        assert totals["total_input_tokens"] - baseline["usage"].total_input_tokens == _NEW_IN
        # the fresh unit's row carries its own spend
        assert _read_row(cp_dir, "u3")["usage"]["input_tokens"] == _NEW_IN
    finally:
        tracking.reset_tracking()


def test_a_single_shot_retry_carries_the_prior_attempt(tmp_path, monkeypatch):
    """An errored single-shot row is re-attempted and its checkpoint
    overwritten — the new row carries the prior attempt's spend plus its
    own (the #609 rule on this path too)."""
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage(
        {"input_tokens": _PRIOR_IN, "output_tokens": _PRIOR_OUT, "cost_usd": _PRIOR_COST},
        error={"type": "parse_error", "message": "LLM response could not be parsed as JSON"}))
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    enh.enhance_dataset({"units": [_unit("u1")]}, workers=1, checkpoint_path=str(cp_dir))
    usage = _read_row(cp_dir, "u1").get("usage", {})
    assert usage.get("input_tokens") == _PRIOR_IN + _NEW_IN, usage
    assert usage.get("output_tokens") == _PRIOR_OUT + _NEW_OUT, usage
    assert _cost_eq(usage.get("cost_usd", 0.0), round(_PRIOR_COST + _NEW_COST, 6)), usage


# --- leg 2: a verify retry keeps the prior attempt's record -------------------

class _ScriptedVerifier(FindingVerifier):
    def verify_result(self, code, finding, attack_vector, reasoning, files_included=None):
        self.tracker.record_call(model="fake-model", input_tokens=30, output_tokens=5, pricing=_PRICING["fake-model"])
        from utilities.finding_verifier import VerificationResult
        return VerificationResult(agree=True, correct_finding=finding, explanation="ok", iterations=1, total_tokens=35)


def _seeded_verify_dir(tmp_path, with_error=True):
    from core.checkpoint import StepCheckpoint
    cp_dir = tmp_path / "verify_checkpoints"
    cp_dir.mkdir()
    row = {"id": "r1", "route_key": "r1", "finding": "vulnerable",
           "verification": {"agree": False, "incomplete": True},
           "usage": {"input_tokens": 100, "output_tokens": 20, "cost_usd": 0.0006}}
    if with_error:
        row["error"] = "LLMConnectionError: transport died"
    (cp_dir / "r1.json").write_text(json.dumps(row))
    cp = StepCheckpoint("Verify", str(tmp_path))
    cp.dir = str(cp_dir)
    return cp, cp_dir


_NEW_V_COST = round(30 / 1e6 * 3.0 + 5 / 1e6 * 15.0, 6)


def test_a_verify_retry_checkpoint_carries_both_attempts_usage(tmp_path):
    """The REAL sequential writer over a real StepCheckpoint: the retried
    row carries the prior attempt's usage plus the new attempt's."""
    reset_warning_state()
    cp, cp_dir = _seeded_verify_dir(tmp_path)
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=TokenTracker())
    assert isinstance(verifier, FindingVerifier)      # the REAL writer, not a stand-in
    results = [{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}]
    verifier.verify_batch(results, {"r1": "code"}, workers=1, checkpoint=cp)
    usage = json.loads((cp_dir / "r1.json").read_text())["usage"]
    assert usage["input_tokens"] == 130, usage
    assert usage["output_tokens"] == 25, usage
    assert _cost_eq(usage["cost_usd"], round(0.0006 + _NEW_V_COST, 6)), usage


def test_a_verify_retry_in_parallel_carries_both_attempts_usage(tmp_path):
    """The REAL parallel writer: the same merge on the as_completed path."""
    reset_warning_state()
    cp, cp_dir = _seeded_verify_dir(tmp_path)
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=TokenTracker())
    assert isinstance(verifier, FindingVerifier)      # the REAL writer, not a stand-in
    results = [{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}]
    verifier.verify_batch(results, {"r1": "code"}, workers=2, checkpoint=cp)
    usage = json.loads((cp_dir / "r1.json").read_text())["usage"]
    assert usage["input_tokens"] == 130, usage
    assert _cost_eq(usage["cost_usd"], round(0.0006 + _NEW_V_COST, 6)), usage


def test_a_single_shot_errored_row_survives_a_mode_switch(tmp_path, monkeypatch):
    """r1-F1: both modes share the checkpoint dir. A single-shot ERRORED row
    (its spend now persisted) that an AGENTIC resume re-attempts is seeded
    like any other errored row — the third run still folds the first
    attempt's spend once."""
    reset_warning_state()
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    # run 1's row as the single-shot writer leaves it: errored, its billed
    # attempt's spend persisted (written by hand - the producer and the
    # writer are pinned by the witnesses above)
    _write_row(cp_dir, "u1", _ctx_with_usage(
        {"input_tokens": _PRIOR_IN, "output_tokens": _PRIOR_OUT, "cost_usd": _PRIOR_COST},
        error={"type": "parse_error", "message": "LLM response could not be parsed as JSON"}))

    def _agent(unit, index, binding, tracker, verbose):
        tracker.record_call(model="fake-model", input_tokens=100, output_tokens=20, pricing=_PRICING["fake-model"])
        unit["agent_context"] = {
            "agent_metadata": {"input_tokens": 100, "output_tokens": 20,
                               "cost_usd": round(100 / 1e6 * 3.0 + 20 / 1e6 * 15.0, 6)},
            "security_classification": "neutral"}
    real = context_enhancer.enhance_unit_with_agent
    monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", _agent)
    try:
        for _ in (2, 3):
            tracker = TokenTracker()
            enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
            analyzer_out = tmp_path / "a.json"
            analyzer_out.write_text(json.dumps({"results": []}))
            enh.enhance_dataset_agentic({"units": [_unit("u1")]}, analyzer_output_path=str(analyzer_out),
                                        repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    finally:
        monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", real)
    usage = _read_row(cp_dir, "u1")["usage"]
    assert usage["input_tokens"] == _PRIOR_IN + 100, usage
    # run 3 restored the completed row: the tracker holds the row's spend once
    assert tracker.get_totals()["total_input_tokens"] == _PRIOR_IN + 100, tracker.get_totals()


# --- the review chain's catches (r2) ------------------------------------------

def test_usage_number_reads_persisted_values_without_raising():
    """r2-F1/F2: one reader for a persisted usage number — never a raise on
    a hostile row, never a fabricated figure (bool is a flag, not a count;
    a non-finite cost is the honest zero)."""
    from utilities.llm_client import usage_number
    assert usage_number(5) == 5.0 and usage_number(5.5) == 5.5 and usage_number("0.5") == 0.5
    assert usage_number(True) == 0.0 and usage_number("abc") == 0.0 and usage_number([1]) == 0.0
    assert usage_number(None) == 0.0
    assert usage_number(float("nan")) == 0.0 and usage_number(float("inf")) == 0.0


def test_a_hostile_prior_row_never_aborts_the_resume(tmp_path, monkeypatch):
    """r2-F1: a corrupt number in one persisted row (a string token count, a
    list, a NaN cost) must not abort the whole resume — the other rows'
    spend still folds, the hostile numbers read as zero, and a retried
    hostile row is rebuilt without the poison."""
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage(
        {"input_tokens": "abc", "output_tokens": [1], "cost_usd": float("nan")},
        error={"type": "parse_error", "message": "unparseable"}))
    _write_row(cp_dir, "u2", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 0.00045}))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
    enh.enhance_dataset({"units": [_unit("u1"), _unit("u2"), _unit("u3")]}, workers=1,
                        checkpoint_path=str(cp_dir))
    totals = tracker.get_totals()
    assert totals["total_input_tokens"] == 100 + 2 * _NEW_IN, totals
    assert math.isfinite(totals["total_cost_usd"]) and _cost_eq(totals["total_cost_usd"], 0.00045 + 2 * _NEW_COST)
    row = _read_row(cp_dir, "u1")
    assert row["usage"]["input_tokens"] == _NEW_IN and math.isfinite(row["usage"]["cost_usd"]), row["usage"]


def test_an_unpriced_single_shot_call_marks_the_row_and_the_resume(tmp_path, monkeypatch):
    """r2 gap: the #216 marker rides the single-shot leg end to end — an
    unpriced model's call leaves unpriced_models on the unit's record, on
    the row, and a resume marks the tracker's cost incomplete."""
    reset_warning_state()
    try:
        def _unpriced_call(binding, prompt, *, max_tokens=4096, tracker=None, **kw):
            tracker.record_call(model="unpriced-model", input_tokens=_NEW_IN, output_tokens=_NEW_OUT, pricing=None)
            return json.dumps({"missing_dependencies": [], "additional_callers": [], "data_flow": {"inputs": []},
                               "imports": [], "reasoning": "r", "confidence": 0.9, "security_classification": "neutral"})
        monkeypatch.setattr(context_enhancer, "simple_text", _unpriced_call)
        cp_dir = tmp_path / "cp"
        cp_dir.mkdir()
        enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
        enh.enhance_dataset({"units": [_unit("u1")]}, workers=1, checkpoint_path=str(cp_dir))
        row = _read_row(cp_dir, "u1")
        assert row["usage"]["unpriced_models"] == ["unpriced-model"], row["usage"]
        assert row["usage"]["cost_usd"] == 0.0
        # the resume folds the marker into the tracker
        tracker = TokenTracker()
        enh2 = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
        enh2.enhance_dataset({"units": [_unit("u1")]}, workers=1, checkpoint_path=str(cp_dir))
        totals = tracker.get_totals()
        assert totals["cost_incomplete"] is True and totals["unpriced_models"] == ["unpriced-model"], totals
        assert totals["total_input_tokens"] == _NEW_IN
    finally:
        reset_warning_state()


def test_a_hostile_prior_verify_row_never_aborts_the_resume(tmp_path):
    """r3-F1: the verify resume fold reads a hostile prior row without
    raising and without poisoning the totals — the retried row is rebuilt
    finite and the tracker's cost stays finite."""
    reset_warning_state()
    from core.checkpoint import StepCheckpoint
    cp_dir = tmp_path / "verify_checkpoints"
    cp_dir.mkdir()
    (cp_dir / "r1.json").write_text(json.dumps({
        "id": "r1", "route_key": "r1", "finding": "vulnerable",
        "verification": {"agree": False, "incomplete": True}, "error": "LLMConnectionError: transport died",
        "usage": {"input_tokens": "abc", "output_tokens": [1], "cost_usd": float("nan")}}))
    cp = StepCheckpoint("Verify", str(tmp_path))
    cp.dir = str(cp_dir)
    tracker = TokenTracker()
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=tracker)
    assert isinstance(verifier, FindingVerifier)
    results = [{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}]
    verifier.verify_batch(results, {"r1": "code"}, workers=1, checkpoint=cp)
    totals = tracker.get_totals()
    assert totals["total_input_tokens"] == 30 and math.isfinite(totals["total_cost_usd"]), totals
    usage = json.loads((cp_dir / "r1.json").read_text())["usage"]
    assert usage["input_tokens"] == 30 and math.isfinite(usage["cost_usd"]), usage


def test_a_non_object_usage_block_is_no_usage_block_on_every_leg(tmp_path, monkeypatch):
    """r4-F2/F3: a usage block that is a list, null or a bare string never
    aborts a resume on the single-shot, agentic or verify leg, and a
    hostile marker value is never split into fabricated model ids."""
    from utilities.llm_client import unpriced_kinds_from
    assert unpriced_kinds_from({"unpriced_models": 5, "unpriced_cache_models": "abc"}) == ([], [])
    assert unpriced_kinds_from({"unpriced_models": ["m", "", 3, "n"]}) == (["m", "n"], [])
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 0.00045}))
    row_path = cp_dir / "u1.json"
    row = json.loads(row_path.read_text())
    row["usage"] = [1, 2]
    row_path.write_text(json.dumps(row))
    # single-shot leg
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
    enh.enhance_dataset({"units": [_unit("u1"), _unit("u2")]}, workers=1, checkpoint_path=str(cp_dir))
    assert tracker.get_totals()["total_input_tokens"] == _NEW_IN
    # agentic leg over the same dir
    def _agent(unit, index, binding, tracker, verbose):
        unit["agent_context"] = {"agent_metadata": {"input_tokens": 7, "output_tokens": 1, "cost_usd": 0.000036},
                                 "security_classification": "neutral"}
    real = context_enhancer.enhance_unit_with_agent
    monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", _agent)
    try:
        row = json.loads((cp_dir / "u2.json").read_text())
        row["usage"] = None
        (cp_dir / "u2.json").write_text(json.dumps(row))
        tracker = TokenTracker()
        enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
        analyzer_out = tmp_path / "a.json"
        analyzer_out.write_text(json.dumps({"results": []}))
        enh.enhance_dataset_agentic({"units": [_unit("u1"), _unit("u2")]}, analyzer_output_path=str(analyzer_out),
                                    repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    finally:
        monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", real)
    assert tracker.get_totals()["total_input_tokens"] == 0
    # verify leg
    cp, cp_dir_v = _seeded_verify_dir(tmp_path)
    cp_dir_v.joinpath("r1.json").write_text(json.dumps({
        "id": "r1", "route_key": "r1", "finding": "vulnerable",
        "verification": {"agree": False, "incomplete": True}, "error": "LLMConnectionError: transport died",
        "usage": "not a block"}))
    tracker = TokenTracker()
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=tracker)
    assert isinstance(verifier, FindingVerifier)
    verifier.verify_batch([{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}],
                          {"r1": "code"}, workers=1, checkpoint=cp)
    assert tracker.get_totals()["total_input_tokens"] == 30
    usage = json.loads((cp_dir_v / "r1.json").read_text())["usage"]
    assert usage["input_tokens"] == 30


def test_the_enhance_orchestrators_baseline_excludes_the_restored_spend(tmp_path, monkeypatch):
    """core/enhancer.py threads the #281 holder into the single-shot call:
    through the REAL orchestrator the "Enhance" delta the scan reports is
    the fresh spend alone — the restored rows' history is the baseline."""
    from core import enhancer as core_enhancer, tracking
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    tracking.reset_tracking()
    try:
        cp_dir = tmp_path / "cp"
        cp_dir.mkdir()
        _write_row(cp_dir, "u1", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 0.00045}))
        dataset_path = tmp_path / "dataset.json"
        dataset_path.write_text(json.dumps({"units": [_unit("u1"), _unit("u2")]}))

        class _Registry:
            def get(self, phase):
                return _binding()
        seen = []
        monkeypatch.setattr(tracking, "log_usage", lambda prefix, baseline=None, *a, **k: seen.append((prefix, baseline)))
        core_enhancer.enhance_dataset(str(dataset_path), str(tmp_path / "out.json"), mode="single-shot",
                                      checkpoint_path=str(cp_dir), registry=_Registry(), workers=1)
        enhance_lines = [b for p_, b in seen if p_ == "Enhance"]
        assert enhance_lines, seen
        baseline = enhance_lines[-1]
        assert baseline is not None and baseline.total_input_tokens == 100, baseline
        totals = get_global_tracker().get_totals()
        assert totals["total_input_tokens"] == 100 + _NEW_IN
        assert totals["total_input_tokens"] - baseline.total_input_tokens == _NEW_IN
    finally:
        tracking.reset_tracking()


def test_an_agentic_retry_of_a_hostile_errored_row_is_rebuilt_finite(tmp_path, monkeypatch):
    """The agentic seed reads a hostile errored row's numbers through
    usage_number too: the re-attempted row is rebuilt from this attempt's
    own spend, never from the poison."""
    reset_warning_state()
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    row = {"id": "u1", "context_key": "agent_context",
           "agent_context": {"error": {"type": "LLMConnectionError", "message": "transport died"},
                             "security_classification": "error"},
           "usage": {"input_tokens": "abc", "output_tokens": [1], "cost_usd": float("nan")}}
    (cp_dir / "u1.json").write_text(json.dumps(row))

    def _agent(unit, index, binding, tracker, verbose):
        tracker.record_call(model="fake-model", input_tokens=7, output_tokens=1, pricing=_PRICING["fake-model"])
        unit["agent_context"] = {"agent_metadata": {"input_tokens": 7, "output_tokens": 1,
                                                    "cost_usd": round(7 / 1e6 * 3.0 + 1 / 1e6 * 15.0, 6)},
                                 "security_classification": "neutral"}
    monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", _agent)
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
    analyzer_out = tmp_path / "a.json"
    analyzer_out.write_text(json.dumps({"results": []}))
    enh.enhance_dataset_agentic({"units": [_unit("u1")]}, analyzer_output_path=str(analyzer_out),
                                repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    usage = _read_row(cp_dir, "u1")["usage"]
    assert usage["input_tokens"] == 7 and math.isfinite(usage["cost_usd"]), usage
    assert tracker.get_totals()["total_input_tokens"] == 7


def test_a_giant_integer_cost_never_overflows_a_fold(tmp_path, monkeypatch):
    """r6-F1: a cost literal beyond float range (a hostile JSON integer no
    producer writes) reads as zero on every leg's fold — the token counts
    beside it are still summed, and no OverflowError aborts the resume."""
    from utilities.llm_client import usage_cost, usage_number
    assert usage_cost(10 ** 400) == 0.0 and usage_number(10 ** 400) == 10 ** 400
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 10 ** 400}))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
    enh.enhance_dataset({"units": [_unit("u1"), _unit("u2")]}, workers=1, checkpoint_path=str(cp_dir))
    totals = tracker.get_totals()
    assert totals["total_input_tokens"] == 100 + _NEW_IN and _cost_eq(totals["total_cost_usd"], _NEW_COST), totals
    # the agentic leg over the same dir
    def _agent(unit, index, binding, tracker, verbose):
        unit["agent_context"] = {"agent_metadata": {"input_tokens": 7, "output_tokens": 1, "cost_usd": 0.000036},
                                 "security_classification": "neutral"}
    monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", _agent)
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
    analyzer_out = tmp_path / "a.json"
    analyzer_out.write_text(json.dumps({"results": []}))
    enh.enhance_dataset_agentic({"units": [_unit("u1")]}, analyzer_output_path=str(analyzer_out),
                                repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    assert tracker.get_totals()["total_input_tokens"] == 100
    # the verify leg
    cp, cp_dir_v = _seeded_verify_dir(tmp_path)
    cp_dir_v.joinpath("r1.json").write_text(json.dumps({
        "id": "r1", "route_key": "r1", "finding": "vulnerable",
        "verification": {"agree": False, "incomplete": True}, "error": "LLMConnectionError: transport died",
        "usage": {"input_tokens": 100, "output_tokens": 20, "cost_usd": 10 ** 400}}))
    tracker = TokenTracker()
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=tracker)
    verifier.verify_batch([{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}],
                          {"r1": "code"}, workers=1, checkpoint=cp)
    totals = tracker.get_totals()
    assert totals["total_input_tokens"] == 130 and math.isfinite(totals["total_cost_usd"]), totals
    assert math.isfinite(json.loads((cp_dir_v / "r1.json").read_text())["usage"]["cost_usd"])


def test_a_negative_persisted_token_count_never_cancels_another_rows_spend(tmp_path, monkeypatch):
    """C727-03: a hostile negative token count on one row must not cancel a
    legitimate row's spend in a fold (100 + (-100) would read as "nothing was
    spent"); a negative prior attempt must not subtract from a fresh verify
    attempt."""
    from utilities.llm_client import usage_tokens
    assert usage_tokens(-100) == 0 and usage_tokens(100) == 100 and usage_tokens("-5") == 0
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 0.00045}))
    row_path = cp_dir / "u1.json"
    row = json.loads(row_path.read_text())
    row["id"] = "u2"
    row["usage"] = {"input_tokens": -100, "output_tokens": -10, "cost_usd": -0.00045}
    (cp_dir / "u2.json").write_text(json.dumps(row))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
    enh.enhance_dataset({"units": [_unit("u1"), _unit("u2"), _unit("u3")]}, workers=1, checkpoint_path=str(cp_dir))
    totals = tracker.get_totals()
    assert totals["total_input_tokens"] == 100 + _NEW_IN, totals
    # a hostile negative COST never cancels a legitimate cache-only row's
    # spend (the F661-3 case: 0 tokens, real dollars) — on both enhance legs
    _write_row(cp_dir, "u4", _ctx_with_usage({"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.00045}))
    _write_row(cp_dir, "u5", _ctx_with_usage({"input_tokens": 0, "output_tokens": 0, "cost_usd": -0.00045}))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
    enh.enhance_dataset({"units": [_unit("u4"), _unit("u5")]}, workers=1, checkpoint_path=str(cp_dir))
    assert _cost_eq(tracker.get_totals()["total_cost_usd"], 0.00045), tracker.get_totals()
    def _agent(unit, index, binding, tracker, verbose):
        unit["agent_context"] = {"agent_metadata": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0},
                                 "security_classification": "neutral"}
    monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent", _agent)
    for uid in ("u4", "u5"):
        row = json.loads((cp_dir / f"{uid}.json").read_text())
        row["context_key"] = "agent_context"
        row["agent_context"] = row.pop("llm_context")
        (cp_dir / f"{uid}.json").write_text(json.dumps(row))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
    analyzer_out = tmp_path / "a.json"
    analyzer_out.write_text(json.dumps({"results": []}))
    enh.enhance_dataset_agentic({"units": [_unit("u4"), _unit("u5")]}, analyzer_output_path=str(analyzer_out),
                                repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    assert _cost_eq(tracker.get_totals()["total_cost_usd"], 0.00045), tracker.get_totals()
    # a hostile negative token count on the agentic leg never cancels either
    for uid, n in (("u4", 100), ("u5", -100)):
        row = json.loads((cp_dir / f"{uid}.json").read_text())
        row["usage"] = {"input_tokens": n, "output_tokens": 0, "cost_usd": 0.0}
        (cp_dir / f"{uid}.json").write_text(json.dumps(row))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
    enh.enhance_dataset_agentic({"units": [_unit("u4"), _unit("u5")]}, analyzer_output_path=str(analyzer_out),
                                repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    assert tracker.get_totals()["total_input_tokens"] == 100, tracker.get_totals()
    # the verify leg: a negative prior attempt never subtracts from the fresh one
    cp, cp_dir_v = _seeded_verify_dir(tmp_path)
    cp_dir_v.joinpath("r1.json").write_text(json.dumps({
        "id": "r1", "route_key": "r1", "finding": "vulnerable",
        "verification": {"agree": False, "incomplete": True}, "error": "LLMConnectionError: transport died",
        "usage": {"input_tokens": -1000, "output_tokens": -5, "cost_usd": 0.0}}))
    tracker = TokenTracker()
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=tracker)
    verifier.verify_batch([{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}],
                          {"r1": "code"}, workers=1, checkpoint=cp)
    assert tracker.get_totals()["total_input_tokens"] == 30
    assert json.loads((cp_dir_v / "r1.json").read_text())["usage"]["input_tokens"] == 30


def test_a_hostile_context_key_never_aborts_a_resume(tmp_path, monkeypatch):
    """C727-02: a row whose context_key is not a string is read under the
    caller's default key on both loaders — never a TypeError on an
    unhashable key."""
    reset_warning_state()
    monkeypatch.setattr(context_enhancer, "simple_text", _fake_simple_text)
    cp_dir = tmp_path / "cp"
    cp_dir.mkdir()
    _write_row(cp_dir, "u1", _ctx_with_usage({"input_tokens": 100, "output_tokens": 10, "cost_usd": 0.00045}))
    row_path = cp_dir / "u1.json"
    row = json.loads(row_path.read_text())
    row["context_key"] = ["not", "a", "key"]
    row_path.write_text(json.dumps(row))
    # a STALE row (an id outside this run's dataset) with the same hostile
    # key exercises the #802 drop-map reader
    stale = dict(row)
    stale["id"] = "stale-unit"
    (cp_dir / "stale.json").write_text(json.dumps(stale))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(), tracker=tracker)
    enh.enhance_dataset({"units": [_unit("u1"), _unit("u2")]}, workers=1, checkpoint_path=str(cp_dir))
    assert tracker.get_totals()["total_input_tokens"] == 100 + _NEW_IN
    # the agentic loader, drop-map and seed over the same rows (the agent
    # bills nothing; both rows fold once: the hostile-key row's 100 and the
    # single-shot leg's fresh row)
    monkeypatch.setattr(context_enhancer, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: unit.__setitem__(
                            "agent_context", {"security_classification": "neutral"}))
    tracker = TokenTracker()
    enh = context_enhancer.ContextEnhancer(binding=_binding(supports_tools=True), tracker=tracker)
    analyzer_out = tmp_path / "a.json"
    analyzer_out.write_text(json.dumps({"results": []}))
    enh.enhance_dataset_agentic({"units": [_unit("u1"), _unit("u2")]}, analyzer_output_path=str(analyzer_out),
                                repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    assert tracker.get_totals()["total_input_tokens"] == 100 + _NEW_IN, tracker.get_totals()


def test_the_checkpoint_status_reader_classifies_a_hostile_key_row(tmp_path):
    """r10-F1: StepCheckpoint.status — the checkpoint-status reader the CLI
    exposes — reads a row whose context_key is not a string under the
    default key: an errored row is counted as an error, never a TypeError."""
    from core.checkpoint import StepCheckpoint
    cp_dir = tmp_path / "verify_checkpoints"
    cp_dir.mkdir()
    (cp_dir / "r1.json").write_text(json.dumps({
        "id": "r1", "context_key": ["not", "a", "key"],
        "agent_context": {"error": {"type": "LLMConnectionError", "message": "transport died"}}}))
    (cp_dir / "r2.json").write_text(json.dumps({
        "id": "r2", "context_key": "agent_context", "agent_context": {"security_classification": "neutral"}}))
    status = StepCheckpoint("Verify", str(tmp_path)).status(str(cp_dir))
    assert status["errors"] == 1 and status["error_breakdown"].get("LLMConnectionError") == 1, status
    assert status["completed"] == 1, status


# --- controls ----------------------------------------------------------------

def test_a_first_pass_verify_row_keeps_its_own_usage(tmp_path):
    """No prior row: the row carries exactly this attempt's spend."""
    reset_warning_state()
    from core.checkpoint import StepCheckpoint
    cp = StepCheckpoint("Verify", str(tmp_path))
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=TokenTracker())
    results = [{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}]
    verifier.verify_batch(results, {"r1": "code"}, workers=1, checkpoint=cp)
    usage = json.loads((pathlib.Path(cp.dir) / "r1.json").read_text())["usage"]
    assert (usage["input_tokens"], usage["output_tokens"]) == (30, 5)
    assert _cost_eq(usage["cost_usd"], _NEW_V_COST)


def test_the_verify_resume_reader_folds_a_completed_row_once(tmp_path):
    """A completed row is adopted, not retried; its usage reaches the
    tracker once (the pre-existing #281/#609 contract, unchanged)."""
    reset_warning_state()
    cp, cp_dir = _seeded_verify_dir(tmp_path, with_error=False)
    cp_dir.joinpath("r1.json").write_text(json.dumps({
        "id": "r1", "route_key": "r1", "finding": "vulnerable",
        "verification": {"agree": True, "correct_finding": "vulnerable"},
        "usage": {"input_tokens": 100, "output_tokens": 20, "cost_usd": 0.0006}}))
    tracker = TokenTracker()
    verifier = _ScriptedVerifier(SimpleNamespace(), _binding(supports_tools=True), tracker=tracker)
    results = [{"route_key": "r1", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}]
    verifier.verify_batch(results, {"r1": "code"}, workers=1, checkpoint=cp)
    totals = tracker.get_totals()
    assert totals["total_input_tokens"] == 100 and _cost_eq(totals["total_cost_usd"], 0.0006), totals
