"""#724: checkpoint adoption is content-keyed and mode-keyed.

Before #724 a resume restored ``unit["code"]`` from the checkpoint whatever
the fresh parse held (a stale body over an edited function), and
``_load_completed_units`` accepted the checkpoint's OWN ``context_key`` (a
mode switch adopted the other mode's completions and skipped enhancement).
The fix keys a checkpoint on the unit's source as the enhancer received it
(``source_sha256`` in the checkpoint; a mismatch is not restored and the unit
is re-enhanced) and requires ``context_key`` equality for completion.

Leg (c) of the issue — the projection-hash churn from nondeterministic
call-graph edge order — was closed at master by #776 (sorted edge lists);
the last test here pins that determinism across hash seeds.
"""
import hashlib
import json
import os
import subprocess
import sys
import pathlib

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import utilities.context_enhancer as ce  # noqa: E402
from utilities.llm_client import TokenTracker, reset_warning_state  # noqa: E402


class _Adapter:
    name = "anthropic"
    supports_tools = True
    pricing = {}


def _binding(phase="enhance"):
    from utilities.llm import PhaseBinding
    return PhaseBinding(phase=phase, adapter=_Adapter(), model="m", provider_name="anthropic")


def _write_cp(cp_dir, name, payload):
    (pathlib.Path(cp_dir) / f"{name}.json").write_text(json.dumps(payload))


def _sha(code):
    return "sha256:" + hashlib.sha256(code.encode("utf-8")).hexdigest()


def _unit(uid, code="int f(void){return 1;}"):
    return {"id": uid, "unit_type": "function",
            "code": {"primary_code": code, "primary_origin": {"function_name": "f", "file_path": "a.c"}}}


def _reset():
    reset_warning_state()


def _registry():
    from utilities.llm import PhaseBinding

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(), model="m", provider_name="anthropic")
    return _FakeRegistry()


def _enhancer():
    return ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())


# --- leg (a): the stale restore (witnesses on the pre-existing runner) --------

def test_the_agentic_restore_rejects_a_checkpoint_whose_source_changed(tmp_path, monkeypatch):
    """The checkpoint carries the OLD body and a context; the fresh unit's
    source differs — the unit must be re-enhanced, not restored."""
    _reset()
    enhancer = ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    calls = []

    def _agent(unit, index, binding, tracker, verbose):
        calls.append(unit.get("id"))
        unit["agent_context"] = {"security_classification": "safe", "fresh": True}
        return unit

    monkeypatch.setattr(ce, "enhance_unit_with_agent", _agent)
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "agent_context",
                            "agent_context": {"security_classification": "safe", "stale": True},
                            "code": {"primary_code": "int f(void){return 0;}"},
                            "source_sha256": _sha("int f(void){return 0;}")})
    dataset = {"units": [_unit("a.c:f", "int f(void){return 1;}")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    assert calls == ["a.c:f"], calls
    assert dataset["units"][0]["code"]["primary_code"] == "int f(void){return 1;}"
    assert dataset["units"][0]["agent_context"].get("fresh") is True


def test_the_single_shot_restore_rejects_a_checkpoint_whose_source_changed(tmp_path, monkeypatch):
    """Run 1 checkpoints the unit; run 2's fresh parse carries an edited body —
    the unit is re-enhanced and keeps its fresh code."""
    import core.enhancer as enh
    monkeypatch.setattr("utilities.llm.probe_registry_or_raise", lambda r: None)
    monkeypatch.setattr("core.enhancer.load_config_file", lambda: {})
    monkeypatch.setattr("core.enhancer.build_phase_registry", lambda cf, lc: _registry())
    monkeypatch.setattr("core.enhancer.resolve_llm_config", lambda cf, n=None: None)

    def _ok(binding, prompt, max_tokens=None, tracker=None):
        return json.dumps({"missing_dependencies": [], "additional_callers": [], "data_flow": {},
                           "imports": [], "reasoning": "r", "confidence": 0.9, "security_classification": "safe"})
    seen = []

    def _recording(binding, prompt, max_tokens=None, tracker=None):
        seen.append(prompt[:40])
        return _ok(binding, prompt)
    monkeypatch.setattr(ce, "simple_text", _ok)
    out = tmp_path / "enhanced.json"
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()

    def _dataset(unit):
        p = tmp_path / ("d%d.json" % len(list(tmp_path.iterdir())))
        p.write_text(json.dumps({"units": [unit]}))
        return str(p)

    r1 = enh.enhance_dataset(dataset_path=_dataset(_unit("a.c:f", "int f(void){return 1;}")),
                             output_path=str(out), mode="single-shot", checkpoint_path=str(cp_dir))
    assert r1.error_count == 0, r1.to_dict()
    cps = [c for c in cp_dir.glob("*.json") if '"llm_context"' in c.read_text()]
    assert len(cps) == 1, list(cp_dir.iterdir())
    assert json.loads(cps[0].read_text())["source_sha256"] == _sha("int f(void){return 1;}"), cps[0].read_text()

    monkeypatch.setattr(ce, "simple_text", _recording)
    r2 = enh.enhance_dataset(dataset_path=_dataset(_unit("a.c:f", "int f(void){return 2;}")),
                             output_path=str(out), mode="single-shot", checkpoint_path=str(cp_dir))
    _reset()
    assert r2.error_count == 0, r2.to_dict()
    assert seen, "the stale checkpoint was adopted: the edited unit was not re-enhanced"
    ds = json.loads(out.read_text())
    assert ds["units"][0]["code"]["primary_code"] == "int f(void){return 2;}"


def test_a_matching_source_is_still_restored(tmp_path, monkeypatch):
    """The control: same source -> the checkpoint is adopted (no re-work)."""
    _reset()
    enhancer = ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())

    def _no_work(unit, index, binding, tracker, verbose):
        raise AssertionError("a matching checkpoint must be adopted")

    monkeypatch.setattr(ce, "enhance_unit_with_agent", _no_work)
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    body = "int f(void){return 1;}"
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "agent_context",
                            "agent_context": {"security_classification": "safe"},
                            "code": {"primary_code": body + " /* agent */"},
                            "source_sha256": _sha(body)})
    dataset = {"units": [_unit("a.c:f", body)]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    assert dataset["units"][0]["code"]["primary_code"].endswith("/* agent */")


def test_a_legacy_checkpoint_without_a_hash_is_restored_as_before(tmp_path, monkeypatch):
    """A pre-#724 checkpoint carries no source hash: unverifiable, restored as
    before (documented; the next save writes the hash)."""
    _reset()
    enhancer = ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (_ for _ in ()).throw(AssertionError("legacy row must be adopted")))
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "agent_context",
                            "agent_context": {"security_classification": "safe"},
                            "code": {"primary_code": "old"}})
    dataset = {"units": [_unit("a.c:f", "new")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    assert dataset["units"][0]["code"]["primary_code"] == "old"


def test_the_agentic_summary_counts_the_stale_checkpoints(tmp_path, monkeypatch):
    """The decision reaches the durable artifact: _summary.json names how
    many checkpoints were not restored because the source changed."""
    _reset()
    enhancer = ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: unit.__setitem__("agent_context", {"security_classification": "safe"}) or unit)
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "agent_context",
                            "agent_context": {"security_classification": "safe"},
                            "source_sha256": _sha("old")})
    dataset = {"units": [_unit("a.c:f", "new")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    s = json.loads((cp_dir / "_summary.json").read_text())
    assert s.get("source_changed_not_restored") == 1, s


# --- leg (b): the mode switch -----------------------------------------------

def test_a_mode_switch_does_not_adopt_the_other_modes_completion(tmp_path, monkeypatch):
    """An agentic completion in the shared dir must not complete a
    single-shot run: the unit is enhanced in THIS mode."""
    import core.enhancer as enh
    monkeypatch.setattr("utilities.llm.probe_registry_or_raise", lambda r: None)
    monkeypatch.setattr("core.enhancer.load_config_file", lambda: {})
    monkeypatch.setattr("core.enhancer.build_phase_registry", lambda cf, lc: _registry())
    monkeypatch.setattr("core.enhancer.resolve_llm_config", lambda cf, n=None: None)
    out = tmp_path / "enhanced.json"
    cp_dir = tmp_path / "enhanced_checkpoints"
    cp_dir.mkdir()
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "agent_context",
                            "agent_context": {"security_classification": "safe"}})
    seen = []

    def _recording(binding, prompt, max_tokens=None, tracker=None):
        seen.append(1)
        return json.dumps({"missing_dependencies": [], "additional_callers": [], "data_flow": {},
                           "imports": [], "reasoning": "r", "confidence": 0.9, "security_classification": "safe"})
    monkeypatch.setattr(ce, "simple_text", _recording)
    ds = tmp_path / "d.json"
    ds.write_text(json.dumps({"units": [_unit("a.c:f")]}))
    enh.enhance_dataset(dataset_path=str(ds), output_path=str(out), mode="single-shot",
                        checkpoint_path=str(cp_dir))
    _reset()
    assert seen, "the agentic completion was adopted by the single-shot run: enhancement skipped"
    unit = json.loads(out.read_text())["units"][0]
    assert "llm_context" in unit, unit


def test_load_completed_units_requires_context_key_equality(tmp_path):
    _write_cp(tmp_path, "a", {"id": "u1", "context_key": "agent_context", "agent_context": {"ok": 1}})
    _write_cp(tmp_path, "b", {"id": "u2", "context_key": "llm_context", "llm_context": {"ok": 1}})
    _write_cp(tmp_path, "c", {"id": "u3", "agent_context": {"ok": 1}})   # legacy: read as agent
    enhancer = ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    assert enhancer._load_completed_units(str(tmp_path), context_key="llm_context") == {"u2"}
    assert enhancer._load_completed_units(str(tmp_path), context_key="agent_context") == {"u1", "u3"}


# --- the checkpoint writer and the hash helper -----------------------------

def test_the_checkpoint_records_the_pre_enhancement_source_hash(tmp_path):
    from core.checkpoint import unit_source_sha
    enhancer = ce.ContextEnhancer(binding=_binding(), tracker=TokenTracker())
    unit = _unit("a.c:f", "int f(void){return 1;}")
    enhancer._source_sha_by_id = {"a.c:f": unit_source_sha(unit)}
    unit["code"]["primary_code"] = "int f(void){return 1;} /* agent assembled */"
    unit["agent_context"] = {"security_classification": "safe"}
    enhancer._save_unit_checkpoint(unit, str(tmp_path))
    cps = list(tmp_path.glob("*.json"))
    assert len(cps) == 1
    cp = json.loads(cps[0].read_text())
    assert cp["source_sha256"] == _sha("int f(void){return 1;}")
    assert cp["code"]["primary_code"].endswith("/* agent assembled */")
    assert unit_source_sha(_unit("x", "abc")) == unit_source_sha(_unit("y", "abc"))
    assert unit_source_sha(_unit("x", "abc")) != unit_source_sha(_unit("x", "abd"))


# --- leg (c): deterministic edge order (closed by #776; pinned) ---------------

def test_the_c_call_graph_edge_order_is_stable_across_hash_seeds(tmp_path):
    """Two processes with different PYTHONHASHSEED build the same call graph
    (the #776 sort; the issue's leg (c))."""
    functions = {"lib.c:z": {"name": "z", "file_path": "lib.c", "code": "int z(void){return 0;}",
                            "unit_type": "function", "start_line": 1, "end_line": 1}}
    names = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"]
    for i, n in enumerate(names):
        functions[f"lib.c:{n}"] = {"name": n, "file_path": "lib.c", "unit_type": "function",
                                   "start_line": 1, "end_line": 1,
                                   "code": "int %s(void){return %s();}" % (n, names[(i + 1) % len(names)] if i else "z")}
    functions["lib.c:hub"] = {"name": "hub", "file_path": "lib.c", "unit_type": "function", "start_line": 1, "end_line": 1,
                              "code": "int hub(void){return " + "+".join(f"{n}()" for n in names) + ";}"}
    out = tmp_path / "eo.json"
    out.write_text(json.dumps({"functions": functions}))
    code = ("import json, sys; sys.path.insert(0, %r); "
            "from parsers.c.call_graph_builder import CallGraphBuilder; "
            "b = CallGraphBuilder(json.load(open(%r))); b.build_call_graph(); "
            "print(json.dumps(b.call_graph, sort_keys=True))" % (str(_CORE), str(out)))
    outs = set()
    for seed in ("0", "1", "12345"):
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                           env=dict(os.environ, PYTHONHASHSEED=seed))
        assert r.returncode == 0, r.stderr[-400:]
        outs.add(r.stdout)
    assert len(outs) == 1, "the call graph differs between hash seeds"
    cg = json.loads(outs.pop())
    assert cg["lib.c:hub"] == sorted(f"lib.c:{n}" for n in names), cg["lib.c:hub"]


# --- the review chain's catches (r1) ------------------------------------------

def test_a_fresh_unit_with_no_body_does_not_restore_a_written_body(tmp_path, monkeypatch):
    """r1-F3: the row was written for a body; a fresh unit whose body is empty
    is a change — not restored (the old exploitable verdict must not come
    back over a vanished body)."""
    _reset()
    enhancer = _enhancer()
    worked = []
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (worked.append(unit["id"]),
                                                                        unit.__setitem__("agent_context", {"security_classification": "safe"}), unit)[2])
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "agent_context",
                            "agent_context": {"security_classification": "exploitable"},
                            "code": {"primary_code": "int f(void){return system(x);}"},
                            "source_sha256": _sha("int f(void){return system(x);}")})
    dataset = {"units": [{"id": "a.c:f", "unit_type": "function",
                          "code": {"primary_code": "", "primary_origin": {"function_name": "f", "file_path": "a.c"}}}]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    assert worked == ["a.c:f"], worked
    assert dataset["units"][0]["code"]["primary_code"] == ""
    assert dataset["units"][0]["agent_context"]["security_classification"] == "safe"


def test_a_stale_rows_prior_spend_rides_into_its_rewritten_row(tmp_path, monkeypatch):
    """r1-F1: a stale-source row's run-1 spend is re-attempted and overwritten
    — its prior usage is the base of the rewritten row (never orphaned)."""
    _reset()
    enhancer = _enhancer()
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (unit.__setitem__("agent_context", {
                            "security_classification": "safe",
                            "agent_metadata": {"input_tokens": 7, "output_tokens": 3, "cost_usd": 0.5}}), unit)[1])
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    # the stale row under its CANONICAL name (the saver's): the re-save must
    # overwrite it in place — a hand-named sibling would survive and win the
    # id-keyed map non-deterministically on the next resume
    from core.checkpoint import save_checkpoint_under_lock
    save_checkpoint_under_lock(str(cp_dir), "a.c:f", {
        "id": "a.c:f", "context_key": "agent_context",
        "agent_context": {"security_classification": "safe"},
        "source_sha256": _sha("old"),
        "usage": {"input_tokens": 100, "output_tokens": 10, "cost_usd": 1.0}})
    dataset = {"units": [_unit("a.c:f", "new")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    rows = [p for p in cp_dir.glob("*.json") if '"a.c:f"' in p.read_text()]
    assert len(rows) == 1, rows
    row = json.loads(rows[0].read_text())
    assert row["usage"] == {"input_tokens": 107, "output_tokens": 13, "cost_usd": 1.5, "unpriced_models": []}, row
    s = json.loads((cp_dir / "_summary.json").read_text())
    assert s["completed"] + s["incomplete"] + s["errors"] == s["total_units"] == 1, s


def test_the_single_shot_result_carries_the_stale_count(tmp_path, monkeypatch):
    """r1-F4: the single-shot path writes no summary — its EnhanceResult
    carries the count (present-only), like #802's resume_delta."""
    import core.enhancer as enh
    monkeypatch.setattr("utilities.llm.probe_registry_or_raise", lambda r: None)
    monkeypatch.setattr("core.enhancer.load_config_file", lambda: {})
    monkeypatch.setattr("core.enhancer.build_phase_registry", lambda cf, lc: _registry())
    monkeypatch.setattr("core.enhancer.resolve_llm_config", lambda cf, n=None: None)

    def _ok(binding, prompt, max_tokens=None, tracker=None):
        return json.dumps({"missing_dependencies": [], "additional_callers": [], "data_flow": {},
                           "imports": [], "reasoning": "r", "confidence": 0.9, "security_classification": "safe"})
    monkeypatch.setattr(ce, "simple_text", _ok)
    out = tmp_path / "enhanced.json"
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    _write_cp(cp_dir, "u", {"id": "a.c:f", "context_key": "llm_context",
                            "llm_context": {"security_classification": "safe", "confidence": 0.9},
                            "source_sha256": _sha("old")})
    ds = tmp_path / "d.json"
    ds.write_text(json.dumps({"units": [_unit("a.c:f", "new")]}))
    r = enh.enhance_dataset(dataset_path=str(ds), output_path=str(out), mode="single-shot",
                            checkpoint_path=str(cp_dir))
    _reset()
    assert r.source_changed_not_restored == 1, r.to_dict()
    assert r.to_dict()["source_changed_not_restored"] == 1
    # present-only: a clean run serializes without the key
    r2 = enh.enhance_dataset(dataset_path=str(ds), output_path=str(out), mode="single-shot",
                             checkpoint_path=str(tmp_path / "fresh"))
    assert "source_changed_not_restored" not in r2.to_dict(), r2.to_dict()


# --- the analyze stage's adoption (r1-F2) -------------------------------------

def test_the_analyzer_does_not_adopt_a_row_that_analyzed_another_body(tmp_path):
    """r1-F2: the analyze row's code_for_route is the body it analyzed; a
    fresh unit whose body differs is re-analyzed, not adopted."""
    from core import analyzer
    row = {"result": {"finding": "safe", "security_classification": "safe", "unit_id": "a.c:f"},
           "route_key": "a.c:f", "code_for_route": "int f(void){return 0;}"}
    fresh = {"id": "a.c:f", "code": {"primary_code": "int f(void){return system(argv[1]);}"}}
    same = {"id": "a.c:f", "code": {"primary_code": "int f(void){return 0;}"}}
    assert analyzer._cp_source_drift(row, fresh) is True
    assert analyzer._cp_source_drift(row, same) is False
    assert analyzer._cp_source_drift({"result": {"finding": "safe"}}, fresh) is False   # no body recorded
    assert analyzer._cp_source_drift(row, {"id": "a.c:f", "code": {"primary_code": ""}}) is True   # a vanished body is a change (r4-F1)


def test_the_analyzer_reanalyzes_a_drifted_row_through_the_real_runner(tmp_path, monkeypatch):
    from core import analyzer
    from core.checkpoint import StepCheckpoint
    units = [{"id": "a.c:f", "unit_type": "function", "code": {"primary_code": "NEW BODY",
                                                                 "primary_origin": {"function_name": "f", "file_path": "a.c"}}}]
    ck = StepCheckpoint("analyze", str(tmp_path))
    ck.save("a.c:f", {"result": {"finding": "safe", "security_classification": "safe", "unit_id": "a.c:f"},
                       "route_key": "a.c:f", "code_for_route": "OLD BODY"})
    worked = []

    def _fake_analyze_unit(binding, unit, use_multifile=True, json_corrector=None, app_context=None, max_tokens=None):
        worked.append(unit["id"])
        return {"finding": "vulnerable", "security_classification": "vulnerable"}
    monkeypatch.setattr(analyzer, "analyze_unit", _fake_analyze_unit)
    results, code_by_route = analyzer._run_detection(units, None, None, None, 1, checkpoint=ck,
                                                     summary_callback=None)
    assert worked == ["a.c:f"], worked
    assert results[0]["finding"] == "vulnerable"
    # a matching body is adopted (no work): the re-saved row carries the new body
    worked.clear()
    results2, _ = analyzer._run_detection(units, None, None, None, 1, checkpoint=ck,
                                           summary_callback=None)
    assert worked == [], worked
    assert results2[0]["finding"] == "vulnerable"


def test_the_analyze_summary_names_the_drifted_rows(tmp_path, monkeypatch):
    """The count reaches the durable analyze _summary.json (present-only)."""
    from core import analyzer
    reset_warning_state()
    out = tmp_path / "out"
    dataset = tmp_path / "d.json"
    dataset.write_text(json.dumps({"units": [
        {"id": "a:drift", "code": {"primary_code": "x=2"}},
        {"id": "b:same", "code": {"primary_code": "x=1"}},
    ]}))
    from core.checkpoint import StepCheckpoint
    ck = StepCheckpoint("analyze", str(out))
    ck.save("a:drift", {"result": {"unit_id": "a:drift", "finding": "safe", "security_classification": "safe"},
                         "route_key": "a:drift", "code_for_route": "x=1"})
    ck.save("b:same", {"result": {"unit_id": "b:same", "finding": "safe", "security_classification": "safe"},
                        "route_key": "b:same", "code_for_route": "x=1"})
    worked = []

    def _fake_analyze_unit(binding, unit, use_multifile=True, json_corrector=None, app_context=None, max_tokens=None):
        worked.append(unit["id"])
        return {"finding": "safe", "security_classification": "safe", "unit_id": unit["id"]}
    monkeypatch.setattr(analyzer, "analyze_unit", _fake_analyze_unit)
    monkeypatch.setattr(analyzer, "_analyze_fingerprint", lambda binding, ctx_sha=None: {"key_digest": "sha256:t"})
    analyzer.run_analysis(str(dataset), str(out), registry=_registry(), workers=1)
    reset_warning_state()
    assert worked == ["a:drift"], worked
    s = json.loads((out / "analyze_checkpoints" / "_summary.json").read_text())
    assert s.get("source_changed_not_restored") == 1, s
    assert s["completed"] + s["incomplete"] + s["errors"] == s["total_units"] == 2, s


# --- the review chain's catches (r2) ------------------------------------------

def test_a_migrated_legacy_row_records_the_body_it_carries(tmp_path, monkeypatch):
    """r2-F1: the single-file legacy migration writes rows through the #724
    saver — a migrated row carries the hash of ITS body, so a fresh body that
    differs is re-enhanced (not restored as 'legacy' forever)."""
    _reset()
    enhancer = _enhancer()
    worked = []
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (worked.append(unit["id"]),
                                                                        unit.__setitem__("agent_context", {"security_classification": "safe"}), unit)[2])
    legacy = tmp_path / "legacy_ckpt.json"
    legacy.write_text(json.dumps({"units": [{"id": "a.c:f", "code": {"primary_code": "OLD BODY"},
                                              "agent_context": {"security_classification": "safe"}}]}))
    dataset = {"units": [_unit("a.c:f", "NEW BODY")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(legacy))
    _reset()
    assert worked == ["a.c:f"], worked
    assert dataset["units"][0]["code"]["primary_code"] == "NEW BODY"


def test_a_mode_switch_repay_carries_the_other_modes_spend(tmp_path, monkeypatch):
    """r2-F2: the single-shot re-pay overwrites the agentic row — its usage
    rides into the rewritten row (never orphaned), and the re-pay is named."""
    import core.enhancer as enh
    monkeypatch.setattr("utilities.llm.probe_registry_or_raise", lambda r: None)
    monkeypatch.setattr("core.enhancer.load_config_file", lambda: {})
    monkeypatch.setattr("core.enhancer.build_phase_registry", lambda cf, lc: _registry())
    monkeypatch.setattr("core.enhancer.resolve_llm_config", lambda cf, n=None: None)
    monkeypatch.setattr(ce, "simple_text", lambda *a, **k: json.dumps(
        {"missing_dependencies": [], "additional_callers": [], "data_flow": {}, "imports": [],
         "reasoning": "r", "confidence": 0.9, "security_classification": "safe"}))
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    from core.checkpoint import save_checkpoint_under_lock
    save_checkpoint_under_lock(str(cp_dir), "a.c:f", {
        "id": "a.c:f", "context_key": "agent_context",
        "agent_context": {"security_classification": "safe"},
        "source_sha256": _sha("int f(void){return 1;}"),
        "usage": {"input_tokens": 100, "output_tokens": 10, "cost_usd": 1.0}})
    ds = tmp_path / "d.json"
    ds.write_text(json.dumps({"units": [_unit("a.c:f")]}))
    enh.enhance_dataset(dataset_path=str(ds), output_path=str(tmp_path / "e.json"),
                        mode="single-shot", checkpoint_path=str(cp_dir))
    _reset()
    rows = [p for p in cp_dir.glob("*.json") if '"a.c:f"' in p.read_text()]
    assert len(rows) == 1
    row = json.loads(rows[0].read_text())
    assert row["context_key"] == "llm_context", row
    assert row["usage"]["input_tokens"] == 100 and row["usage"]["cost_usd"] == 1.0, row


def test_the_agentic_repay_carries_the_other_modes_spend(tmp_path, monkeypatch, capsys):
    """r3-F1: the mirror of r2-F2 — an agentic run re-pays a unit completed
    by single-shot; the rewritten agentic row carries that row's usage."""
    _reset()
    enhancer = _enhancer()
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (unit.__setitem__("agent_context", {
                            "security_classification": "safe",
                            "agent_metadata": {"input_tokens": 7, "output_tokens": 3, "cost_usd": 0.5}}), unit)[1])
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    from core.checkpoint import save_checkpoint_under_lock
    save_checkpoint_under_lock(str(cp_dir), "a.c:f", {
        "id": "a.c:f", "context_key": "llm_context", "llm_context": {"security_classification": "safe"},
        "source_sha256": _sha("int f(void){return 1;}"),
        "usage": {"input_tokens": 100, "output_tokens": 10, "cost_usd": 1.0}})
    dataset = {"units": [_unit("a.c:f")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    captured = capsys.readouterr()
    _reset()
    # the mode-switch re-pay is NAMED (the only surface it has on this path)
    assert "1 unit(s) left by the other mode are re-enhanced in agentic mode" in captured.err, captured.err[-400:]
    rows = [p for p in cp_dir.glob("*.json") if '"a.c:f"' in p.read_text()]
    assert len(rows) == 1
    row = json.loads(rows[0].read_text())
    assert row["context_key"] == "agent_context", row
    assert row["usage"] == {"input_tokens": 107, "output_tokens": 13, "cost_usd": 1.5, "unpriced_models": []}, row
    s = json.loads((cp_dir / "_summary.json").read_text())
    assert s["usage"]["input_tokens"] == 107 == row["usage"]["input_tokens"], s   # the seed (the prior row) + the new attempt == the rewritten row


def test_a_codeless_legacy_record_is_migrated_without_a_term(tmp_path, monkeypatch):
    """r3-F4: a legacy record with no code gets no source term (never the
    fresh unit's hash) — restored this run as a legacy row, refused later
    only on a recorded body."""
    _reset()
    enhancer = _enhancer()
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (unit.__setitem__("agent_context", {"security_classification": "safe"}), unit)[1])
    legacy = tmp_path / "legacy_ckpt.json"
    legacy.write_text(json.dumps({"units": [{"id": "a.c:f", "agent_context": {"security_classification": "safe"}}]}))
    dataset = {"units": [_unit("a.c:f", "NEW")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                     repo_path=None, workers=1, checkpoint_path=str(legacy))
    _reset()
    rows = [p for p in (tmp_path / "legacy_ckpt_checkpoints").glob("*.json") if p.name != "_summary.json"]
    assert len(rows) == 1
    assert "source_sha256" not in json.loads(rows[0].read_text())
    assert dataset["units"][0]["agent_context"]["security_classification"] == "safe"


def test_the_legacy_migration_is_write_once(tmp_path, monkeypatch):
    """r4-N2: the legacy single-file record is never consumed — the migration
    must not overwrite the row the first resume re-keyed, or a body-mismatched
    legacy record would be re-enhanced on EVERY resume."""
    _reset()
    enhancer = _enhancer()
    worked = []
    monkeypatch.setattr(ce, "enhance_unit_with_agent",
                        lambda unit, index, binding, tracker, verbose: (worked.append(unit["id"]),
                                                                        unit.__setitem__("agent_context", {"security_classification": "safe"}), unit)[2])
    legacy = tmp_path / "legacy_ckpt.json"
    legacy.write_text(json.dumps({"units": [{"id": "a.c:f", "code": {"primary_code": "OLD BODY"},
                                              "agent_context": {"security_classification": "safe"}}]}))
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    for _ in range(3):
        dataset = {"units": [_unit("a.c:f", "NEW BODY")]}
        enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                         repo_path=None, workers=1, checkpoint_path=str(legacy))
        _reset()
        assert dataset["units"][0]["code"]["primary_code"] == "NEW BODY"
    assert worked == ["a.c:f"], worked   # re-enhanced once, then restored


# --- the verify stage's adoption (r5-F1) ---------------------------------------

def _verify(tmp_path, monkeypatch, row, body, workers=1):
    from utilities.finding_verifier import FindingVerifier
    from core.checkpoint import StepCheckpoint
    cp_dir = tmp_path / "verify_checkpoints"
    cp_dir.mkdir(parents=True, exist_ok=True)
    if row is not None:
        # the row under its CANONICAL name (the saver's), so the re-verify
        # overwrites it in place (r6-N5)
        from core.checkpoint import save_checkpoint_under_lock
        save_checkpoint_under_lock(str(cp_dir), "a.c:f", row)
    calls = []

    class _Idx:
        pass

    def fake_verify_one(self, result, code_by_route):
        calls.append(result["unit_id"])
        result["verification"] = {"agree": True, "correct_finding": result["finding"]}
        return result.get("route_key"), "agree", 0.0, "w", {}
    monkeypatch.setattr(FindingVerifier, "_verify_one", fake_verify_one)
    cp = StepCheckpoint("Verify", str(tmp_path))
    cp.dir = str(cp_dir)
    v = FindingVerifier(index=_Idx(), binding=_binding("verify"))
    results = v.verify_batch([{"unit_id": "a.c:f", "route_key": "a.c:f", "finding": "vulnerable",
                               "attack_vector": "a", "reasoning": "r"}],
                             {"a.c:f": body}, workers=workers, checkpoint=cp)
    _reset()
    return results, calls, json.loads((cp_dir / "_summary.json").read_text())


def test_the_verifier_does_not_adopt_a_verdict_reached_on_another_body(tmp_path, monkeypatch):
    """r5-F1: a verify row reached 'safe' on body A; the fresh Stage-1 verdict
    (after the edit) is 'vulnerable' on body B — the row must not overwrite it."""
    row = {"id": "a.c:f", "verification": {"agree": True, "correct_finding": "safe"}, "finding": "safe",
           "verification_note": "n", "source_sha256": _sha("BODY A")}
    results, calls, summary = _verify(tmp_path, monkeypatch, row, "BODY B")
    assert calls == ["a.c:f"], calls
    assert results[0]["finding"] == "vulnerable", results
    assert results[0]["verification"]["correct_finding"] == "vulnerable"
    assert summary.get("source_changed_not_restored") == 1, summary
    # the SEQUENTIAL writer (workers=1) records the body it re-verified
    saved = json.loads([p for p in (tmp_path / "verify_checkpoints").glob("*.json") if p.name != "_summary.json"][0].read_text())
    assert saved["source_sha256"] == _sha("BODY B"), saved


def test_the_verifier_restores_a_matching_body_and_a_legacy_row(tmp_path, monkeypatch):
    row = {"id": "a.c:f", "verification": {"agree": True, "correct_finding": "safe"}, "finding": "safe",
           "verification_note": "n", "source_sha256": _sha("BODY A")}
    results, calls, summary = _verify(tmp_path, monkeypatch, row, "BODY A")
    assert calls == [] and results[0]["finding"] == "safe"
    assert "source_changed_not_restored" not in summary
    results, calls, summary = _verify(tmp_path / "legacy", monkeypatch,
                                     {"id": "a.c:f", "verification": {"agree": True, "correct_finding": "safe"},
                                      "finding": "safe"}, "BODY B")
    assert calls == [] and results[0]["finding"] == "safe"


def test_the_parallel_verifier_writer_records_and_refuses_too(tmp_path, monkeypatch):
    """r6-N4: the parallel writer's content term (every other verify test runs
    workers=1)."""
    row = {"id": "a.c:f", "verification": {"agree": True, "correct_finding": "safe"}, "finding": "safe",
           "verification_note": "n", "source_sha256": _sha("BODY A")}
    results, calls, summary = _verify(tmp_path, monkeypatch, row, "BODY B", workers=3)
    assert calls == ["a.c:f"] and results[0]["finding"] == "vulnerable"
    assert summary.get("source_changed_not_restored") == 1
    saved = json.loads([p for p in (tmp_path / "verify_checkpoints").glob("*.json") if p.name != "_summary.json"][0].read_text())
    assert saved["source_sha256"] == _sha("BODY B"), saved


# --- the in-flight summary windows (every write site carries the count) -----

def _analyze_rows(tmp_path, monkeypatch, rows, units):
    """Seed analyze rows through a REAL run (the writer's own shape), then
    hand the registry back for the interrupted run."""
    from core import analyzer
    reset_warning_state()
    out = tmp_path / "out"
    ds = tmp_path / "ds.json"
    ds.write_text(json.dumps({"units": units}))
    monkeypatch.setattr(analyzer, "_analyze_fingerprint", lambda binding, ctx_sha=None: {"key_digest": "sha256:t"})

    def run1(units_, binding, jc, ac, workers, checkpoint=None, summary_callback=None):
        rows_ = []
        for u in units_:
            res = {"unit_id": u["id"], "finding": "safe", "verdict": "SAFE", "security_classification": "safe",
                   "confidence": 90, "vulnerabilities": [], "reasoning": "r"}
            if checkpoint is not None:
                checkpoint.save(u["id"], {"result": res, "route_key": u["id"], "code_for_route": rows[u["id"]]})
                summary_callback("safe", usage={})
            rows_.append(res)
        return rows_, {u["id"]: rows[u["id"]] for u in units_}
    real = analyzer._run_detection
    monkeypatch.setattr(analyzer, "_run_detection", run1)
    analyzer.run_analysis(str(ds), str(out), registry=_registry(), workers=1)
    reset_warning_state()
    monkeypatch.setattr(analyzer, "_run_detection", real)   # the REAL adoption loop from here on
    return out


def test_the_analyze_per_unit_write_carries_the_count(tmp_path, monkeypatch):
    """The per-unit progress write (the most-executed write in the phase)
    carries source_changed_not_restored when a unit lands after a drift."""
    import pytest
    from core import analyzer
    # both rows analyzed 'x=1'; both fresh bodies differ -> two re-analyses, the
    # per-unit write after the first lands carries the count of the run's refusals
    units = [{"id": "a:drift", "code": {"primary_code": "NEW"}}, {"id": "b:drift", "code": {"primary_code": "NEW"}}]
    out = _analyze_rows(tmp_path, monkeypatch, {"a:drift": "x=1", "b:drift": "x=1"}, units)
    reset_warning_state()
    n = [0]

    def _fake(binding, unit, **kw):
        n[0] += 1
        if n[0] == 2:
            raise KeyboardInterrupt("after one unit")
        return {"finding": "safe", "security_classification": "safe", "unit_id": unit["id"]}
    monkeypatch.setattr(analyzer, "analyze_unit", _fake)
    with pytest.raises(KeyboardInterrupt):
        analyzer.run_analysis(str(tmp_path / "ds.json"), str(out), registry=_registry(), workers=1)
    reset_warning_state()
    s = json.loads((out / "analyze_checkpoints" / "_summary.json").read_text())
    assert s["phase"] == "in_progress" and s["completed"] == 1, s
    assert s.get("source_changed_not_restored") == 2, s


def test_the_analyze_retry_write_carries_the_count(tmp_path, monkeypatch):
    """The retry-round write carries the count too."""
    from core import analyzer
    units = [{"id": "a:drift", "code": {"primary_code": "NEW"}}]
    out = _analyze_rows(tmp_path, monkeypatch, {"a:drift": "x=1"}, units)
    reset_warning_state()
    msg = ("OpenAIAdapter returned an empty completion (no text or tool calls; finish_reason='length'); "
           "the output budget was consumed before any visible content (reasoning models spend it on hidden reasoning)")
    state = {"n": 0}

    def _fake(binding, unit, **kw):
        state["n"] += 1
        if state["n"] == 1:
            return {"unit_id": unit["id"], "finding": "error", "verdict": "ERROR", "error": msg,
                    "error_info": {"type": "empty_completion", "message": msg}}
        return {"unit_id": unit["id"], "finding": "safe", "verdict": "SAFE", "security_classification": "safe",
                "confidence": 90, "vulnerabilities": [], "reasoning": "r"}
    monkeypatch.setattr(analyzer, "analyze_unit", _fake)
    analyzer.run_analysis(str(tmp_path / "ds.json"), str(out), registry=_registry(), workers=1)
    reset_warning_state()
    s = json.loads((out / "analyze_checkpoints" / "_summary.json").read_text())
    assert s["phase"] == "done" and s["completed"] == 1 and s.get("source_changed_not_restored") == 1, s


def test_the_agentic_initial_and_per_unit_writes_carry_the_count(tmp_path, monkeypatch):
    """The initial write (after the seed) and the per-unit progress write
    both carry the count on a resume that found a stale row."""
    _reset()
    enhancer = _enhancer()
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    from core.checkpoint import save_checkpoint_under_lock
    save_checkpoint_under_lock(str(cp_dir), "a.c:f", {
        "id": "a.c:f", "context_key": "agent_context", "agent_context": {"security_classification": "safe"},
        "source_sha256": _sha("old")})
    seen = []

    def agent(unit, index, binding, tracker, verbose):
        seen.append(unit["id"])
        if len(seen) == 1:
            raise KeyboardInterrupt("on the first unit")
        unit["agent_context"] = {"security_classification": "safe"}
    monkeypatch.setattr(ce, "enhance_unit_with_agent", agent)
    dataset = {"units": [_unit("a.c:f", "new"), _unit("b.c:g")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    import pytest as _pt
    with _pt.raises(KeyboardInterrupt):
        enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                         repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    s = json.loads((cp_dir / "_summary.json").read_text())
    assert s["phase"] == "in_progress" and s.get("source_changed_not_restored") == 1, s

    # the per-unit window: the first unit lands, the second interrupts
    seen.clear()

    def agent2(unit, index, binding, tracker, verbose):
        seen.append(unit["id"])
        if len(seen) == 2:
            raise KeyboardInterrupt("after one unit")
        unit["agent_context"] = {"security_classification": "safe"}
    monkeypatch.setattr(ce, "enhance_unit_with_agent", agent2)
    dataset = {"units": [_unit("a.c:f", "new"), _unit("b.c:g")]}
    with _pt.raises(KeyboardInterrupt):
        enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                         repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    s = json.loads((cp_dir / "_summary.json").read_text())
    assert s["phase"] == "in_progress" and s["completed"] == 1, s
    # the stale row was re-keyed by the landing unit; the per-unit write still names this run's refusal
    assert s.get("source_changed_not_restored") == 1, s


def test_the_verify_initial_and_per_unit_writes_carry_the_count(tmp_path, monkeypatch):
    """The verify leg's initial and per-unit writes carry the count."""
    import pytest
    from utilities.finding_verifier import FindingVerifier
    from core.checkpoint import StepCheckpoint, save_checkpoint_under_lock
    cp_dir = tmp_path / "verify_checkpoints"
    cp_dir.mkdir()
    save_checkpoint_under_lock(str(cp_dir), "a.c:f", {
        "id": "a.c:f", "verification": {"agree": True, "correct_finding": "safe"}, "finding": "safe",
        "verification_note": "n", "source_sha256": _sha("BODY A")})

    class _Idx:
        pass

    for interrupt_on in (1, 2):
        n = [0]

        def fake_verify_one(self, result, code_by_route):
            n[0] += 1
            if n[0] == interrupt_on:
                raise KeyboardInterrupt("the mid-flight stop")
            result["verification"] = {"agree": True, "correct_finding": result["finding"]}
            return result.get("route_key"), "agree", 0.0, "w", {}
        monkeypatch.setattr(FindingVerifier, "_verify_one", fake_verify_one)
        cp = StepCheckpoint("Verify", str(tmp_path))
        cp.dir = str(cp_dir)
        v = FindingVerifier(index=_Idx(), binding=_binding("verify"))
        results = [{"unit_id": "a.c:f", "route_key": "a.c:f", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"},
                   {"unit_id": "b.c:g", "route_key": "b.c:g", "finding": "vulnerable", "attack_vector": "a", "reasoning": "r"}]
        with pytest.raises(KeyboardInterrupt):
            v.verify_batch(results, {"a.c:f": "BODY B", "b.c:g": "BODY B"}, workers=1, checkpoint=cp)
        _reset()
        s = json.loads((cp_dir / "_summary.json").read_text())
        assert s["phase"] == "in_progress", s
        assert s.get("source_changed_not_restored") == 1, (interrupt_on, s)


def test_the_analyze_initial_write_carries_the_count(tmp_path, monkeypatch):
    """r8-F3: interrupted before any unit lands — the initial in-progress
    write already names this run's refusals."""
    import pytest
    from core import analyzer
    units = [{"id": "a:drift", "code": {"primary_code": "NEW"}}]
    out = _analyze_rows(tmp_path, monkeypatch, {"a:drift": "x=1"}, units)
    reset_warning_state()

    def _first(binding, unit, **kw):
        raise KeyboardInterrupt("on the first unit")
    monkeypatch.setattr(analyzer, "analyze_unit", _first)
    with pytest.raises(KeyboardInterrupt):
        analyzer.run_analysis(str(tmp_path / "ds.json"), str(out), registry=_registry(), workers=1)
    reset_warning_state()
    s = json.loads((out / "analyze_checkpoints" / "_summary.json").read_text())
    assert s["phase"] == "in_progress" and s["completed"] == 0, s
    assert s.get("source_changed_not_restored") == 1, s


def test_the_analyze_retry_round_write_carries_the_count_in_flight(tmp_path, monkeypatch):
    """r8-F1: the retry round's per-retried-unit write carries the count (an
    interrupt on the second retried unit leaves the first one's write on disk)."""
    import pytest
    from core import analyzer
    units = [{"id": "a:drift", "code": {"primary_code": "NEW"}}, {"id": "b:drift", "code": {"primary_code": "NEW"}}]
    out = _analyze_rows(tmp_path, monkeypatch, {"a:drift": "x=1", "b:drift": "x=1"}, units)
    reset_warning_state()
    msg = ("OpenAIAdapter returned an empty completion (no text or tool calls; finish_reason='length'); "
           "the output budget was consumed before any visible content (reasoning models spend it on hidden reasoning)")
    state = {"first_pass": 0, "retry": 0}

    def _fake(binding, unit, **kw):
        if state["first_pass"] < 2:
            state["first_pass"] += 1
            return {"unit_id": unit["id"], "finding": "error", "verdict": "ERROR", "error": msg,
                    "error_info": {"type": "empty_completion", "message": msg}}
        state["retry"] += 1
        if state["retry"] == 2:
            raise KeyboardInterrupt("on the second retried unit")
        return {"unit_id": unit["id"], "finding": "safe", "verdict": "SAFE", "security_classification": "safe"}
    monkeypatch.setattr(analyzer, "analyze_unit", _fake)
    with pytest.raises(KeyboardInterrupt):
        analyzer.run_analysis(str(tmp_path / "ds.json"), str(out), registry=_registry(), workers=1)
    reset_warning_state()
    s = json.loads((out / "analyze_checkpoints" / "_summary.json").read_text())
    assert s["phase"] == "in_progress" and s["completed"] == 1, s
    assert s.get("source_changed_not_restored") == 2, s


def test_the_agentic_retry_round_write_carries_the_count_in_flight(tmp_path, monkeypatch):
    """r8-F2: the agentic retry round's per-retried-unit write carries the
    count (two stale rows re-enhanced, both erroring transiently, the second
    retried unit interrupts)."""
    import pytest
    from utilities.llm import LLMRateLimitError
    _reset()
    enhancer = _enhancer()
    cp_dir = tmp_path / "enhance_checkpoints"
    cp_dir.mkdir()
    from core.checkpoint import save_checkpoint_under_lock
    for uid in ("a.c:f", "b.c:g"):
        save_checkpoint_under_lock(str(cp_dir), uid, {
            "id": uid, "context_key": "agent_context", "agent_context": {"security_classification": "safe"},
            "source_sha256": _sha("old")})
    state = {"first_pass": 0, "retry": 0}

    def agent(unit, index, binding, tracker, verbose):
        if state["first_pass"] < 2:
            state["first_pass"] += 1
            raise LLMRateLimitError("429 RESOURCE_EXHAUSTED. Retry later.")
        state["retry"] += 1
        if state["retry"] == 2:
            raise KeyboardInterrupt("on the second retried unit")
        unit["agent_context"] = {"security_classification": "safe"}
    monkeypatch.setattr(ce, "enhance_unit_with_agent", agent)
    dataset = {"units": [_unit("a.c:f", "new"), _unit("b.c:g", "new")]}
    (tmp_path / "a.json").write_text(json.dumps({"results": []}))
    with pytest.raises(KeyboardInterrupt):
        enhancer.enhance_dataset_agentic(dataset, analyzer_output_path=str(tmp_path / "a.json"),
                                         repo_path=None, workers=1, checkpoint_path=str(cp_dir))
    _reset()
    s = json.loads((cp_dir / "_summary.json").read_text())
    assert s["phase"] == "in_progress" and s["completed"] == 1, s
    assert s.get("source_changed_not_restored") == 2, s
