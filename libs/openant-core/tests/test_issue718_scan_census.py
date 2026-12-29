"""#718: the incomplete-scan census — the not-analyzed contract.

Every surface must distinguish, with per-reason counts, verified /
unreachable / not-analyzed-and-why. The unreachable population is already
carried (metadata.reachability_filter / pipeline_stats.reachable_units);
THIS battery pins the not-analyzed population — the ONE builder
(``core.scan_census``, the #644 shape) and its threading through the
analyzer (the drops + the error reasons + the no-verdict bucket), the
step report, and the envelope.
"""

import json
import sys
from pathlib import Path

_CORE_ROOT = Path(__file__).resolve().parents[1]
if str(_CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(_CORE_ROOT))




# ---------------------------------------------------------------------------
# the builder: the class shapes + the guards
# ---------------------------------------------------------------------------

def test_a_clean_scan_carries_no_census():
    """The #602 contract: a fully-analyzed scan emits NO key — never a
    fabricated zero-class census (the byte-identity of clean artifacts
    depends on the absence)."""
    from core.scan_census import build_not_analyzed_census
    assert build_not_analyzed_census() == {}
    assert build_not_analyzed_census(diff_filter=0, limit=0,
                                     error_breakdown={}, incomplete=0) == {}


def test_each_class_is_present_only():
    from core.scan_census import build_not_analyzed_census
    c = build_not_analyzed_census(diff_filter=3)
    assert c == {"diff_filter": 3}
    c = build_not_analyzed_census(limit=2)
    assert c == {"limit": 2}
    c = build_not_analyzed_census(incomplete=7)
    assert c == {"incomplete": 7}
    # a class set but zero does not land
    assert build_not_analyzed_census(diff_filter=3, limit=0) == {"diff_filter": 3}


def test_the_exploitable_filter_carries_the_unclassified_subcount():
    """The class-informed drop vs the coverage gap: the unclassified
    sub-count is the 'not analyzed, and why' core — present-only inside
    the class object."""
    from core.scan_census import build_not_analyzed_census
    c = build_not_analyzed_census(exploitable_filter=5,
                                   exploitable_unclassified=2)
    assert c == {"exploitable_filter": {"count": 5, "unclassified": 2}}
    # a filter whose every drop was classification-informed: no sub-key
    c = build_not_analyzed_census(exploitable_filter=5,
                                   exploitable_unclassified=0)
    assert c == {"exploitable_filter": {"count": 5}}


def test_the_errors_class_is_the_breakdown_sorted():
    from core.scan_census import build_not_analyzed_census
    c = build_not_analyzed_census(error_breakdown={"quota": 4, "api": 1,
                                                   "rate_limit": 2})
    assert c == {"errors": {"api": 1, "quota": 4, "rate_limit": 2}}


def test_hostile_counters_never_land():
    """The #697 F3 guard class: a bool is not a count; a non-int never
    lands; a negative never lands. The census never fabricates."""
    from core.scan_census import build_not_analyzed_census
    assert build_not_analyzed_census(diff_filter=True) == {}
    assert build_not_analyzed_census(diff_filter="3") == {}
    assert build_not_analyzed_census(limit=-2) == {}
    assert build_not_analyzed_census(
        error_breakdown={"quota": True, "api": "x", "rate_limit": -1}) == {}
    assert build_not_analyzed_census(incomplete=0.5) == {}


def test_the_reader_validates_the_shape():
    """census_from_step_summary: the inverse projection — a malformed or
    hostile summary reads as nothing to disclose, never a fabricated
    count."""
    from core.scan_census import census_from_step_summary
    good = {"not_analyzed": {"diff_filter": 3,
                             "exploitable_filter": {"count": 5, "unclassified": 2},
                             "limit": 1,
                             "errors": {"quota": 4},
                             "incomplete": 2}}
    assert census_from_step_summary(good) == good["not_analyzed"]
    # absent / non-dict / unknown classes / hostile values
    assert census_from_step_summary({}) == {}
    assert census_from_step_summary({"not_analyzed": "x"}) == {}
    assert census_from_step_summary(None) == {}
    hostile = {"not_analyzed": {"diff_filter": True, "limit": "9",
                                "errors": {"quota": "x"},
                                "exploitable_filter": {"count": -1},
                                "made_up": 5}}
    assert census_from_step_summary(hostile) == {}
    # the unknown class never round-trips
    mixed = {"not_analyzed": {"diff_filter": 3, "made_up": 5}}
    assert census_from_step_summary(mixed) == {"diff_filter": 3}


# ---------------------------------------------------------------------------
# the analyzer leg: the census through the REAL run_analysis
# ---------------------------------------------------------------------------

def _drive_run_analysis(tmp_path, monkeypatch, units, *, workers=1,
                        errors=None, limit=None, exploitable_filter=None,
                        name="out"):
    """The #800 drive pattern: the REAL run_analysis + StepCheckpoint,
    _process_unit monkeypatched (the error shapes ride the result dict
    the real call sites read), the REAL _summary_callback filing the
    error classes."""
    from core import analyzer
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({"units": units}))
    errors = errors or {}

    def fake_process_unit(binding, unit, i, json_corrector, app_context,
                          max_tokens=None):
        uid = unit["id"]
        if uid in errors:
            msg, info = errors[uid]
            result = {"unit_id": uid, "verdict": "ERROR",
                      "finding": "error", "error": msg, "error_info": info}
        else:
            result = {"unit_id": uid, "verdict": "SAFE", "finding": "safe"}
        return {"index": i, "result": result, "route_key": uid,
                "code_for_route": "", "finding": result["finding"],
                "elapsed": 0.01, "error": None, "worker": "w", "usage": {}}

    monkeypatch.setattr(analyzer, "_process_unit", fake_process_unit)
    monkeypatch.setattr(analyzer, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    run_dir = tmp_path / name
    result = analyzer.run_analysis(
        str(dataset_path), str(run_dir), registry=_FakeRegistry(),
        workers=workers, limit=limit,
        exploitable_filter=exploitable_filter)
    reset_warning_state()
    return result, run_dir


def test_the_analyzer_census_counts_the_mixed_population(
        tmp_path, monkeypatch):
    """THE falsifier shape, analyzer-level: a scan that drops units by
    the diff filter, the exploitable filter (some unclassified), the
    limit, AND fails units per-reason — the census names every class
    with its count, on AnalyzeResult AND in _summary.json."""
    units = [
        # the diff filter keeps only diff_selected units
        {"id": "f:in_diff_a", "code": "x=1", "diff_selected": True,
         "agent_context": {"security_classification": "exploitable"}},
        {"id": "f:in_diff_d", "code": "x=1", "diff_selected": True,
         "agent_context": {"security_classification": "exploitable"}},
        {"id": "f:in_diff_e", "code": "x=1", "diff_selected": True,
         "agent_context": {"security_classification": "exploitable"}},
        {"id": "f:in_diff_b", "code": "x=1", "diff_selected": True},
        {"id": "f:in_diff_c", "code": "x=1", "diff_selected": True,
         "agent_context": {"security_classification": "neutral"}},
        {"id": "f:out_diff", "code": "x=1"},
    ]
    errors = {
        # a quota 429 (the spend-gate class the issue names)
        "f:in_diff_a": ("Error code: 429 - quota exceeded",
                        {"type": "rate_limit", "kind": "quota"}),
        # a transient throttle (a DIFFERENT #800 class — the per-reason
        # breakdown must carry both)
        "f:in_diff_d": ("Error code: 429 - throttled",
                        {"type": "rate_limit", "kind": "throttle"}),
    }
    # exploitable_filter="all" keeps exploitable + vulnerable_internal:
    # a/d/e (exploitable) stay; in_diff_b (UNCLASSIFIED) drops with the
    # unclassified sub-count; in_diff_c (neutral) drops
    # classification-informed; then limit=2 truncates the 3 survivors to
    # 2 (a + d, the stable alphabetical order) — both carrying an error
    result, run_dir = _drive_run_analysis(
        tmp_path, monkeypatch, units, errors=errors, limit=2,
        exploitable_filter="all")

    c = result.not_analyzed
    assert c, "the mixed population produced no census"
    assert c.get("diff_filter") == 1, c
    ef = c.get("exploitable_filter")
    assert isinstance(ef, dict) and ef.get("count") == 2, c
    assert ef.get("unclassified") == 1, c
    assert c.get("limit") == 1, c  # the 3rd exploitable survivor truncated
    assert c.get("errors") == {"quota": 1, "rate_limit": 1}, c
    assert "incomplete" not in c  # the #293 bucket stays 0 here

    # the same census in _summary.json (the resume/monitor surface)
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert summary.get("not_analyzed") == c, summary


def test_the_clean_scan_writes_no_census_key(
        tmp_path, monkeypatch):
    """The byte-identity contract: a fully-analyzed scan (no filters, no
    errors) writes NO census key — on the result, in _summary.json,
    anywhere."""
    units = [{"id": "f:ok_a", "code": "x=1"},
             {"id": "f:ok_b", "code": "x=1"}]
    result, run_dir = _drive_run_analysis(tmp_path, monkeypatch, units)
    assert result.not_analyzed is None
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert "not_analyzed" not in summary
    assert "not_analyzed" not in result.to_dict()


def test_the_result_dict_carries_the_census_present_only():
    from core.schemas import AnalyzeResult, AnalysisMetrics
    r = AnalyzeResult(results_path="x", metrics=AnalysisMetrics(total=3))
    assert "not_analyzed" not in r.to_dict()
    r.not_analyzed = {"diff_filter": 1}
    assert r.to_dict()["not_analyzed"] == {"diff_filter": 1}


# ---------------------------------------------------------------------------
# the scan-level leg: the step report + the envelope
# ---------------------------------------------------------------------------

def _scan_with_stubbed_analysis(repo, out, monkeypatch, not_analyzed):
    """The #714 hermetic drive: the offline registry + parse/analysis
    stubbed; the stub's AnalyzeResult carries the census so the REAL
    step-report write and the REAL build_pipeline_output thread it."""
    from pathlib import Path as _P
    import utilities.llm as llm_mod
    import core.parser_adapter as parser_adapter
    import core.analyzer as analyzer_mod
    import core.tracking as tracking
    from core.schemas import AnalyzeResult, AnalysisMetrics

    monkeypatch.setattr(
        llm_mod, "probe_registry_or_raise", lambda *a, **k: None,
        raising=True)
    _orig = llm_mod.resolve_llm_config
    monkeypatch.setattr(
        llm_mod, "resolve_llm_config",
        lambda cf, name: _orig(cf, None), raising=True)

    class _ParseResult:
        def __init__(self, output_dir):
            self.dataset_path = str(_P(output_dir) / "dataset.json")
            self.analyzer_output_path = str(_P(output_dir) / "analyzer.json")
            self.units_count = 1
            self.language = "python"
            self.processing_level = "reachable"

    def _fake_parse(*, output_dir, **kwargs):
        pr = _ParseResult(output_dir)
        _P(pr.dataset_path).write_text('{"units": []}')
        _P(pr.analyzer_output_path).write_text("{}")
        return pr

    metrics = AnalysisMetrics(total=3, safe=2, errors=1)

    def _fake_analysis(*, output_dir, **kwargs):
        rp = str(_P(output_dir) / "results.json")
        _P(rp).write_text(json.dumps({"results": []}))
        r = AnalyzeResult(results_path=rp, metrics=metrics)
        r.not_analyzed = not_analyzed or None
        return r

    monkeypatch.setattr(parser_adapter, "parse_repository", _fake_parse)
    monkeypatch.setattr(analyzer_mod, "run_analysis", _fake_analysis)
    tracking.reset_tracking()

    from core import scanner
    return scanner.scan_repository(
        repo_path=repo, output_dir=out,
        generate_context=False, enhance=False, verify=False,
        generate_report=False, dynamic_test=False)


def test_the_step_report_and_envelope_carry_the_census(
        tmp_path, monkeypatch):
    """The surfaces: a scan whose analyze phase returns a census carries
    it in the analyze step report's summary AND in
    pipeline_output.json.pipeline_stats (the file every downstream
    surface reads)."""
    import os
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, "a.py"), "w") as fh:
        fh.write("def f(): pass\n")
    out = str(tmp_path / "out")
    os.makedirs(out)
    census = {
        "diff_filter": 2,
        "exploitable_filter": {"count": 4, "unclassified": 3},
        "limit": 1,
        "errors": {"quota": 2, "rate_limit": 1},
        "incomplete": 1,
    }
    _scan_with_stubbed_analysis(repo, out, monkeypatch, census)

    # the step report
    with open(os.path.join(out, "analyze.report.json")) as fh:
        sr = json.load(fh)
    assert sr["summary"]["not_analyzed"] == census, sr["summary"]

    # the envelope
    with open(os.path.join(out, "pipeline_output.json")) as fh:
        po = json.load(fh)
    stats = po["pipeline_stats"]
    assert stats["not_analyzed"] == census, stats


def test_the_clean_scan_surfaces_stay_byte_identical_shaped(
        tmp_path, monkeypatch):
    """The clean counterpart: no census key on either surface (a clean
    scan's artifacts keep their pre-#718 shape)."""
    import os
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, "a.py"), "w") as fh:
        fh.write("def f(): pass\n")
    out = str(tmp_path / "out")
    os.makedirs(out)
    _scan_with_stubbed_analysis(repo, out, monkeypatch, None)

    with open(os.path.join(out, "analyze.report.json")) as fh:
        sr = json.load(fh)
    assert "not_analyzed" not in sr["summary"]
    with open(os.path.join(out, "pipeline_output.json")) as fh:
        po = json.load(fh)
    assert "not_analyzed" not in po["pipeline_stats"]


# ---------------------------------------------------------------------------
# the r1 remediation pins
# ---------------------------------------------------------------------------

def test_the_enhance_side_drops_are_stamped_and_merged(tmp_path, monkeypatch):
    """F2 (the r1 catch): the DEFAULT scan path truncates and diff-filters
    in ENHANCE — the enhancer stamps its drops into the enhanced
    dataset's metadata, and the analyzer MERGES them with its own (its
    own diff/limit counters are zero on the already-narrowed population,
    so without the merge a --limit scan read as fully analyzed on every
    surface)."""
    from core import enhancer as enh
    import utilities.context_enhancer as _ce
    import utilities.llm as _llm_mod
    from utilities.llm import PhaseBinding

    class _FakeAdapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

        def validate(self, model):
            pass

    class _StubRegistry:
        config_name = "openant-default"

        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_FakeAdapter(),
                                model="claude-test", provider_name="anthropic")

    _received = {}

    class _DummyEnhancer:
        def __init__(self, **kw):
            pass

        def enhance_dataset(self, dataset, progress_callback=None, **kw):
            _received["units"] = len(dataset.get("units", []))
            return dataset

        def enhance_dataset_agentic(self, dataset, **kw):
            _received["units"] = len(dataset.get("units", []))
            return dataset

    # the enhance leg: 10 units, 3 diff-selected, --limit 2
    units = [{"id": f"f:{i}", "code": "x=1", "diff_selected": i < 3}
             for i in range(10)]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({"units": units, "metadata": {}}))
    monkeypatch.setattr(enh, "configure_rate_limiter", lambda **k: None)
    monkeypatch.setattr(enh, "load_config_file", lambda *a, **k: object())
    monkeypatch.setattr(enh, "resolve_llm_config", lambda *a, **k: object())
    monkeypatch.setattr(enh, "build_phase_registry",
                        lambda *a, **k: _StubRegistry())
    monkeypatch.setattr(_llm_mod, "probe_registry_or_raise",
                        lambda *a, **k: None)
    monkeypatch.setattr(_ce, "ContextEnhancer", _DummyEnhancer)

    enhanced_path = tmp_path / "enhanced.json"
    enh.enhance_dataset(
        dataset_path=str(dataset_path), output_path=str(enhanced_path),
        mode="single-shot", limit=2)

    # the enhancer received exactly the 2 diff-selected survivors
    assert _received["units"] == 2, _received
    enhanced = json.loads(enhanced_path.read_text())
    stamped = enhanced.get("metadata", {}).get("not_analyzed")
    assert stamped == {"diff_filter": 7, "limit": 1}, stamped

    # the analyzer's own counters on the NARROWED population are zero —
    # the merge is what carries the inherited classes through
    result, _ = _drive_run_analysis(
        tmp_path, monkeypatch, enhanced["units"], name="out_merged")
    assert result.not_analyzed is None, (
        "the analyzer's OWN counters must be zero on the narrowed "
        "population — the merge is what carries the inherited classes")
    from core.scan_census import merge_census
    merged = merge_census(stamped, {})
    assert merged == {"diff_filter": 7, "limit": 1}, merged
    # the merge: diff_filter OWN-WHEN-NONZERO (the r2-F1 semantics — the
    # analyzer's own count is authoritative when its filter fired), limit
    # sums (the sides drop disjoint units)
    both = merge_census({"diff_filter": 7, "limit": 1},
                        {"diff_filter": 2, "limit": 3})
    assert both == {"diff_filter": 2, "limit": 4}, both


def test_the_analyzer_merges_the_inherited_census(tmp_path, monkeypatch):
    """The analyzer's end of F2: a dataset whose metadata carries an
    inherited not_analyzed block — the final census on AnalyzeResult and
    in _summary.json is the MERGED shape (the inherited drops + the
    run's own errors)."""
    from core import analyzer as analyzer_mod

    units = [{"id": "f:a", "code": "x=1"}, {"id": "f:b", "code": "x=1"}]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({
        "units": units,
        "metadata": {"not_analyzed": {"diff_filter": 4, "limit": 2}}}))
    errors = {"f:a": ("Error code: 429 - quota exceeded",
                      {"type": "rate_limit", "kind": "quota"})}
    # drive with the dataset path overridden: reuse the helper's shape
    from utilities.llm_client import reset_warning_state
    reset_warning_state()

    def fake_process_unit(binding, unit, i, json_corrector, app_context,
                          max_tokens=None):
        uid = unit["id"]
        if uid in errors:
            msg, info = errors[uid]
            result = {"unit_id": uid, "verdict": "ERROR",
                      "finding": "error", "error": msg, "error_info": info}
        else:
            result = {"unit_id": uid, "verdict": "SAFE", "finding": "safe"}
        return {"index": i, "result": result, "route_key": uid,
                "code_for_route": "", "finding": result["finding"],
                "elapsed": 0.01, "error": None, "worker": "w", "usage": {}}

    monkeypatch.setattr(analyzer_mod, "_process_unit", fake_process_unit)
    monkeypatch.setattr(analyzer_mod, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    run_dir = tmp_path / "out_inherited"
    result = analyzer_mod.run_analysis(
        str(dataset_path), str(run_dir), registry=_FakeRegistry(), workers=1)
    reset_warning_state()

    assert result.not_analyzed == {
        "diff_filter": 4, "limit": 2, "errors": {"quota": 1}}, (
        result.not_analyzed)
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert summary.get("not_analyzed") == result.not_analyzed


def test_the_negative_limit_counts_the_real_drop(tmp_path, monkeypatch):
    """F5 (the r1 catch): a negative --limit drops exactly the slice's
    tail — the census counts before-minus-after, never
    len - min(len, limit) (which miscounted len+1)."""
    from core.scan_census import build_not_analyzed_census
    from core.analyzer import _apply_limit
    units = [{"id": f"f:{i}", "code": "x=1"} for i in range(5)]
    kept = _apply_limit(units, -1)
    assert len(kept) == 4  # the slice drops exactly one
    # the census site's arithmetic is the same before-minus-after shape;
    # pin it through the builder's guard: a negative never lands
    assert build_not_analyzed_census(limit=5 - len(kept)) == {"limit": 1}


def test_the_scan_report_carries_the_census(tmp_path, monkeypatch):
    """F7 (the r1 catch): scan.report.json — the operator's aggregate —
    carries the census (present-only, sourced from the analyze step
    report's summary)."""
    import os
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, "a.py"), "w") as fh:
        fh.write("def f(): pass\n")
    out = str(tmp_path / "out")
    os.makedirs(out)
    census = {"diff_filter": 2, "errors": {"quota": 1}}
    _scan_with_stubbed_analysis(repo, out, monkeypatch, census)
    with open(os.path.join(out, "scan.report.json")) as fh:
        agg = json.load(fh)
    assert agg["summary"]["not_analyzed"] == census, agg["summary"].keys()


def test_the_clean_scan_report_gains_no_key(tmp_path, monkeypatch):
    import os
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, "a.py"), "w") as fh:
        fh.write("def f(): pass\n")
    out = str(tmp_path / "out")
    os.makedirs(out)
    _scan_with_stubbed_analysis(repo, out, monkeypatch, None)
    with open(os.path.join(out, "scan.report.json")) as fh:
        agg = json.load(fh)
    assert "not_analyzed" not in agg["summary"]


def test_the_human_summary_block_renders_the_census():
    """F8 (the r1 catch): the deterministic Pipeline Statistics block —
    a mixed-population scan renders the per-reason line; a clean scan
    renders nothing new."""
    from report.generator import _summary_statistics_block
    dirty = _summary_statistics_block({
        "pipeline_stats": {
            "parsed_units": 10, "units_analyzed": 2, "total_units": 2,
            "not_analyzed": {"diff_filter": 4, "limit": 2,
                             "exploitable_filter": {"count": 1,
                                                    "unclassified": 1},
                             "errors": {"quota": 1}, "incomplete": 0}}})
    assert "Not analyzed:" in dirty, dirty
    for want in ("diff filter: 4", "limit truncation: 2",
                 "exploitable filter 1 (1 unclassified)", "errored (quota: 1)"):
        assert want in dirty, (want, dirty)
    clean = _summary_statistics_block({
        "pipeline_stats": {"parsed_units": 3, "units_analyzed": 3}})
    assert "Not analyzed" not in clean


def test_the_standalone_analyze_step_report_carries_the_census(
        tmp_path, monkeypatch):
    """F3 (the r1 catch): the standalone `openant analyze` step report —
    the ONLY path where --exploitable fires — carries the census."""
    import argparse
    from core.schemas import AnalyzeResult, AnalysisMetrics

    census = {"exploitable_filter": {"count": 3, "unclassified": 2},
              "errors": {"quota": 1}}
    result = AnalyzeResult(results_path=str(tmp_path / "r.json"),
                           metrics=AnalysisMetrics(total=3, safe=2, errors=1))
    result.not_analyzed = census

    import openant.cli as cli
    # cmd_analyze imports run_analysis lazily in-function: patch the
    # analyzer MODULE the lazy import resolves from
    from core import analyzer as _analyzer_mod
    monkeypatch.setattr(_analyzer_mod, "run_analysis", lambda **kw: result)

    args = argparse.Namespace(
        output=str(tmp_path / "out"),
        dataset=str(tmp_path / "dataset.json"),
        analyzer_output=None, app_context=None, repo_path=None,
        llm_config=None, verify=False, backoff=30, limit=None,
        exploitable_all=True, exploitable_only=False, workers=1,
        checkpoint=None)
    (tmp_path / "dataset.json").write_text(json.dumps({"units": []}))
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        cli.cmd_analyze(args)
    with open(str(tmp_path / "out" / "analyze.report.json")) as fh:
        sr = json.load(fh)
    assert sr["summary"]["not_analyzed"] == census, sr["summary"]


def test_the_default_diff_path_never_double_counts(tmp_path, monkeypatch):
    """F1 (the r2 catch): the DEFAULT incremental scan (enhance on, no
    --limit) — the enhancer's diff filter is LOCAL-ONLY (the real
    ContextEnhancer returns the dataset with ALL units intact so
    cross-unit context lookup spans the full set), so the analyzer
    re-runs its diff filter over the identical markers. The merge's
    diff_filter class is OWN-WHEN-NONZERO: 7 stamped + 7 re-seen must
    report 7, never 14 (a census that misstates coverage — the exact
    class #718 exists to close)."""
    from core.scan_census import merge_census
    # the executed shape: the enhancer stamped 7; the analyzer's own
    # filter re-counted the same 7 over the identical population
    merged = merge_census({"diff_filter": 7}, {"diff_filter": 7})
    assert merged == {"diff_filter": 7}, merged
    # the limit-narrowed leg: the analyzer's own diff filter drops 0 —
    # the inherited count carries through
    merged = merge_census({"diff_filter": 7, "limit": 1}, {})
    assert merged == {"diff_filter": 7, "limit": 1}, merged
    # the analyzer-only leg (no enhance ran): its own count stands
    merged = merge_census({}, {"diff_filter": 3})
    assert merged == {"diff_filter": 3}, merged
    # the limit class still SUMS (the sides drop disjoint units)
    merged = merge_census({"limit": 1}, {"limit": 3})
    assert merged == {"limit": 4}, merged


def test_the_chained_enhance_keeps_the_upstream_stamp(tmp_path, monkeypatch):
    """D1 (the r3 catch): a second enhance over an already-narrowed
    enhanced dataset MERGES its drops with the inherited block — never
    overwrites (the upstream drops would be lost: a 10-unit scan whose
    census says 1 skipped when 9 were)."""
    from core import enhancer as enh
    import utilities.context_enhancer as _ce
    import utilities.llm as _llm_mod
    from utilities.llm import PhaseBinding

    class _FakeAdapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

        def validate(self, model):
            pass

    class _StubRegistry:
        config_name = "openant-default"

        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_FakeAdapter(),
                                model="claude-test", provider_name="anthropic")

    class _DummyEnhancer:
        def __init__(self, **kw):
            pass

        def enhance_dataset(self, dataset, progress_callback=None, **kw):
            return dataset

        def enhance_dataset_agentic(self, dataset, **kw):
            return dataset

    # the first enhance's output: narrowed by --limit, the stamp carrying
    # its diff+limit drops. THREE units + the second --limit 1: the
    # second enhance's OWN limit drop (2) is non-zero, so the stamp
    # branch fires and the merge must keep the upstream (the r4 catch:
    # the first draft fed 1 unit with limit=1 — the own drop was 0, the
    # stamp branch never entered, and the pin passed on the PRE-fix code)
    dp = tmp_path / "enhanced1.json"
    dp.write_text(json.dumps({
        "units": [{"id": f"f:{i}", "code": "x=1"} for i in range(3)],
        "metadata": {"not_analyzed": {"diff_filter": 7, "limit": 2}}}))
    monkeypatch.setattr(enh, "configure_rate_limiter", lambda **k: None)
    monkeypatch.setattr(enh, "load_config_file", lambda *a, **k: object())
    monkeypatch.setattr(enh, "resolve_llm_config", lambda *a, **k: object())
    monkeypatch.setattr(enh, "build_phase_registry",
                        lambda *a, **k: _StubRegistry())
    monkeypatch.setattr(_llm_mod, "probe_registry_or_raise",
                        lambda *a, **k: None)
    monkeypatch.setattr(_ce, "ContextEnhancer", _DummyEnhancer)

    out = tmp_path / "enhanced2.json"
    enh.enhance_dataset(dataset_path=str(dp), output_path=str(out),
                        mode="single-shot", limit=1)
    stamped = json.loads(out.read_text()).get("metadata", {}).get("not_analyzed")
    # the merge: the own limit drop (3 -> 1 = 2) SUMS with the upstream
    # 2; the upstream diff_filter 7 carries (no diff markers here — the
    # inherited count stands). At the PRE-fix head this asserted shape
    # was {'limit': 2} — the upstream lost.
    assert stamped == {"diff_filter": 7, "limit": 4}, stamped


def test_the_in_progress_write_carries_the_census(tmp_path, monkeypatch):
    """The af07f9b3 write site (the in-progress _summary.json write): a
    run that dies MID-LOOP (after the first callback) leaves the
    in-progress summary as the on-disk state — it must carry the census
    (the operator reading the partial run sees the drop classes)."""
    import pytest as _pytest
    from core import analyzer as analyzer_mod
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    units = [{"id": "f:a", "code": "x=1", "diff_selected": True},
             {"id": "f:b", "code": "x=1", "diff_selected": True},
             {"id": "f:c", "code": "x=1"}]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({"units": units}))
    run_dir = tmp_path / "out"

    class _Boom(Exception):
        pass

    _calls = {"n": 0}

    def fake_process_unit(binding, unit, i, json_corrector, app_context,
                          max_tokens=None):
        _calls["n"] += 1
        if _calls["n"] >= 2:
            raise _Boom("the mid-loop death")
        result = {"unit_id": unit["id"], "verdict": "SAFE", "finding": "safe"}
        return {"index": i, "result": result, "route_key": unit["id"],
                "code_for_route": "", "finding": "safe",
                "elapsed": 0.01, "error": None, "worker": "w", "usage": {}}

    monkeypatch.setattr(analyzer_mod, "_process_unit", fake_process_unit)
    monkeypatch.setattr(analyzer_mod, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    with _pytest.raises(_Boom):
        analyzer_mod.run_analysis(str(dataset_path), str(run_dir),
                                  registry=_FakeRegistry(), workers=1)
    reset_warning_state()
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert summary.get("phase") == "in_progress"
    # THE census: the diff_filter drop (3 units, 2 selected: 1 dropped) is
    # visible in the MID-RUN state
    assert summary.get("not_analyzed", {}).get("diff_filter") == 1, summary


def test_the_done_write_carries_the_census(tmp_path, monkeypatch):
    """The 9e9292de write site (the done write): the final _summary.json
    carries phase=done AND the merged census together."""
    from core import analyzer as analyzer_mod
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    units = [{"id": "f:a", "code": "x=1", "diff_selected": True},
             {"id": "f:b", "code": "x=1", "diff_selected": True}]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({
        "units": units,
        "metadata": {"not_analyzed": {"limit": 3}}}))
    run_dir = tmp_path / "out"

    def fake_process_unit(binding, unit, i, json_corrector, app_context,
                          max_tokens=None):
        result = {"unit_id": unit["id"], "verdict": "SAFE", "finding": "safe"}
        return {"index": i, "result": result, "route_key": unit["id"],
                "code_for_route": "", "finding": "safe",
                "elapsed": 0.01, "error": None, "worker": "w", "usage": {}}

    monkeypatch.setattr(analyzer_mod, "_process_unit", fake_process_unit)
    monkeypatch.setattr(analyzer_mod, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    analyzer_mod.run_analysis(str(dataset_path), str(run_dir),
                              registry=_FakeRegistry(), workers=1)
    reset_warning_state()
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert summary.get("phase") == "done"
    # THE merged census rides the done write: the inherited limit 3
    assert summary.get("not_analyzed", {}).get("limit") == 3, summary


def test_the_initial_write_carries_the_census(tmp_path, monkeypatch):
    """The 94f7cf2b write site (the INITIAL _summary.json write, before
    any callback): a run killed before the first unit completes leaves
    the initial write as the ONLY on-disk state — it must carry the
    census (the r1-F4 shape: the operator reading a dead run's summary
    sees the drop classes)."""
    import pytest as _pytest
    from core import analyzer as analyzer_mod
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    units = [{"id": "f:a", "code": "x=1", "diff_selected": True},
             {"id": "f:b", "code": "x=1", "diff_selected": True},
             {"id": "f:c", "code": "x=1"}]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({"units": units}))
    run_dir = tmp_path / "out"

    class _Boom(Exception):
        pass

    def fake_process_unit(binding, unit, i, json_corrector, app_context,
                          max_tokens=None):
        raise _Boom("the before-first-completion death")

    monkeypatch.setattr(analyzer_mod, "_process_unit", fake_process_unit)
    monkeypatch.setattr(analyzer_mod, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    with _pytest.raises(_Boom):
        analyzer_mod.run_analysis(str(dataset_path), str(run_dir),
                                  registry=_FakeRegistry(), workers=1)
    reset_warning_state()
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert summary.get("completed") == 0
    # THE census: the diff_filter drop visible in the DEAD-run state
    assert summary.get("not_analyzed", {}).get("diff_filter") == 1, summary


def test_the_retry_loop_write_carries_the_census(tmp_path, monkeypatch):
    """The r7-F1 catch (the push-gate's own standard, applied to the
    FOURTH write site): the retry-loop's in-progress write — the one
    that fires after each SUCCESSFUL retry. The discriminating death
    shape: unit a's retry SUCCEEDS (the retry write fires — the census
    must be on disk), then unit b's retry DIES (the on-disk state is
    unit a's retry write). With the write muted, the operator reading
    the died-in-retry state sees no drop classes."""
    import pytest as _pytest
    from core import analyzer as analyzer_mod
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    units = [{"id": "f:a", "code": "x=1", "diff_selected": True},
             {"id": "f:b", "code": "x=1", "diff_selected": True},
             {"id": "f:c", "code": "x=1"}]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps({"units": units}))
    run_dir = tmp_path / "out"

    class _Boom(Exception):
        pass

    _calls = {"n": 0}

    def process_unit_with_retry_death(binding, unit, i, json_corrector,
                                      app_context, max_tokens=None):
        _calls["n"] += 1
        # calls 1-2: the main pass — BOTH units error transiently
        # (retryable); call 3: unit a's retry SUCCEEDS (the retry write
        # fires); call 4: unit b's retry DIES (the on-disk state is the
        # retry write from call 3)
        if _calls["n"] <= 2:
            result = {"unit_id": unit["id"], "verdict": "ERROR",
                      "finding": "error",
                      "error": "Error: connection reset",
                      "error_info": {"type": "connection"}}
        else:
            if _calls["n"] == 4:
                raise _Boom("the in-retry-loop death")
            result = {"unit_id": unit["id"], "verdict": "SAFE",
                      "finding": "safe"}
        return {"index": i, "result": result, "route_key": unit["id"],
                "code_for_route": "", "finding": result["finding"],
                "elapsed": 0.01, "error": None, "worker": "w", "usage": {}}

    monkeypatch.setattr(analyzer_mod, "_process_unit", process_unit_with_retry_death)
    monkeypatch.setattr(analyzer_mod, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    # the connection errors arm the GLOBAL rate limiter and the retry
    # pass sleeps on it (the hang the first draft hit) — neutralize the
    # wait so the retry fires immediately
    from utilities.rate_limiter import get_rate_limiter
    get_rate_limiter().reset()
    monkeypatch.setattr(get_rate_limiter(), "wait_if_needed", lambda: None)
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    with _pytest.raises(_Boom):
        analyzer_mod.run_analysis(str(dataset_path), str(run_dir),
                                  registry=_FakeRegistry(), workers=1)
    get_rate_limiter().reset()
    reset_warning_state()
    summary = json.loads(
        (run_dir / "analyze_checkpoints" / "_summary.json").read_text())
    assert summary.get("phase") == "in_progress"
    # THE census: the diff_filter drop visible in the died-in-retry state
    # (the LAST write is unit a's SUCCESSFUL retry write)
    assert summary.get("not_analyzed", {}).get("diff_filter") == 1, summary



# ---------------------------------------------------------------------------
# B1 (the PR#890 review catch): the TERMINAL scan-status summary
# ---------------------------------------------------------------------------

def test_the_terminal_scan_summary_states_the_census(
        tmp_path, monkeypatch, capsys):
    """B1: the surface #718 names FIRST ("the scan status") — the
    `SCAN COMPLETE` block an operator actually watches. Before this, a
    scan that dropped 4 + 1 + 1 units and errored 3 printed only
    "Units analyzed: 3", byte-identical to a 3-unit repo analyzed in
    full: the issue's own falsifier, live on its own named surface."""
    import os
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, "a.py"), "w") as fh:
        fh.write("def f(): pass\n")
    out = str(tmp_path / "out")
    os.makedirs(out)
    census = {
        "diff_filter": 4,
        "exploitable_filter": {"count": 1, "unclassified": 1},
        "limit": 1,
        "errors": {"context_overflow": 1, "quota": 2},
        "incomplete": 1,
    }
    _scan_with_stubbed_analysis(repo, out, monkeypatch, census)
    err = capsys.readouterr().err
    block = err[err.index("SCAN COMPLETE"):]
    assert "Not analyzed:" in block, block
    # every class, with its count — on the terminal, not only in the JSON
    for want in ("diff filter: 4", "exploitable filter 1 (1 unclassified)",
                 "limit truncation: 1",
                 "errored (context_overflow: 1, quota: 2)",
                 "no verdict: 1"):
        assert want in block, (want, block)
    # and the line rides WITH the coverage number it qualifies
    assert block.index("Units analyzed:") < block.index("Not analyzed:")
    assert block.index("Not analyzed:") < block.index("Vulnerable:")


def test_the_clean_terminal_scan_summary_gains_no_line(
        tmp_path, monkeypatch, capsys):
    """The present-only counterpart (the #602 contract): a fully-analyzed
    scan's terminal block gains NOTHING — no fabricated zero, no empty
    "Not analyzed:" tail."""
    import os
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    with open(os.path.join(repo, "a.py"), "w") as fh:
        fh.write("def f(): pass\n")
    out = str(tmp_path / "out")
    os.makedirs(out)
    _scan_with_stubbed_analysis(repo, out, monkeypatch, None)
    block = capsys.readouterr().err
    block = block[block.index("SCAN COMPLETE"):]
    assert "Not analyzed" not in block, block


def test_the_terminal_summary_never_fabricates_from_a_hostile_summary(
        monkeypatch, capsys):
    """The reader, not the writer, is the guard: a hand-edited step
    summary (negatives, bools, a non-dict census, an unknown class) makes
    the terminal print NOTHING, never a fabricated count."""
    from core import scanner
    from core.schemas import ScanResult, AnalysisMetrics

    for hostile in (
            {"not_analyzed": {"diff_filter": -3, "limit": True,
                              "errors": {"quota": -1}, "made_up": 9}},
            {"not_analyzed": []},
            {"not_analyzed": {"errors": {}}},
            {},
    ):
        r = ScanResult(output_dir="/tmp/x",
                       metrics=AnalysisMetrics(total=3))
        r.step_reports = [{"step": "analyze", "summary": hostile}]
        scanner._print_summary(r)
        block = capsys.readouterr().err
        assert "Not analyzed" not in block, (hostile, block)


def test_the_terminal_wording_matches_the_human_summary_block():
    """The anti-drift pin: the terminal renderer and the human summary's
    "Pipeline Statistics" block state the SAME reason list in the SAME
    words for the SAME census — the two must never diverge into two
    different stories about one scan."""
    from core.scan_census import format_census_human
    from report.generator import _summary_statistics_block
    census = {"diff_filter": 4,
              "exploitable_filter": {"count": 1, "unclassified": 1},
              "limit": 2, "errors": {"context_overflow": 1, "quota": 1},
              "incomplete": 1}
    line = format_census_human(census)
    block = _summary_statistics_block({"pipeline_stats":
                                       {"not_analyzed": census}})
    assert f"- Not analyzed: {line}\n" in block, (line, block)
    assert format_census_human({}) == ""
    assert format_census_human(None) == ""
