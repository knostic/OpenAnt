"""#726: the scan status contract is consistent across its surfaces.

Before #726 a step that RAISED and whose failure the scan survived was
written as ``status: "skipped"`` — so a hard failure read as a skip (a skip
outranks only success in the aggregate rank, a tier below ``partial``),
the step appeared in both ``steps_completed`` and ``steps_skipped``, a
missing step report ranked as success, and the envelope's vulnerable count
carried no stage (it is the pre-dedup analyze-stage count; the post-dedup
count lives in pipeline_output.json).

The witnesses drive the REAL aggregate writer over step reports the REAL
``step_context`` wrote, and the REAL scanner for the app-context failure.
"""
import json
import pathlib
import sys


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from core import scanner  # noqa: E402
from core.schemas import AnalysisMetrics, ScanResult  # noqa: E402
from core.step_report import step_context  # noqa: E402


def _result(tmp_path, **kw):
    metrics = AnalysisMetrics(total=10, vulnerable=29, bypassable=0, inconclusive=0, protected=0, safe=1, errors=0)
    return ScanResult(output_dir=str(tmp_path), units_count=10, language="python", metrics=metrics, **kw)


def _write(tmp_path, reports, result=None):
    return scanner._write_scan_report(str(tmp_path), result or _result(tmp_path), reports, repo_path=str(tmp_path / "repo"))


def _sr(step, status, errors=()):
    return {"step": step, "status": status, "errors": list(errors), "cost_usd": 0.0, "duration_seconds": 1.0,
            "token_usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}


# --- leg 1: a failed step is a failure, not a skip -----------------------------

def test_a_failed_step_report_reads_error_and_the_scan_status_follows(tmp_path):
    """The REAL step writer: a step that raised inside its block and was
    caught writes ``error`` with the failure in its errors — and the
    aggregate ranks it above partial."""
    with step_context("app-context", str(tmp_path)) as ctx:
        try:
            raise RuntimeError("classifier said unsupported")
        except Exception as e:
            scanner._record_step_failure(ctx, scanner.ScanResult(output_dir=str(tmp_path)), "app-context", e)
    report = json.loads((tmp_path / "app-context.report.json").read_text())
    assert report["status"] == "error", report
    assert any("classifier said unsupported" in e for e in report["errors"]), report
    assert report["summary"]["failed"] is True and report["summary"]["continued"] is True
    agg = json.loads(pathlib.Path(_write(tmp_path, [report, _sr("parse", "success")])).read_text())
    assert agg["status"] == "error", agg
    assert any("classifier said unsupported" in e for e in agg["errors"]), agg


def _install_offline(monkeypatch, tmp_path):
    """An offline parse -> analyze -> report scaffold (the #268 test's shape):
    every LLM-bearing stage is stubbed; only the app-context step runs for
    real, and it is made to raise."""
    import core.parser_adapter as parser_adapter
    import core.analyzer as analyzer
    import core.reporter as reporter
    import core.tracking as tracking
    import utilities.llm as llm_mod
    monkeypatch.setattr(llm_mod, "probe_registry_or_raise", lambda *a, **k: None)
    orig = llm_mod.resolve_llm_config
    monkeypatch.setattr(llm_mod, "resolve_llm_config", lambda cf, name: orig(cf, None))

    class _ParseResult:
        def __init__(self, output_dir):
            self.dataset_path = str(tmp_path / "out" / "dataset.json")
            self.analyzer_output_path = str(tmp_path / "out" / "analyzer.json")
            self.units_count = 3
            self.language = "python"
            self.processing_level = "all"

    def _fake_parse(*, output_dir, **kwargs):
        pr = _ParseResult(output_dir)
        pathlib.Path(pr.dataset_path).write_text('{"units": [], "metadata": {}}')
        pathlib.Path(pr.analyzer_output_path).write_text("{}")
        return pr
    metrics = AnalysisMetrics(total=3, vulnerable=1, bypassable=0, inconclusive=0, protected=0, safe=2, errors=0)

    class _AnalyzeResult:
        def __init__(self, output_dir):
            self.results_path = str(tmp_path / "out" / "results.json")
            pathlib.Path(self.results_path).write_text("[]")
            self.metrics = metrics

    monkeypatch.setattr(parser_adapter, "parse_repository", _fake_parse)
    monkeypatch.setattr(analyzer, "run_analysis", lambda *, output_dir, **kw: _AnalyzeResult(output_dir))
    monkeypatch.setattr(reporter, "build_pipeline_output",
                        lambda *, results_path, output_path, **kw: (pathlib.Path(output_path).write_text("{}"), output_path)[1])
    tracking.reset_tracking()


def test_a_failed_app_context_step_in_the_real_scan_reads_error(tmp_path, monkeypatch):
    """The REAL scanner path the campaign hit: the app-context step raises,
    the scan continues, the step report says ``error`` (not ``skipped``),
    the scan status is ``error``, and the step is in the bare skipped list
    with the ``failed`` reason beside it."""
    _install_offline(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    monkeypatch.setattr(scanner, "generate_application_context",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("unsupported: no build system")))
    result = scanner.scan_repository(repo_path=str(tmp_path), output_dir=str(tmp_path / "out"),
                                     generate_context=True, enhance=False, verify=False,
                                     generate_report=False, dynamic_test=False, processing_level="all")
    assert result is not None
    report = json.loads((tmp_path / "out" / "app-context.report.json").read_text())
    assert report["status"] == "error", report
    assert result.skipped_step_reasons["app-context"] == "failed"
    assert "app-context" in result.skipped_steps
    assert result.scan_status == "error", result.scan_status
    agg = json.loads((tmp_path / "out" / "scan.report.json").read_text())
    assert agg["status"] == "error"
    assert "app-context" not in agg["summary"]["steps_completed"]
    assert "app-context" in agg["summary"]["steps_skipped"]


# --- leg 2: a skipped step appears in one list only ---------------------------

def test_a_skipped_step_is_not_listed_as_completed(tmp_path):
    reports = [_sr("parse", "success"), _sr("app-context", "skipped"), _sr("verify", "partial")]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports, _result(tmp_path, skipped_steps=["app-context"],
                                                                   skipped_step_reasons={"app-context": "not_requested"}))).read_text())
    s = agg["summary"]
    assert s["steps_completed"] == ["parse", "verify"], s
    assert s["steps_skipped"] == ["app-context"]
    assert s["steps_skipped_reasons"] == {"app-context": "not_requested"}


def test_a_failed_step_is_in_the_skipped_list_only_with_its_reason(tmp_path):
    reports = [_sr("parse", "success"), _sr("enhance", "error", ["quota"])]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports, _result(tmp_path, skipped_steps=["enhance"],
                                                                   skipped_step_reasons={"enhance": "failed"}))).read_text())
    assert agg["summary"]["steps_completed"] == ["parse"]
    assert agg["summary"]["steps_skipped"] == ["enhance"]
    assert agg["summary"]["steps_skipped_reasons"] == {"enhance": "failed"}
    assert agg["status"] == "error"


# --- leg 3: the vulnerable count names its stage ------------------------------

def test_the_scan_summary_names_the_stage_of_the_vulnerable_count(tmp_path):
    agg = json.loads(pathlib.Path(_write(tmp_path, [_sr("parse", "success")])).read_text())
    s = agg["summary"]
    assert s["vulnerable_count_stage"] == "analyze-stage (vulnerable-only, pre-verify, pre-dedup)"
    assert "vulnerable-only" in s["metrics_stage"] and "pipeline_output.json" in s["metrics_stage"]
    assert s["metrics"]["vulnerable"] == 29
    assert "vulnerable_counts" not in s          # no pipeline output -> absent


def test_the_scan_summary_cross_references_the_dedup_counts_from_one_population(tmp_path):
    """The three numbers come from the report step's own results block — the
    confirmed findings before and after the dedup — never from the
    analyze-stage metrics (a different population: vulnerable-only,
    pre-verify, #423)."""
    (tmp_path / "pipeline_output.json").write_text(json.dumps(
        {"results": {"vulnerable": 27, "vulnerable_before_dedup": 29, "deduplicated": 2}}))
    result = _result(tmp_path, pipeline_output_path=str(tmp_path / "pipeline_output.json"))
    agg = json.loads(pathlib.Path(_write(tmp_path, [_sr("report", "success")], result)).read_text())
    assert agg["summary"]["vulnerable_counts"] == {"pre_dedup": 29, "post_dedup": 27, "deduplicated": 2}
    # the envelope carries the same label and cross-reference
    assert result.vulnerable_counts == {"pre_dedup": 29, "post_dedup": 27, "deduplicated": 2}
    d = result.to_dict()
    assert d["vulnerable_count_stage"] == "analyze-stage (vulnerable-only, pre-verify, pre-dedup)"
    assert d["metrics"]["vulnerable"] == 29 and d["vulnerable_counts"]["post_dedup"] == 27


def test_the_dedup_counts_come_from_the_real_reporter_with_a_bypassable_finding(tmp_path):
    """r1-F2: the REAL report builder over one vulnerable and one bypassable
    finding — the analyze metrics count one vulnerable; the pipeline's
    confirmed count is two; the cross-reference carries the pipeline's own
    three numbers and never mixes the metrics count in."""
    from core.reporter import build_pipeline_output
    results = {"dataset": "d",
               "results": [{"unit_id": "a.py:f", "route_key": "a.py:f", "finding": "vulnerable", "verdict": "vulnerable", "cwe_id": 79},
                           {"unit_id": "a.py:g", "route_key": "a.py:g", "finding": "bypassable", "verdict": "bypassable", "cwe_id": 79}],
               "code_by_route": {"a.py:f": "x", "a.py:g": "y"},
               "confirmed_findings": [{"unit_id": "a.py:f", "route_key": "a.py:f", "finding": "vulnerable", "verdict": "vulnerable"},
                                      {"unit_id": "a.py:g", "route_key": "a.py:g", "finding": "bypassable", "verdict": "bypassable"}],
               "metrics": {"total": 2, "vulnerable": 1}}
    (tmp_path / "call_graph.json").write_text(json.dumps({"reverse_call_graph": {}}))
    rp = tmp_path / "results.json"
    rp.write_text(json.dumps(results))
    po = tmp_path / "pipeline_output.json"
    build_pipeline_output(results_path=str(rp), output_path=str(po), language="python", repo_name="t/r")
    out = json.loads(po.read_text())["results"]
    assert (out["vulnerable"], out["vulnerable_before_dedup"], out["deduplicated"]) == (2, 2, 0), out
    from core.schemas import AnalysisMetrics as _AM
    result = _result(tmp_path, pipeline_output_path=str(po))
    result.metrics = _AM(total=2, vulnerable=1, bypassable=0, inconclusive=0, protected=0, safe=0, errors=0)
    agg = json.loads(pathlib.Path(_write(tmp_path, [_sr("report", "success")], result)).read_text())
    assert agg["summary"]["vulnerable_counts"] == {"pre_dedup": 2, "post_dedup": 2, "deduplicated": 0}
    assert agg["summary"]["metrics"]["vulnerable"] == 1       # its own honest, separate count


def test_a_pipeline_output_without_the_dedup_keys_omits_the_counts(tmp_path):
    """An older or foreign pipeline output lacks the keys: nothing is
    inferred (the #605 never-a-fabricated-number class)."""
    (tmp_path / "pipeline_output.json").write_text(json.dumps({"results": {"vulnerable": 3}}))
    result = _result(tmp_path, pipeline_output_path=str(tmp_path / "pipeline_output.json"))
    agg = json.loads(pathlib.Path(_write(tmp_path, [_sr("report", "success")], result)).read_text())
    assert "vulnerable_counts" not in agg["summary"] and result.vulnerable_counts is None


def test_the_envelope_names_the_stage_without_a_pipeline_output(tmp_path):
    d = _result(tmp_path).to_dict()
    assert d["vulnerable_count_stage"] == "analyze-stage (vulnerable-only, pre-verify, pre-dedup)"
    assert "vulnerable_counts" not in d


# --- the review chain's catches (r1) ------------------------------------------

def test_an_off_vocabulary_status_degrades_the_scan_and_cannot_be_downgraded(tmp_path):
    """r1-F3: a corrupt or foreign report carrying a status outside the
    vocabulary ranks at the failure tier and is adopted as ``error`` — a
    later ``skipped`` report cannot overwrite it (the fold stays
    monotonic), and the step is named in steps_unknown."""
    reports = [_sr("parse", "success"), _sr("enhance", "bogus"), _sr("verify", "skipped")]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports)).read_text())
    assert agg["status"] == "error", agg
    assert agg["summary"]["steps_unknown"] == ["enhance"]
    assert agg["summary"]["steps_completed"] == ["parse"]


# --- leg 4: a missing step report is never a success -------------------------

def test_a_missing_step_report_ranks_as_a_failure(tmp_path):
    reports = [_sr("parse", "success"), {"step": "enhance", "status": "unknown"}]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports)).read_text())
    assert agg["status"] == "error", agg
    assert agg["summary"]["steps_unknown"] == ["enhance"]
    assert "enhance" not in agg["summary"]["steps_completed"]


def test_a_report_without_a_status_key_is_not_a_success(tmp_path):
    reports = [_sr("parse", "success"), {"step": "verify", "errors": []}]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports)).read_text())
    assert agg["status"] == "error", agg
    assert agg["summary"]["steps_unknown"] == ["verify"]


def test_a_complete_scan_carries_no_steps_unknown_key(tmp_path):
    agg = json.loads(pathlib.Path(_write(tmp_path, [_sr("parse", "success"), _sr("verify", "success")])).read_text())
    assert agg["status"] == "success" and "steps_unknown" not in agg["summary"]
    assert agg["summary"]["steps_completed"] == ["parse", "verify"]


# --- the real loader ----------------------------------------------------------

def test_the_step_report_loader_marks_a_missing_file_unknown(tmp_path):
    assert scanner._load_step_report(str(tmp_path), "enhance") == {"step": "enhance", "status": "unknown"}


# --- the review chain's catches (r2) ------------------------------------------

def test_the_stage_label_follows_the_run_on_a_verified_scan(tmp_path, monkeypatch):
    """r2-F1: after a completed verify the scanner REPLACES metrics with the
    Stage-2 confirmed counts (vulnerable and bypassable confirmed together,
    bypassable folded to 0) — the label must say so, not "pre-verify"."""
    from core.schemas import VerifyResult
    _install_offline(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    monkeypatch.setattr("core.verifier.run_verification", lambda **kw: VerifyResult(
        verified_results_path=str(tmp_path / "out" / "verified.json"), findings_input=3,
        findings_verified=3, agreed=1, disagreed=2, confirmed_vulnerabilities=1))
    result = scanner.scan_repository(repo_path=str(tmp_path), output_dir=str(tmp_path / "out"),
                                     generate_context=False, enhance=False, verify=True,
                                     generate_report=False, dynamic_test=False, processing_level="all")
    assert result.metrics.vulnerable == 1 and result.metrics.bypassable == 0, result.metrics.to_dict()
    stage, short = result.metrics_stage()
    assert stage.startswith("post-verify") and short.startswith("post-verify"), (stage, short)
    d = result.to_dict()
    assert d["metrics_stage"].startswith("post-verify") and d["metrics"]["vulnerable"] == 1
    agg = json.loads((tmp_path / "out" / "scan.report.json").read_text())
    assert agg["summary"]["metrics_stage"].startswith("post-verify")
    # the unverified scan keeps the analyze-stage label
    result2 = _result(tmp_path)
    assert result2.metrics_stage()[1].startswith("analyze-stage")


def test_a_valid_json_non_dict_report_file_is_unknown(tmp_path):
    """r2-F4: a readable file that is not an object is no step report."""
    (tmp_path / "enhance.report.json").write_text("[]")
    assert scanner._load_step_report(str(tmp_path), "enhance") == {"step": "enhance", "status": "unknown"}
    reports = [_sr("parse", "success"), scanner._load_step_report(str(tmp_path), "enhance")]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports)).read_text())
    assert agg["status"] == "error" and agg["summary"]["steps_unknown"] == ["enhance"]
    # a non-dict report handed straight to the fold is treated the same way
    agg2 = json.loads(pathlib.Path(_write(tmp_path / "b", [_sr("parse", "success"), []])).read_text())
    assert agg2["status"] == "error" and agg2["summary"]["steps_unknown"] == ["<unreadable #1>"], agg2


def test_null_errors_in_a_report_do_not_crash_the_fold(tmp_path):
    """r2-F4: errors: null reads as no errors, never a TypeError."""
    reports = [_sr("parse", "success"), {"step": "verify", "status": "success", "errors": None}]
    agg = json.loads(pathlib.Path(_write(tmp_path, reports)).read_text())
    assert agg["status"] == "success" and agg["errors"] == []


def test_string_valued_dedup_counts_are_not_counts(tmp_path):
    """r2-F5: a foreign pipeline output with string values is not re-emitted."""
    (tmp_path / "pipeline_output.json").write_text(json.dumps(
        {"results": {"vulnerable": "3", "vulnerable_before_dedup": "5", "deduplicated": "2"}}))
    result = _result(tmp_path, pipeline_output_path=str(tmp_path / "pipeline_output.json"))
    agg = json.loads(pathlib.Path(_write(tmp_path, [_sr("report", "success")], result)).read_text())
    assert "vulnerable_counts" not in agg["summary"] and result.vulnerable_counts is None


def test_the_envelope_and_stderr_name_the_unknown_steps(tmp_path, capsys):
    """r2-F3: the unknown steps reach the envelope (present-only) and the
    operator's summary beside the scan status."""
    reports = [_sr("parse", "success"), {"step": "enhance", "status": "unknown"}]
    result = _result(tmp_path)
    scanner._write_scan_report(str(tmp_path), result, reports, repo_path=str(tmp_path / "repo"))
    scanner._print_summary(result)
    err = capsys.readouterr().err
    assert "Unknown:        enhance (no readable step report)" in err, err
    assert "Scan status:    error" in err
    assert result.to_dict()["steps_unknown"] == ["enhance"]
    # a complete scan: no key, no line
    result2 = _result(tmp_path / "c")
    scanner._write_scan_report(str(tmp_path / "c"), result2, [_sr("parse", "success")], repo_path="r")
    assert "steps_unknown" not in result2.to_dict()


def test_a_step_less_report_is_named_and_never_crashes_the_summary(tmp_path, capsys):
    """r3-F1: a JSON object without a step key (or a non-string one) is
    named in the aggregate and the stderr summary never crashes on it."""
    reports = [_sr("parse", "success"), {}, {"step": None, "status": "unknown"}]
    result = _result(tmp_path)
    scanner._write_scan_report(str(tmp_path), result, reports, repo_path="r")
    scanner._print_summary(result)
    err = capsys.readouterr().err
    assert result.steps_unknown == ["<unnamed #1>", "<unnamed #2>"], result.steps_unknown
    assert "<unnamed #1>, <unnamed #2>" in err and "Scan status:    error" in err


def test_the_failed_step_is_labelled_failed_on_stderr(tmp_path, capsys):
    """r3-F3: the operator's summary names the reason — a failed step never
    reads as an opt-out skip."""
    reports = [_sr("parse", "success"), _sr("enhance", "error", ["boom"])]
    result = _result(tmp_path, skipped_steps=["enhance", "report"],
                     skipped_step_reasons={"enhance": "failed", "report": "not_requested"})
    scanner._write_scan_report(str(tmp_path), result, reports, repo_path="r")
    scanner._print_summary(result)
    err = capsys.readouterr().err
    assert "Skipped:        enhance (failed), report" in err, err


# --- the mutation ledger's uncovered sites -----------------------------------

def test_the_llm_reachability_dataset_read_failure_is_a_failed_step(tmp_path, monkeypatch):
    """The inner guard: a dataset that cannot be read (corrupt JSON) fails the
    llm-reachability step and the scan continues — the step reads error."""
    import core.parser_adapter as parser_adapter
    _install_offline(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()

    def _corrupt_parse(*, output_dir, **kwargs):
        pr = type("PR", (), {})()
        pr.dataset_path = str(tmp_path / "out" / "dataset.json")
        pr.analyzer_output_path = str(tmp_path / "out" / "analyzer.json")
        pr.units_count = 3
        pr.language = "python"
        pr.processing_level = "all"
        pathlib.Path(pr.dataset_path).write_text("{corrupt")
        pathlib.Path(pr.analyzer_output_path).write_text("{}")
        return pr
    monkeypatch.setattr(parser_adapter, "parse_repository", _corrupt_parse)
    result = scanner.scan_repository(repo_path=str(tmp_path), output_dir=str(tmp_path / "out"),
                                     generate_context=False, enhance=False, verify=False,
                                     generate_report=False, dynamic_test=False,
                                     llm_reachability=True, processing_level="reachable")
    report = json.loads((tmp_path / "out" / "llm-reachability.report.json").read_text())
    assert report["status"] == "error", report
    assert report["summary"]["failed"] is True and "Expecting" in report["summary"]["reason"]
    assert result.skipped_step_reasons["llm-reachability"] == "failed"


def test_the_stage_label_stays_analyze_stage_when_the_metrics_fold_raises(tmp_path, monkeypatch):
    """r3-F2: the label's producer is set WITH the metrics it describes — if
    the post-verify metrics fold raises, the verify step fails and the label
    stays analyze-stage (never post-verify over analyze-stage counts)."""
    from core.schemas import VerifyResult
    _install_offline(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    monkeypatch.setattr("core.verifier.run_verification", lambda **kw: VerifyResult(
        verified_results_path=str(tmp_path / "out" / "verified.json"), confirmed_vulnerabilities=1))
    monkeypatch.setattr(scanner, "_post_verify_metrics", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("fold blew up")))
    result = scanner.scan_repository(repo_path=str(tmp_path), output_dir=str(tmp_path / "out"),
                                     generate_context=False, enhance=False, verify=True,
                                     generate_report=False, dynamic_test=False, processing_level="all")
    assert result.verified_results_path is None
    assert result.metrics_stage()[1].startswith("analyze-stage"), result.metrics_stage()
    assert result.skipped_step_reasons["verify"] == "failed"
