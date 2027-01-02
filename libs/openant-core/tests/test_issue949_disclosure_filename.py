"""#949: a billed disclosure call's usage survives a non-string short_name.

Before: the disclosure loop built the filename from ``finding['short_name']``
BEFORE the ``try`` that attaches a billed call's usage to an exception, and
``safe_disclosure_filename`` called ``.strip()`` on the field - a truthy non-string
(an integer in a hand-edited or non-validated pipeline_output.json) raised
AttributeError after the adapter had already returned, and that call's usage was
dropped. The schema checks the field on presence only, so the shape is reachable.
"""
import json
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import report.generator as gen  # noqa: E402
from core import reporter, tracking  # noqa: E402
from utilities.llm.registry import PhaseBinding  # noqa: E402


class _Adapter:
    name = "fake"
    supports_tools = False
    pricing = {"fake-model": {"input": 3.0, "output": 15.0}}


def _pipeline(tmp_path, short_names):
    findings = [{"id": f"F-{i}", "name": f"Vuln {i}", "short_name": name,
                 "location": {"file": "a.py", "function": f"f{i}"}, "cwe_id": 79, "cwe_name": "XSS",
                 "stage1_verdict": "vulnerable", "stage2_verdict": "vulnerable"}
                for i, name in enumerate(short_names, 1)]
    pipeline = {"repository": {"name": "test/repo", "url": "", "commit_sha": "abc"},
                "analysis_date": "2026-01-01", "application_type": "web",
                "pipeline_stats": {"total": len(findings), "vulnerable": len(findings), "safe": 0},
                "results": {}, "findings": findings}
    p = tmp_path / "pipeline_output.json"
    p.write_text(json.dumps(pipeline))
    return p


def _billed(_finding, _product_name, _binding):
    return "text", {"input_tokens": 100, "output_tokens": 10, "total_tokens": 110,
                    "cost_usd": 0.00045, "completions": 1}


def _run(tmp_path, monkeypatch, short_names, filename_spy=None):
    tracking.reset_tracking()
    tracker = tracking.get_global_tracker()
    monkeypatch.setattr(gen, "generate_disclosure", _billed)
    from utilities import llm as _ullm
    monkeypatch.setattr(_ullm, "lookup_pricing", lambda b: _Adapter.pricing.get(b.model))
    binding = PhaseBinding(phase="report", adapter=_Adapter(), model="fake-model", provider_name="fake")
    if filename_spy is not None:
        monkeypatch.setattr(reporter, "safe_disclosure_filename", filename_spy)
    results_path = _pipeline(tmp_path, short_names)
    out = tmp_path / "disclosures"
    reporter.generate_disclosure_docs(str(results_path), str(out), registry={"report": binding})
    return tracker, sorted(p.name for p in out.glob("DISCLOSURE_*.md"))


def test_an_integer_short_name_is_coerced_and_its_disclosure_written(tmp_path, monkeypatch):
    """The coercion half: the field passes the schema on presence only; the
    disclosure loop coerces it the way the standalone loop does, so the call's
    disclosure is written and its usage recorded."""
    tracker, written = _run(tmp_path, monkeypatch, ["vuln-1", 123, "vuln-3"])
    assert "DISCLOSURE_02_123.md" in written, written
    assert len(written) == 3, written
    # the loop merges the run's usage into one tracker record: three billed calls
    assert sum(c["input_tokens"] for c in tracker.calls) == 300, tracker.calls


def test_a_filename_failure_after_the_adapter_returned_still_carries_the_usage(tmp_path, monkeypatch):
    """The accounting half: with the filename construction failing for one
    finding, the billed call that already returned is still recorded (the loop's
    accounting reads the usage off the exception) instead of silently dropped."""
    import time
    real = reporter.safe_disclosure_filename

    def _boom(short_name):
        if short_name == "vuln-2":
            # let the two sibling disclosures finish first: #728 cancels every
            # disclosure not yet started once a failure is remembered, and the
            # point here is the failed call's own usage, not the cancellation
            time.sleep(0.5)
            raise RuntimeError("filename blew up")
        return real(short_name)

    with pytest.raises(RuntimeError, match="filename blew up"):
        # the #728 contract: one failing disclosure fails the run AFTER the drain
        _run(tmp_path, monkeypatch, ["vuln-1", "vuln-2", "vuln-3"], filename_spy=_boom)
    # and the billed call that returned before the filename failed is still recorded
    tracker = tracking.get_global_tracker()
    assert sum(c["input_tokens"] for c in tracker.calls) == 300, tracker.calls


def test_an_ordinary_run_is_unchanged(tmp_path, monkeypatch):
    """The control: three string short_names write three disclosures and
    record three calls."""
    tracker, written = _run(tmp_path, monkeypatch, ["vuln-1", "vuln-2", "vuln-3"])
    assert written == ["DISCLOSURE_01_VULN-1.md", "DISCLOSURE_02_VULN-2.md", "DISCLOSURE_03_VULN-3.md"], written
    assert sum(c["input_tokens"] for c in tracker.calls) == 300
