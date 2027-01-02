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
