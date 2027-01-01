"""Regression tests for issue #926: non-dict token_usage in step reports."""

import json
import os

import pytest

from core.scanner import _load_step_report, _write_scan_report
from core.schemas import ScanResult


@pytest.mark.parametrize("bad_token_usage", [None, [], "invalid", 42])
def test_write_scan_report_handles_non_dict_token_usage(tmp_path, bad_token_usage):
    out_dir = str(tmp_path)
    bad_step = {
        "step": "parse",
        "status": "success",
        "cost_usd": 0.25,
        "duration_seconds": 1.5,
        "token_usage": bad_token_usage,
        "summary": {"total_units": 2},
    }
    good_step = {
        "step": "analyze",
        "status": "success",
        "cost_usd": 0.75,
        "duration_seconds": 2.5,
        "token_usage": {
            "input_tokens": 100,
            "output_tokens": 50,
            "cache_read": 20,
            "cache_write": 10,
            "cost_incomplete": True,
            "unpriced_models": ["custom-model"],
            "unpriced_cache_models": ["custom-cache-model"],
            "accounting_error": True,
            "dropped_block_kinds": {"thinking": 1},
        },
        "summary": {"total_units": 2},
    }

    with open(os.path.join(out_dir, "parse.report.json"), "w", encoding="utf-8") as f:
        json.dump(bad_step, f)
    with open(os.path.join(out_dir, "analyze.report.json"), "w", encoding="utf-8") as f:
        json.dump(good_step, f)

    loaded = [_load_step_report(out_dir, "parse"), _load_step_report(out_dir, "analyze")]
    result = ScanResult(output_dir=out_dir)

    report_path = _write_scan_report(out_dir, result, loaded, repo_path=str(tmp_path))

    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    assert data["cost_usd"] == pytest.approx(1.0)
    assert data["duration_seconds"] == pytest.approx(4.0)
    tu = data["token_usage"]
    assert tu["input_tokens"] == 100
    assert tu["output_tokens"] == 50
    assert tu["total_tokens"] == 150
    assert tu["cache_read"] == 20
    assert tu["cache_write"] == 10
    assert tu["cost_incomplete"] is True
    assert tu["unpriced_models"] == ["custom-model"]
    assert tu["unpriced_cache_models"] == ["custom-cache-model"]
    assert tu["accounting_error"] is True
    assert tu["dropped_block_kinds"] == {"thinking": 1}
