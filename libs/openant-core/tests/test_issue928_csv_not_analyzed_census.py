"""#928: the CSV export prints the not-analyzed census.

Before: the not-analyzed census (#718) reached the JSON envelope, the HTML and
SARIF reports and the human summary, but the CSV export - which #718's contract
names as a surface and which reads the same pipeline_output.json for its
incremental banner - printed no census line, while the human summary beside it
stated the scan's scope.
"""
import csv
import json
import sys
import tempfile
from pathlib import Path

CORE = str(Path(__file__).resolve().parents[1])
if CORE not in sys.path:
    sys.path.insert(0, CORE)

from report.csv_export import _format_census_line, export_csv  # noqa: E402

CENSUS = {"diff_filter": 4, "limit": 3, "errors": {"context_overflow": 1, "quota": 1}}
DIFF = {"mode": "incremental", "base_sha": "a" * 40, "head_sha": "b" * 40, "units_in_diff": 10, "units_total_parsed": 20,
        "scope": "HEAD"}


def _export(pipeline_output):
    with tempfile.TemporaryDirectory() as d:
        exp = Path(d) / "e.json"
        ds = Path(d) / "d.json"
        out = Path(d) / "o.csv"
        exp.write_text(json.dumps({"results": [{"finding": "vulnerable", "verdict": "VULNERABLE", "reasoning": "r",
                                                 "attack_vector": "av", "route_key": "app.py:f", "cwe_id": 79,
                                                 "cwe_name": "XSS", "verification": {}}], "metrics": {},
                                    "code_by_route": {}}))
        ds.write_text(json.dumps({"units": []}))
        if pipeline_output is not None:
            (Path(d) / "pipeline_output.json").write_text(json.dumps(pipeline_output))
        export_csv(str(exp), str(ds), str(out))
        text = out.read_text(encoding="utf-8")
        with open(out, newline="") as f:
            rows = list(csv.DictReader(f))
    return text, rows


def test_the_census_line_is_printed_above_the_incremental_banner():
    text, rows = _export({"pipeline_stats": {"not_analyzed": CENSUS}, "diff": DIFF})
    lines = text.splitlines()
    assert lines[0] == "# Not analyzed: diff filter: 4; limit truncation: 3; errored (context_overflow: 1, quota: 1)", lines[0]
    assert lines[1].startswith("# Incremental: aaaaaaaa..bbbbbbbb, scope=HEAD, 10/20 units"), lines[1]
    assert rows


def test_a_full_scan_with_a_census_and_no_banner_prints_the_census_alone():
    """A full scan limited by --limit carries a census and no diff block."""
    text, rows = _export({"pipeline_stats": {"not_analyzed": CENSUS}})
    lines = text.splitlines()
    assert lines[0].startswith("# Not analyzed:") and not any(l.startswith("# Incremental") for l in lines)
    assert rows


def test_no_census_prints_no_census_line():
    """The control: a fully-analyzed scan prints no census line, banner or not."""
    text, _ = _export({"pipeline_stats": {"not_analyzed": {}}, "diff": DIFF})
    assert "# Not analyzed" not in text and "# Incremental:" in text
    text, _ = _export(None)
    assert "# Not analyzed" not in text and "# Incremental:" not in text


def test_the_census_line_uses_the_shared_renderer():
    from core.scan_census import format_census_human
    assert _format_census_line(CENSUS) == f"# Not analyzed: {format_census_human(CENSUS)}"


def test_hand_edited_zero_census_is_not_printed():
    text, _ = _export({"pipeline_stats": {"not_analyzed": {"limit": 0}}})
    assert "# Not analyzed" not in text


def test_positive_census_control_is_printed():
    text, _ = _export({"pipeline_stats": {"not_analyzed": {"limit": 1}}})
    assert text.splitlines()[0] == "# Not analyzed: limit truncation: 1"
