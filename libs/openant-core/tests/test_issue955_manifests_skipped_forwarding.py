"""#955: the Swift scanner's manifests_skipped count reaches the parse report's
discovery block.

Before: the discovery forwarding read a fixed key list that omitted
``manifests_skipped`` (the counter #734 added), so a Swift scan that skipped
manifests reported nothing about it on the parse report's discovery surface.
"""
import json
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from core.scanner import ScanResult, _collect_discovery  # noqa: E402


def _write_scan_result(dir_path, statistics):
    dir_path.mkdir(parents=True, exist_ok=True)
    (dir_path / "scan_result.json").write_text(json.dumps({"statistics": statistics}))
    return str(dir_path)


def _discovery(**per_language):
    langs = list(per_language)
    r = ScanResult(output_dir="/unused", language=langs[0], languages=langs)
    r.per_language = {k: {"output_dir": v} for k, v in per_language.items()}
    return _collect_discovery(r)


def test_the_swift_manifests_skipped_count_reaches_the_discovery_block(tmp_path):
    swift = _write_scan_result(tmp_path / "swift-out", {
        "directories_excluded": 1, "manifests_skipped": 3,
        "excluded_dir_names": {"build": 1}, "excluded_dir_examples": {"build": ["build"]},
        "excluded_dir_names_overflow": 0,
    })
    r = ScanResult(output_dir="/unused", language="swift", languages=["swift"])
    r.per_language = {"swift": {"output_dir": swift}}
    block = _collect_discovery(r)
    assert block["per_language"]["swift"]["manifests_skipped"] == 3, block
    assert "fields_missing_by_language" not in block


def test_a_language_without_the_counter_is_not_listed_as_missing_it(tmp_path):
    """The key is optional: a Python scan_result without it is complete."""
    py = _write_scan_result(tmp_path / "py-out", {
        "directories_excluded": 2, "excluded_dir_names": {"build": 2},
        "excluded_dir_examples": {"build": ["build"]}, "excluded_dir_names_overflow": 0,
    })
    block = _discovery(python=py)
    assert "manifests_skipped" not in block["per_language"]["python"]
    assert "fields_missing_by_language" not in block


def test_the_summary_prompt_names_the_counter():
    """The r1 catch: the summary prompt enumerates the per-language discovery
    figures to render - the forwarded counter is named there too, or the LLM
    summary surface would drop it."""
    text = (_CORE / "report" / "prompts" / "summary.txt").read_text(encoding="utf-8")
    assert "manifests_skipped" in text
