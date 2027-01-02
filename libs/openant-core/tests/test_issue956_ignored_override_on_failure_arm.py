"""#956 (PR #978 follow-up, finder 978-F1): the rejected-override note survives the
paths where NO generated context comes back.

The note rode only on a successfully generated ``ApplicationContext``: the scanner
copied it inside the success arm, so when ``generate_application_context`` raised
(an unsupported application type, no context sources, a provider error) the
``except`` arm recorded the failure without ever consulting the loader's record -
the envelope, ``scan.report.json``, ``pipeline_output.json`` and
``app-context.report.json`` all lacked the note, on exactly the path where the
tool's own remedy text tells the operator to write the OPENANT.md that is already
sitting, rejected, in the repo. The scanner now reads the LOADER's record on both
arms and the step report carries it beside ``failed``/``continued``/``reason``.
"""
import json
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from context import application_context as ac  # noqa: E402


def _every_deliverable(out: pathlib.Path, result) -> dict:
    """{surface: the note's file list (or None when the key is absent)}."""
    def files(d):
        v = d.get("ignored_override_files")
        return None if v is None else [e["file"] for e in v]
    scan_summary = json.loads((out / "scan.report.json").read_text()).get("summary", {})
    pipeline = json.loads((out / "pipeline_output.json").read_text())
    step = json.loads((out / "app-context.report.json").read_text())
    return {
        "result": [e["file"] for e in result.ignored_override_files] or None,
        "envelope": files(result.to_dict()),
        "scan.report.json": files(scan_summary),
        "pipeline_output.json": files(pipeline),
        "app-context.report.json": files(step.get("summary", {})),
        "_step_summary": step.get("summary", {}),
    }


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """The REAL scan_repository and the REAL generate_application_context; only the
    provider probe, the language parser and the LLM completion are stubbed."""
    import utilities.llm as llm_mod
    monkeypatch.setattr(llm_mod, "probe_registry_or_raise", lambda *a, **k: None)
    import core.parser_adapter as pa

    def fake_parser_for(language):
        def _parse(repo_path, output_dir, processing_level, skip_tests=True, name=None, library_mode=False):
            d = tmp_path / "ds"; d.mkdir(exist_ok=True)
            (d / "dataset.json").write_text(json.dumps({"units": [{"id": "app.py:h", "code": "x"}], "metadata": {}}))
            from core.schemas import ParseResult
            return ParseResult(dataset_path=str(d / "dataset.json"), units_count=1, language=language, processing_level=processing_level)
        return _parse
    monkeypatch.setattr(pa, "_parser_for", fake_parser_for)

    def run(repo_files: dict, completion):
        repo = tmp_path / "repo"; repo.mkdir()
        (repo / "app.py").write_text("def handler():\n    pass\n")
        (repo / "README.md").write_text("# demo\nA small service.\n")  # a context source, so generation is attempted
        for name, text in repo_files.items():
            (repo / name).write_text(text, encoding="utf-8")
        monkeypatch.setattr(ac, "simple_completion", completion)
        import core.scanner as scanner_mod
        out = tmp_path / "out"
        result = scanner_mod.scan_repository(repo_path=str(repo), output_dir=str(out), language="python",
                                             generate_report=False, enhance=False, verify=False,
                                             generate_context=True, processing_level="all")
        return result, _every_deliverable(out, result)
    return run


def _answer(payload: dict):
    from utilities.llm import CompletionResult, TextBlock

    def completion(binding, prompt):
        return CompletionResult(content=(TextBlock(f"```json\n{json.dumps(payload)}\n```"),),
                                input_tokens=1, output_tokens=1, stop_reason="end_turn")
    return completion


# the mis-shape the #735 remedy text names: an upper-case fence tag
_MISSHAPED_MD = "```JSON\n{\"application_type\": \"web_app\", \"purpose\": \"p\"}\n```\n"


def test_unsupported_type_after_a_rejected_override_keeps_the_note_on_every_deliverable(scan):
    """The finder's probe: the loader rejects OPENANT.md, the model answers an
    unsupported type, generation raises. The remedy text in the step report tells
    the operator to create OPENANT.md - the same report must say theirs was rejected."""
    result, d = scan({"OPENANT.md": _MISSHAPED_MD}, _answer({"application_type": "firmware", "purpose": "p"}))
    step = d.pop("_step_summary")
    assert step.get("failed") is True and "Unsupported application type" in step.get("reason", ""), step
    assert "app-context" in result.skipped_steps
    assert d == {k: ["OPENANT.md"] for k in d}, d


def test_a_provider_error_after_a_rejected_override_keeps_the_note(scan):
    def provider_down(binding, prompt):
        raise RuntimeError("provider down")
    result, d = scan({"OPENANT.md": "# My app\n\nprose only\n"}, provider_down)
    step = d.pop("_step_summary")
    assert step == {"failed": True, "continued": True, "reason": "provider down",
                    "ignored_override_files": [{"file": "OPENANT.md",
                                                "reason": "neither a ```json block nor YAML frontmatter matched"}]}, step
    assert d == {k: ["OPENANT.md"] for k in d}, d


def test_a_rejected_md_beside_a_loading_json_is_noted_at_the_scan_level(scan):
    """978-F2: MANUAL_OVERRIDE_FILES tries OPENANT.md first; the prose .md is passed
    over, the .json loads. The loaded override is the context; the passed-over file
    is still on the scan's record and the step report."""
    result, d = scan({"OPENANT.md": "prose only\n",
                      "OPENANT.json": json.dumps({"application_type": "library", "purpose": "p"})},
                     _answer({"application_type": "library", "purpose": "never called"}))
    step = d.pop("_step_summary")
    assert result.context_source == "repo_manual"
    assert step.get("context_source") == "repo_manual" and step.get("application_type") == "library", step
    assert d == {k: ["OPENANT.md"] for k in d}, d


def test_no_override_file_leaves_no_key_on_either_arm(scan):
    """Present-only: a run with nothing to report must not grow the key - on the
    failure arm the step summary keeps the #726 shape exactly."""
    result, d = scan({}, _answer({"application_type": "firmware", "purpose": "p"}))
    step = d.pop("_step_summary")
    assert step.get("failed") is True and "ignored_override_files" not in step, step
    assert d == {k: None for k in d}, d
