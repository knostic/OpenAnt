"""#956 (PR #978 follow-up, round 2 - the verifying seat's finding): the
rejected-override note is THIS scan's loader outcome, never an earlier one's.

The loader keeps its record of a found-and-rejected override file in a module
global (``context.application_context._IGNORED_OVERRIDE_FILES``) that only the
loader itself clears - on entry to ``check_manual_override`` and on the
``force_regenerate`` branch of ``generate_application_context``. The scanner
(round 1) reads that record after its attempt, on both arms, but established no
baseline before the attempt: whenever the generator did not run the loader (a
stubbed generator; any future second in-process caller), the record left by an
EARLIER scan rode onto this scan's envelope, ``scan.report.json``,
``pipeline_output.json`` and ``app-context.report.json`` - a false "your
OPENANT.md was rejected" on a repo that has none. The scanner now resets the
loader's record immediately before its attempt, through the loader's public
``reset_ignored_override_files()``.
"""
import json
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from context import application_context as ac  # noqa: E402

_SURFACES = ("result", "envelope", "scan.report.json", "pipeline_output.json", "app-context.report.json")


def _notes(out: pathlib.Path, result) -> dict:
    """{surface: the note's file list, or None when the key is absent}."""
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
    }


@pytest.fixture
def scanner(tmp_path, monkeypatch):
    """The REAL scan_repository; the provider probe and the language parser are
    stubbed so the scan reaches the deliverables without a network."""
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
    import core.scanner as scanner_mod

    def run(tag: str, repo_files: dict):
        repo = tmp_path / f"repo-{tag}"; repo.mkdir()
        (repo / "app.py").write_text("def handler():\n    pass\n")
        (repo / "README.md").write_text("# demo\nA small service.\n")
        for name, text in repo_files.items():
            (repo / name).write_text(text, encoding="utf-8")
        out = tmp_path / f"out-{tag}"
        result = scanner_mod.scan_repository(repo_path=str(repo), output_dir=str(out), language="python",
                                             generate_report=False, enhance=False, verify=False,
                                             generate_context=True, processing_level="all")
        return _notes(out, result)
    return scanner_mod, run


def _model_answers(monkeypatch, payload: dict):
    from utilities.llm import CompletionResult, TextBlock

    def completion(binding, prompt):
        return CompletionResult(content=(TextBlock(f"```json\n{json.dumps(payload)}\n```"),),
                                input_tokens=1, output_tokens=1, stop_reason="end_turn")
    monkeypatch.setattr(ac, "simple_completion", completion)


def _fresh_context(repo_path, binding, force_regenerate=False):
    # a generator that never runs the loader and reports nothing rejected
    return ac.ApplicationContext(application_type="web_app", purpose="p")


def _provider_down(repo_path, binding, force_regenerate=False):
    raise RuntimeError("provider down")


@pytest.mark.parametrize("stub", [_fresh_context, _provider_down], ids=["success", "raises"])
def test_a_later_scan_without_an_override_inherits_nothing_from_an_earlier_rejection(scanner, monkeypatch, stub):
    """Scan A: the REAL generator, a prose OPENANT.md the loader rejects - A's note
    is on every surface. Scan B: a different repo with NO override file, the
    generator stubbed (never runs the loader). B must carry no note; A's is unchanged."""
    scanner_mod, run = scanner
    _model_answers(monkeypatch, {"application_type": "web_app", "purpose": "p"})
    a = run("a", {"OPENANT.md": "# My app\n\nprose only\n"})
    assert a == {k: ["OPENANT.md"] for k in _SURFACES}, a

    monkeypatch.setattr(scanner_mod, "generate_application_context", stub)
    b = run("b", {})
    assert b == {k: None for k in _SURFACES}, b
