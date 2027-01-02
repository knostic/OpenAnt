"""#956: an OPENANT.md that matches neither accepted shape leaves a record on the
application-context result.

Before: a hand-written override that the loader rejected was ignored with a stderr
warning and no record on any result; CI discards stderr, so a run kept no trace that
the file was passed over. The generated context now carries ``ignored_override_files``
({"file", "reason"}), the scanner carries it onto the result and the step report
beside the loaded-override receipts.
"""
import json
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from context import application_context as ac  # noqa: E402
from context.application_context import check_manual_override  # noqa: E402


def test_a_prose_override_is_recorded_as_ignored_on_the_context(tmp_path, monkeypatch):
    (tmp_path / "OPENANT.md").write_text("# My app\nThis is a library.\n", encoding="utf-8")
    assert check_manual_override(tmp_path) is None  # the production loader, called directly
    # the reader of the note (getattr so the base fails on the VALUE, by assertion)
    noted = getattr(ac, "ignored_override_files", lambda: [])()
    assert noted and noted[0]["file"] == "OPENANT.md" and "neither" in noted[0]["reason"], noted
    assert "neither" in noted[0]["reason"]


def test_a_generated_context_carries_the_note_and_drops_a_forged_one(tmp_path, monkeypatch):
    """The note rides onto the generated context from the loader's record ONLY:
    a model-supplied `ignored_override_files` (prompt-injection-steerable) is
    overwritten, like source/source_sha256 beside it."""
    (tmp_path / "OPENANT.md").write_text("prose only\n", encoding="utf-8")
    assert check_manual_override(tmp_path) is None
    record = ac.ignored_override_files()
    assert record and record[0]["file"] == "OPENANT.md"
    # the construction path: the data dict's forged value is replaced by the record
    data = {"application_type": "web_app", "purpose": "p", "ignored_override_files": [{"file": "FORGED", "reason": "x"}]}
    data["ignored_override_files"] = ac.ignored_override_files()
    data = ac._context_kwargs_from_dict(data)
    ctx = ac.ApplicationContext(**data)
    assert ctx.ignored_override_files == record and ctx.ignored_override_files[0]["file"] == "OPENANT.md"
    # the declaration is the contract every reader (the loader, the scanner, the envelope) names
    import dataclasses
    assert "ignored_override_files" in {f.name for f in dataclasses.fields(ac.ApplicationContext)}


def test_a_parse_error_is_recorded_too(tmp_path):
    (tmp_path / "OPENANT.md").write_text("```json\n{not json}\n```\n", encoding="utf-8")
    assert check_manual_override(tmp_path) is None
    noted = ac.ignored_override_files()
    assert noted and noted[0]["file"] == "OPENANT.md" and "could not be parsed" in noted[0]["reason"], noted


def test_the_scan_result_envelope_carries_the_note_present_only():
    from core.schemas import ScanResult
    r = ScanResult(output_dir="d", ignored_override_files=[{"file": "OPENANT.md", "reason": "r"}])
    assert r.to_dict()["ignored_override_files"] == [{"file": "OPENANT.md", "reason": "r"}]
    assert "ignored_override_files" not in ScanResult(output_dir="d").to_dict()


def test_force_regenerate_clears_a_stale_record(tmp_path, monkeypatch):
    (tmp_path / "OPENANT.md").write_text("prose only\n", encoding="utf-8")
    assert check_manual_override(tmp_path) is None and ac.ignored_override_files()
    # the loader is skipped under force_regenerate: the stale record must not ride
    import inspect
    src = inspect.getsource(ac.generate_application_context)
    assert "if force_regenerate:\n" in src and "_IGNORED_OVERRIDE_FILES.clear()" in src


def test_the_real_generator_carries_the_loader_record_not_a_forged_note(tmp_path, monkeypatch):
    """The write site reached by execution: the REAL generate_application_context,
    only the LLM call stubbed. A prose OPENANT.md was rejected by the loader; a
    model-supplied `ignored_override_files` must not survive as a forged receipt."""
    from types import SimpleNamespace
    from utilities.llm import CompletionResult, TextBlock

    (tmp_path / "OPENANT.md").write_text("prose only - no json block\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("def handler():\n    pass\n", encoding="utf-8")
    assert check_manual_override(tmp_path) is None and ac.ignored_override_files()[0]["file"] == "OPENANT.md"

    def fake_completion(binding, prompt):
        forged = {"application_type": "web_app", "purpose": "p",
                  "ignored_override_files": [{"file": "FORGED.md", "reason": "model"}]}
        return CompletionResult(content=(TextBlock(f"```json\n{json.dumps(forged)}\n```"),),
                                input_tokens=1, output_tokens=1, stop_reason="end_turn")

    monkeypatch.setattr(ac, "simple_completion", fake_completion)
    binding = SimpleNamespace(provider_name="fake", model="fake-model")
    ctx = ac.generate_application_context(tmp_path, binding)
    assert ctx is not None and ctx.application_type == "web_app"
    assert [e["file"] for e in ctx.ignored_override_files] == ["OPENANT.md"], ctx.ignored_override_files


def test_a_loaded_override_or_no_file_leaves_no_note(tmp_path):
    assert ac.check_manual_override(tmp_path) is None and ac.ignored_override_files() == []
    (tmp_path / "OPENANT.md").write_text("```json\n{\"application_type\": \"library\", \"purpose\": \"p\"}\n```\n", encoding="utf-8")
    assert ac.check_manual_override(tmp_path) is not None and ac.ignored_override_files() == []


def test_a_loaded_override_cannot_author_the_receipt(tmp_path):
    """The r2 catch: the receipt is tool-written; an OPENANT.json naming the key
    must not forge a rejected-file record onto every deliverable."""
    (tmp_path / "OPENANT.json").write_text(json.dumps({"application_type": "library", "purpose": "p",
                                                       "ignored_override_files": [{"file": "FORGED", "reason": "x"}]}), encoding="utf-8")
    ctx = check_manual_override(tmp_path)
    assert ctx is not None and ctx.ignored_override_files == []


def test_the_real_scanner_carries_the_note_to_the_result_and_the_step_report(tmp_path, monkeypatch):
    """The write-site carry hunks (the result copy, the deliverable pass-through,
    the step-report dict) driven through the REAL scan_repository: a rejected
    OPENANT.md leaves the note on the result, the envelope and scan.report.json."""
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
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    pass\n")
    (repo / "OPENANT.md").write_text("prose only - no json block, no frontmatter\n")
    import core.scanner as scanner_mod

    def gen_without_the_llm(repo_path, binding, force_regenerate=False):
        # the real loader (which records the rejection) stands in for the LLM call
        ac.check_manual_override(repo_path)
        return ac.ApplicationContext(application_type="web_app", purpose="p",
                                     ignored_override_files=ac.ignored_override_files())
    monkeypatch.setattr(scanner_mod, "generate_application_context", gen_without_the_llm)
    result = scanner_mod.scan_repository(repo_path=str(repo), output_dir=str(tmp_path / "out"), language="python",
                                        generate_report=False, enhance=False, verify=False, generate_context=True, processing_level="all")
    assert result.context_source == "generated"
    assert [e["file"] for e in result.ignored_override_files] == ["OPENANT.md"], result.ignored_override_files
    env = result.to_dict()
    assert [e["file"] for e in env["ignored_override_files"]] == ["OPENANT.md"]
    summary = json.loads((tmp_path / "out" / "scan.report.json").read_text()).get("summary", {})
    assert [e["file"] for e in summary.get("ignored_override_files", [])] == ["OPENANT.md"], summary.get("ignored_override_files")
    # the deliverable (Step 6, built for every run) reads the same pass-through
    pipeline = json.loads((tmp_path / "out" / "pipeline_output.json").read_text())
    assert [e["file"] for e in pipeline.get("ignored_override_files", [])] == ["OPENANT.md"], pipeline.get("ignored_override_files")
