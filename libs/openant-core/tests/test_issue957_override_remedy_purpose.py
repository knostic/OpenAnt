"""#957: the context generator's UNSUPPORTED-APPLICATION-TYPE remedy names both keys
the loader requires.

Before: step 2 of the remedy asked for a JSON block with ``application_type`` only;
``check_manual_override`` (``_application_context_from_override``) requires
``purpose`` too, so a file written exactly as the remedy stated failed to load.
"""
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from context.generate_context import main  # noqa: E402
import context.generate_context as _gc  # noqa: E402
from context.application_context import UnsupportedApplicationTypeError  # noqa: E402


def test_the_remedy_names_both_required_keys(capsys, tmp_path):
    from context.generate_context import _print_unsupported_remedy  # lazy: the base lacks it
    _print_unsupported_remedy(UnsupportedApplicationTypeError("game_engine"), tmp_path)
    out = capsys.readouterr().out
    step2 = [line for line in out.splitlines() if line.strip().startswith("2.")]
    assert step2 and "application_type" in step2[0] and "purpose" in step2[0], out[-600:]
    assert "YAML frontmatter" in step2[0], step2  # both accepted shapes named (the r2 nit)
    step1 = [line for line in out.splitlines() if line.strip().startswith("1.")]
    assert step1 and str(tmp_path) in step1[0], step1


def test_the_loader_indeed_requires_both_keys(tmp_path):
    """The premise, executed: application_type alone does not load; both do."""
    from context.application_context import check_manual_override
    (tmp_path / "OPENANT.md").write_text("```json\n{\"application_type\": \"library\"}\n```\n")
    assert check_manual_override(tmp_path) is None
    (tmp_path / "OPENANT.md").write_text("```json\n{\"application_type\": \"library\", \"purpose\": \"p\"}\n```\n")
    loaded = check_manual_override(tmp_path)
    assert loaded is not None and loaded.application_type == "library"


def test_the_cli_remedy_as_printed_names_both_required_keys(monkeypatch, capsys, tmp_path):
    """The witness: the REAL main() path with its LLM-config probe stubbed (it
    exits on a connection error before the remedy otherwise) and the classifier
    raising the unsupported type - the remedy as printed must name both keys."""
    import utilities.llm as ullm
    monkeypatch.setattr(ullm, "load_config_file", lambda *a, **k: {})
    monkeypatch.setattr(ullm, "resolve_llm_config", lambda *a, **k: None)
    monkeypatch.setattr(ullm, "build_phase_registry", lambda *a, **k: {"app_context": None})
    monkeypatch.setattr(ullm, "probe_registry_or_raise", lambda *a, **k: None)

    def _raise(*args, **kwargs):
        raise UnsupportedApplicationTypeError("game_engine")

    monkeypatch.setattr(_gc, "generate_application_context", _raise)
    monkeypatch.setattr(sys, "argv", ["generate_context", str(tmp_path), "-o", str(tmp_path / "c.json")])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2  # the UNSUPPORTED exit contract, unchanged by the extraction
    out = capsys.readouterr().out
    step2 = [line.strip() for line in out.splitlines() if line.strip().startswith("2.")]
    assert step2, out[-400:]
    assert "purpose" in step2[0], step2
