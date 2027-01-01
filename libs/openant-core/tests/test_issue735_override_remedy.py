"""#735: a discovered-but-unloadable override file warns, and the UNSUPPORTED
remedy names the shape the loader needs.

Before: ``check_manual_override`` read an ``OPENANT.md`` whose ```json fence or
YAML frontmatter did not match and fell through to the next candidate with no
warning (prose only, an uppercase or untagged fence tag, an unclosed fence, a
BOM before the frontmatter, a leading blank line, an empty file) — only a parse
error inside a matched shape warned; and the remedy line said only "create a
manual OPENANT.md override file".
"""
import contextlib
import io
import json
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from context import application_context as ac  # noqa: E402

FENCE = chr(96) * 3
_BODY = {"application_type": "library", "purpose": "probe"}

# (label, filename, content) — the issue's matrix
_SILENT_SHAPES = [
    ("prose-only", "OPENANT.md", "# My app\nThis is a library.\n"),
    ("uppercase-json-fence-tag", "OPENANT.md", FENCE + "JSON\n" + json.dumps(_BODY) + "\n" + FENCE + "\n"),
    ("untagged-fence", "OPENANT.md", FENCE + "\n" + json.dumps(_BODY) + "\n" + FENCE + "\n"),
    ("unclosed-fence", "OPENANT.md", FENCE + "json\n" + json.dumps(_BODY) + "\n"),
    ("bom-before-frontmatter", "OPENANT.md", "\ufeff---\napplication_type: library\npurpose: probe\n---\n"),
    ("leading-blank-line", "OPENANT.md", "\n---\napplication_type: library\npurpose: probe\n---\n"),
    ("empty-file", "OPENANT.md", ""),
]
_PARSING_SHAPES = [
    ("json-fence", "OPENANT.md", "# ctx\n" + FENCE + "json\n" + json.dumps(_BODY) + "\n" + FENCE + "\n"),
    ("yaml-frontmatter", "OPENANT.md", "---\napplication_type: library\npurpose: probe\n---\n"),
    ("lowercase-dot-openant-md", ".openant.md", FENCE + "json\n" + json.dumps(_BODY) + "\n" + FENCE + "\n"),
    ("crlf-file", "OPENANT.md", ("---\napplication_type: library\npurpose: probe\n---\n").replace("\n", "\r\n")),
    ("bom-before-json-fence", "OPENANT.md", "\ufeff" + FENCE + "json\n" + json.dumps(_BODY) + "\n" + FENCE + "\n"),
]


def _override(tmp_path, filename, content):
    (tmp_path / filename).write_text(content, encoding="utf-8")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        ctx = ac.check_manual_override(tmp_path)
    return ctx, err.getvalue()


def _warnings(stderr):
    return [line for line in stderr.splitlines() if line.startswith("Warning:")]


@pytest.mark.parametrize("label,filename,content", _SILENT_SHAPES, ids=[s[0] for s in _SILENT_SHAPES])
def test_an_unloadable_override_file_warns_and_is_ignored(tmp_path, label, filename, content):
    """A file that was found and read but matched neither shape returns None
    AND says so — the operator learns the override was ignored and why."""
    ctx, stderr = _override(tmp_path, filename, content)
    assert ctx is None, label
    warnings = _warnings(stderr)
    assert len(warnings) == 1, (label, stderr)
    assert filename in warnings[0] and "```json" in warnings[0] and "frontmatter" in warnings[0], warnings[0]
    assert "application_type" in warnings[0] and "purpose" in warnings[0], warnings[0]


@pytest.mark.parametrize("label,filename,content", _PARSING_SHAPES, ids=[s[0] for s in _PARSING_SHAPES])
def test_a_loadable_override_file_still_loads_without_the_warning(tmp_path, label, filename, content):
    """The control: every shape the loader accepted before still loads, and
    the new warning never fires for them."""
    ctx, stderr = _override(tmp_path, filename, content)
    assert ctx is not None and ctx.application_type == "library", (label, stderr)
    assert _warnings(stderr) == [], (label, stderr)


def test_no_override_file_stays_silent(tmp_path):
    """The control for absence: no candidate file, no warning."""
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        ctx = ac.check_manual_override(tmp_path)
    assert ctx is None
    assert _warnings(err.getvalue()) == []


def test_the_unsupported_remedy_names_the_required_shape():
    """The remedy tells the operator what the override file must contain."""
    err = ac.UnsupportedApplicationTypeError("game_engine")
    message = str(err)
    assert "```json" in message and "YAML frontmatter" in message
    assert "application_type" in message and "purpose" in message
    assert "OPENANT_TEMPLATE.md" in message
