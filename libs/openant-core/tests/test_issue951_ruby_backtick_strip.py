"""#951: Ruby's comment strip treats a backtick command as a string literal.

Before: ``_strip_ruby_comments`` entered a string state on ``"`` or ``'`` only,
so a ``#`` interpolation inside a backtick command (``\\`echo #{x}\\```) read as
a comment start and cut the line — the rest of the line was never seen, and a bare
``gets`` after it on the same line lost its seed (an undisclosed #729 residual).
"""
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from utilities.agentic_enhancer.entry_point_detector import EntryPointDetector, _strip_ruby_comments  # noqa: E402


def test_the_backtick_is_a_string_delimiter_for_the_strip():
    assert _strip_ruby_comments('out = `echo #{x}`\nline = gets # real comment') == 'out = `echo #{x}`\nline = gets '
    assert _strip_ruby_comments('`ls #{dir}`; gets') == '`ls #{dir}`; gets'
    # a real comment after the backtick literal closes is still a comment
    assert _strip_ruby_comments('`ls` # gets') == '`ls` '


def test_a_backtick_interpolation_no_longer_cuts_the_line_and_the_gets_keeps_its_seed():
    # the gets on the SAME line, after the interpolation: the shape the base cut
    reasons = EntryPointDetector({}, {})._get_entry_point_reasons({"name": "b", "unit_type": "function", "file_path": "lib/b.rb",
                                            "code": 'out = `echo #{x}`; line = gets'})
    assert any(r.startswith("input_pattern:gets") for r in reasons), reasons


def test_the_escaped_backtick_and_the_quote_cases_still_behave():
    assert _strip_ruby_comments('a = "x \\" # y"; gets') == 'a = "x \\" # y"; gets'
    assert _strip_ruby_comments("a = 'it\\'s'; # gets") == "a = 'it\\'s'; "
    assert _strip_ruby_comments('`a \\` b #{c}`; # gets') == '`a \\` b #{c}`; '
