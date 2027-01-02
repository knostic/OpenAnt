"""#927: the #721 disclosure survives the prompt caps.

Before: the inlining budget's pass 2 may run one file boundary past its budget
(a primary of 59,950 assembles to 60,072 with the Python generator's boundary and
the marker line), and the two prompt caps - the enhance loop's `_cap_primary_code`
and the verifier's MAX_PROMPT_CHARS cut - cut exactly there, replacing the
disclosure that said which dependency parts were omitted with a generic
"(truncated)".
"""
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, budget_chunks, cap_keeping_disclosure  # noqa: E402
from parsers.python.unit_generator import FILE_BOUNDARY  # noqa: E402
from utilities.agentic_enhancer.agent import MAX_PROMPT_CHARS  # noqa: E402
from utilities.agentic_enhancer.prompts import MAX_PRIMARY_CODE_CHARS, _cap_primary_code  # noqa: E402
from utilities.agentic_enhancer.repository_index import RepositoryIndex  # noqa: E402
from utilities.finding_verifier import FindingVerifier  # noqa: E402
from utilities.llm import PhaseBinding, TextBlock, ToolUseBlock  # noqa: E402
from utilities.llm.adapter import CompletionResult  # noqa: E402

BUDGET = DEFAULT_MAX_ENHANCED_CODE_CHARS
# the issue's probe: a primary 50 chars under the budget and one dependency part
# that does not fit - nothing but the boundary and the marker is added
PRIMARY = ("def f():\n    return 1\n" + "    # primary padding\n" * 3700)[:BUDGET - 50]
DEPENDENCY = ("def g():\n    return 2\n" + "    # dependency padding\n" * 55)[:1000]


def _assembled():
    result = budget_chunks([(PRIMARY, "f.py"), (DEPENDENCY, "g.py")], BUDGET, boundary=FILE_BOUNDARY)
    assert result.omitted == 1 and result.marker
    return "".join(text for text, _ in result.included) + result.marker


def test_the_assembly_runs_past_the_budget_and_carries_the_disclosure():
    text = _assembled()
    assert len(text) > BUDGET, len(text)
    assert "(#721)" in text and "1 dependency part(s) omitted" in text


def test_the_enhance_loops_cap_keeps_the_trailing_disclosure():
    text = _assembled()
    capped = _cap_primary_code(text)
    assert len(capped) <= MAX_PRIMARY_CODE_CHARS, len(capped)
    assert "(#721)" in capped and "1 dependency part(s) omitted" in capped
    assert capped.endswith("(#721)]")
    assert "... (truncated)" in capped


def test_the_verifiers_cap_keeps_a_mid_text_disclosure():
    """The agent appends its include parts after the primary, so the disclosure
    can sit mid-text; the verifier's cap keeps the last one."""
    text = _assembled() + FILE_BOUNDARY + ("def h():\n    return 3\n" + "    # include padding\n" * 400)
    assert "(#721)" in text and not text.rstrip().endswith("(#721)]")
    capped = cap_keeping_disclosure(text, MAX_PRIMARY_CODE_CHARS)
    assert len(capped) <= MAX_PRIMARY_CODE_CHARS, len(capped)
    assert capped.rstrip().endswith("(#721)]") and "... (truncated)" in capped


class _FinishOnFirstTurn:
    """The fake verify adapter the #291 cap tests use: records every conversation
    it is handed and answers the first turn with a `finish` tool call."""

    name = "anthropic"
    supports_tools = True
    pricing = {"claude-x": {"input": 1.0, "output": 1.0}}

    def __init__(self):
        self.seen_messages = []

    def complete(self, *, model, system, messages, max_tokens, tools=None, cache_system_prefix=False):
        self.seen_messages.append(messages)
        return CompletionResult(
            content=[ToolUseBlock(id="t1", name="finish",
                                  input={"agree": True, "correct_finding": "vulnerable"})],
            input_tokens=1, output_tokens=1, stop_reason="tool_use",
        )


def _verify_prompt_sent_for(code):
    """Drive the production FindingVerifier.verify_result and return the text of
    the first user message - the prompt that carries the capped code."""
    adapter = _FinishOnFirstTurn()
    binding = PhaseBinding(phase="verify", adapter=adapter, model="claude-x", provider_name="anthropic")
    verifier = FindingVerifier(index=RepositoryIndex({}, repo_path=None), binding=binding)
    verifier.verify_result(code=code, finding="vulnerable", attack_vector="a", reasoning="r")
    first_user = adapter.seen_messages[0][0]
    return "".join(b.text for b in first_user.content if isinstance(b, TextBlock))


def test_the_verifier_sends_the_disclosure_in_its_first_prompt():
    """End to end through FindingVerifier.verify_result (not the helper): the
    verify stage's MAX_PROMPT_CHARS cut keeps the #721 disclosure - the issue's
    probe, with the include parts the agent appends after the primary."""
    text = _assembled() + FILE_BOUNDARY + ("def h():\n    return 3\n" + "    # include padding\n" * 400)
    assert len(text) > MAX_PROMPT_CHARS and "(#721)" in text
    sent = _verify_prompt_sent_for(text)
    assert "(#721)" in sent and "1 dependency part(s) omitted" in sent
    assert "... (truncated)" in sent                      # #291: the cut is still disclosed
    assert len(sent) < MAX_PROMPT_CHARS + 10_000          # #291: and still bounded
    # the kept line is the last line inside the fence: the closing run follows it
    after_disclosure = sent[sent.rindex("(#721)]") + len("(#721)]"):]
    assert after_disclosure.startswith("\n```"), after_disclosure[:40]


def test_a_text_without_a_disclosure_keeps_the_plain_cap():
    text = "x = 1\n" * 20_000
    capped = cap_keeping_disclosure(text, 1000)
    assert len(capped) == 1000 and capped.endswith("\n... (truncated)") and "(#721)" not in capped


def test_a_cut_that_would_land_inside_the_disclosure_cuts_before_it():
    text = "a" * 950 + "\n... [enhanced code truncated at 60000 chars: 2 dependency part(s) omitted (#721)]\n" + "b" * 200
    capped = cap_keeping_disclosure(text, 1000)
    assert len(capped) <= 1000
    assert capped.count("(#721)") == 1 and capped.rstrip().endswith("(#721)]")


def test_short_text_is_returned_unchanged():
    assert cap_keeping_disclosure("short", 100) == "short"
    assert _cap_primary_code("short", 100) == "short"
