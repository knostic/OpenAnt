"""Issue #720 — the verify stage's no-context fallback.

When application-context extraction fails (or is unsupported), Stage 2 runs
with ``app_context=None`` and used to render the browser-only attacker persona
("an attacker on the internet with a browser and nothing else") PLUS the
local-access rejection rule ("if this is a CLI tool/library and the attack
requires local access, it is NOT a vulnerability").  For targets whose attack
surface is a local process (libraries, CLIs, daemons) that pairing rejected
findings on persona grounds, not evidence grounds.

Contract locked here:
- the no-context prompt names the target type as UNKNOWN and tells the
  verifier to reason from the code's own reachability (new constant
  ``PERSONA_NO_CONTEXT``), never the browser-only persona;
- the local-access rejection rule is absent from the no-context prompt;
- every WITH-context arm keeps its persona and its rule byte-identical
  (the #621 / #653 contracts);
- the real ``FindingVerifier`` sends that prompt when it is built with
  ``app_context=None``;
- the methodology descriptor stamped on the verify result names the
  unknown-target model (kind ``"no_context"``);
- verify's checkpoint identity moves with the new persona (the fold already
  renders the None arm), so a resumed pre-fix scan re-pays verify instead of
  adopting a persona-rejected verdict.
"""
from __future__ import annotations

import sys
from pathlib import Path

_CORE_ROOT = Path(__file__).resolve().parents[1]
if str(_CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(_CORE_ROOT))

CODE = "static void handle_msg(const char *m){...}"
CLI_RULE = "If this is a CLI tool/library and the attack requires local access, it is NOT a vulnerability."
WEB_RULE = "operator-local access a browser user cannot reach"


def _prompt(app_context):
    from prompts.verification_prompts import get_verification_prompt
    return get_verification_prompt(CODE, "vulnerable", "local syslog message",
                                  "a local process writes the message", app_context=app_context)


def _all_trusted_cli():
    from context.application_context import ApplicationContext
    return ApplicationContext(application_type="cli_tool", purpose="A command line tool.",
                               trust_boundaries={"cli args": "trusted"}, requires_remote_trigger=False)


def _degenerate_web_app():
    """The #653 web_app arm: all-trusted boundaries, no remote trigger."""
    from context.application_context import ApplicationContext
    return ApplicationContext(application_type="web_app", purpose="A web service.",
                               trust_boundaries={"http_body": "trusted"}, requires_remote_trigger=False)


def _remote_web_app():
    """The #621 remote web app: a browser attacker supplies the input."""
    from context.application_context import ApplicationContext
    return ApplicationContext(application_type="web_app", purpose="A web service.",
                               trust_boundaries={"http_body": "untrusted"}, requires_remote_trigger=True)


class _FinishAdapter:
    """Records the conversations it is handed and finishes on the first turn."""

    name = "anthropic"
    supports_tools = True
    pricing = {"claude-x": {"input": 1.0, "output": 1.0}}

    def __init__(self):
        self.seen_messages = []

    def complete(self, *, model, system, messages, max_tokens, tools=None, cache_system_prefix=False):
        self.seen_messages.append(messages)
        from utilities.llm import ToolUseBlock
        from utilities.llm.adapter import CompletionResult
        return CompletionResult(
            content=[ToolUseBlock(id="t1", name="finish",
                                 input={"agree": True, "correct_finding": "vulnerable",
                                        "exploit_path": "local write", "explanation": "x"})],
            input_tokens=1, output_tokens=1, stop_reason="tool_use")


def _first_user_text(messages):
    for block in messages[0].content:
        text = getattr(block, "text", None)
        if text:
            return text
    raise AssertionError("no text block in the first message")


def test_no_context_prompt_carries_the_unknown_target_persona():
    from prompts.verification_prompts import PERSONA_NO_CONTEXT, get_verification_prompt
    out = get_verification_prompt(CODE, "vulnerable", "local syslog message",
                                  "a local process writes the message", app_context=None)
    assert PERSONA_NO_CONTEXT in out
    assert "UNKNOWN" in PERSONA_NO_CONTEXT, "the persona names the target type as unknown"


def test_no_context_prompt_drops_the_browser_persona_and_the_local_access_rule():
    from prompts.verification_prompts import PERSONA_BROWSER_ONLY, get_verification_prompt
    out = get_verification_prompt(CODE, "vulnerable", "local syslog message",
                                  "a local process writes the message", app_context=None)
    assert PERSONA_BROWSER_ONLY not in out
    assert CLI_RULE not in out


def test_the_with_context_arms_keep_their_personas_and_rules():
    from prompts import verification_prompts as vp
    cli = _prompt(_all_trusted_cli())
    assert vp.PERSONA_REMOTE_ONLY in cli
    assert CLI_RULE in cli
    web = _prompt(_degenerate_web_app())
    assert vp.PERSONA_REMOTE_ONLY_WEB in web
    assert WEB_RULE in web
    assert vp.PERSONA_BROWSER_ONLY not in web
    remote = _prompt(_remote_web_app())
    assert vp.PERSONA_BROWSER_ONLY in remote, "the remote web app keeps the browser persona (#621)"
    assert CLI_RULE not in remote


def test_the_real_verifier_sends_the_unknown_target_persona_without_context():
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    from utilities.finding_verifier import FindingVerifier
    from utilities.llm import PhaseBinding
    from utilities.llm_client import reset_warning_state
    from prompts.verification_prompts import PERSONA_BROWSER_ONLY

    reset_warning_state()
    adapter = _FinishAdapter()
    binding = PhaseBinding(phase="verify", adapter=adapter, model="claude-x",
                           provider_name="anthropic")
    verifier = FindingVerifier(index=RepositoryIndex({}, repo_path=None),
                               binding=binding, app_context=None)
    result = verifier.verify_result(code="int main(void){return 0;}", finding="vulnerable",
                                    attack_vector="local syslog message", reasoning="r")
    reset_warning_state()
    assert adapter.seen_messages, "the verifier never called the model"
    sent = _first_user_text(adapter.seen_messages[0])
    # the issue's own falsifier first, on the bytes the model receives: the
    # browser persona and the local-access rule are gone (assertion-red at
    # the pre-fix base, where the verifier sends both)
    assert PERSONA_BROWSER_ONLY not in sent, "the browser-only persona reached the model on a context-less scan"
    assert CLI_RULE not in sent, "the local-access rejection rule reached the model on a context-less scan"
    from prompts.verification_prompts import PERSONA_NO_CONTEXT  # noqa: PLC0415
    assert PERSONA_NO_CONTEXT in sent
    assert result.agree is True and result.correct_finding == "vulnerable", (result.agree, result.correct_finding)


def test_the_methodology_descriptor_for_no_context_names_the_unknown_target():
    from prompts.verification_prompts import attacker_model_descriptor
    d = attacker_model_descriptor(None)
    assert d["kind"] == "no_context"
    assert "unknown" in d["attacker"].lower()


def test_the_checkpoint_identity_moves_with_the_no_context_persona(monkeypatch):
    import core.verifier as cv
    from core.backend_identity import render_template_texts, templates_digest
    from prompts import verification_prompts as vp

    def identity():
        return templates_digest(render_template_texts(cv._verify_template_texts()))

    before = identity()
    monkeypatch.setattr(vp, "PERSONA_NO_CONTEXT", vp.PERSONA_NO_CONTEXT + "\n# mutated")
    assert identity() != before, "a wording change in the None arm must re-pay verify"


def test_the_no_context_persona_keeps_its_substance():
    """The content of the new persona, not merely the symbol: a constant that
    only says UNKNOWN would pass every presence check while telling the model
    nothing about reachability or local input."""
    from prompts.verification_prompts import PERSONA_NO_CONTEXT, get_verification_prompt
    out = get_verification_prompt(CODE, "vulnerable", "local syslog message",
                                  "a local process writes the message", app_context=None)
    for sentence in (
        "Do NOT assume a web application",
        "Reason about reachability from the code itself",
        "requires local input to a library, a CLI tool or a daemon IS in scope",
        "judge it on the code's evidence, not on the attacker's position",
    ):
        assert sentence in PERSONA_NO_CONTEXT, sentence
        assert sentence in out, sentence
    assert "browser and nothing else" not in out


def test_the_system_prompt_for_no_context_is_unchanged():
    from prompts.verification_prompts import VERIFICATION_SYSTEM_PROMPT, get_verification_system_prompt
    assert get_verification_system_prompt(None) == VERIFICATION_SYSTEM_PROMPT
