"""#692: the two stages' stable system prefixes opt into prompt caching.

Before: no phase sent ``cache_control`` on any request (a repo-wide search found
zero occurrences outside tests), so no prompt-cache write ever occurred. The
maintainer's ruling of 2026-09-24 scopes the opt-in: the 5-minute TTL, both
stages' stable system prefixes, Anthropic-only (OpenAI and Google auto-cache).
"""
import inspect
import pathlib
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import anthropic  # noqa: E402
from utilities.llm import Message, TextBlock  # noqa: E402
from utilities.llm.providers.anthropic import AnthropicAdapter  # noqa: E402
from utilities.llm.providers.bedrock import BedrockAdapter  # noqa: E402

_SYSTEM = "You are a security analyst. The stable prefix of a stage."
_MESSAGES = [Message(role="user", content=[TextBlock("the unit's code")])]
_FIVE_MINUTE = {"type": "ephemeral"}


def _ok():
    return SimpleNamespace(content=[SimpleNamespace(type="text", text="hi")],
                           usage=SimpleNamespace(input_tokens=1, output_tokens=1), stop_reason="end_turn")


def _anthropic():
    client = MagicMock(spec=anthropic.Anthropic)
    client.messages = MagicMock()
    client.messages.create = MagicMock(side_effect=lambda **kw: _ok())
    return AnthropicAdapter(_client=client), client


def _bedrock():
    client = MagicMock(spec=anthropic.AnthropicBedrock)
    client.messages = MagicMock()
    client.messages.create = MagicMock(side_effect=lambda **kw: _ok())
    return BedrockAdapter(_client=client), client


def test_the_opt_in_puts_a_five_minute_cache_control_block_on_the_system():
    adapter, client = _anthropic()
    adapter.complete(model="claude-test", system=_SYSTEM, messages=_MESSAGES, max_tokens=64,
                     cache_system_prefix=True)
    system = client.messages.create.call_args.kwargs["system"]
    assert system == [{"type": "text", "text": _SYSTEM, "cache_control": _FIVE_MINUTE}], system
    # the 5-minute TTL is the ephemeral default: no ttl key (the 1h TTL is deferred)
    assert "ttl" not in system[0]["cache_control"]


def test_the_default_anthropic_request_is_byte_identical_to_before():
    """The control: without the opt-in the system prompt stays the plain string."""
    adapter, client = _anthropic()
    adapter.complete(model="claude-test", system=_SYSTEM, messages=_MESSAGES, max_tokens=64)
    assert client.messages.create.call_args.kwargs["system"] == _SYSTEM
    adapter.complete(model="claude-test", system=None, messages=_MESSAGES, max_tokens=64,
                     cache_system_prefix=True)
    assert "system" not in client.messages.create.call_args.kwargs


def test_bedrock_honours_the_same_opt_in():
    adapter, client = _bedrock()
    adapter.complete(model="claude-test", system=_SYSTEM, messages=_MESSAGES, max_tokens=64,
                     cache_system_prefix=True)
    assert client.messages.create.call_args.kwargs["system"] == [
        {"type": "text", "text": _SYSTEM, "cache_control": _FIVE_MINUTE}]
    adapter.complete(model="claude-test", system=_SYSTEM, messages=_MESSAGES, max_tokens=64)
    assert client.messages.create.call_args.kwargs["system"] == _SYSTEM


def test_every_other_provider_accepts_and_ignores_the_flag():
    """The contract carries the kwarg everywhere; only the Anthropic-shaped
    adapters act on it (OpenAI and Google cache automatically)."""
    from utilities.llm import adapter as base
    from utilities.llm.providers import google, ollama, openai, openrouter
    for cls in (base.LLMAdapter, openai.OpenAIAdapter, google.GoogleAdapter, ollama.OllamaAdapter,
                openrouter.OpenRouterAdapter, AnthropicAdapter, BedrockAdapter):
        assert "cache_system_prefix" in inspect.signature(cls.complete).parameters, cls


def test_simple_text_threads_the_flag_and_defaults_off():
    from utilities.llm.helpers import simple_text
    seen = []

    class _Adapter:
        supports_tools = False
        pricing = {"m": {"input": 1e-6, "output": 1e-6}}

        def complete(self, **kwargs):
            seen.append(kwargs)
            from utilities.llm import CompletionResult
            return CompletionResult(content=(TextBlock("ok"),), input_tokens=1, output_tokens=1, raw=_ok(), stop_reason="end_turn")

    binding = SimpleNamespace(adapter=_Adapter(), model="m", provider_name="anthropic", phase="analyze")
    assert simple_text(binding, "p", system=_SYSTEM, cache_system_prefix=True) == "ok"
    assert seen[-1]["cache_system_prefix"] is True
    simple_text(binding, "p", system=_SYSTEM)
    # the default call carries no such kwarg at all: its signature and request
    # are exactly the pre-#692 shape for every adapter and test double
    assert "cache_system_prefix" not in seen[-1]


def test_the_two_stages_opt_in_and_the_agent_loop_does_not():
    """The ruling scopes the opt-in to the analyze and verify stages' stable
    system prefixes; the enhance agent loop's per-turn caching is an open scope
    question on the issue and stays out."""
    analysis = (_CORE / "core" / "analysis_core.py").read_text(encoding="utf-8")
    verifier = (_CORE / "utilities" / "finding_verifier.py").read_text(encoding="utf-8")
    # both calls: the first attempt AND the budget retry (the r1 catch - the
    # first attempt had gone uncached while the test counted one occurrence)
    assert analysis.count("simple_text(binding, prompt, system=system_prompt, cache_system_prefix=True") == 2
    assert "cache_system_prefix=True" in verifier
    enhancer_dir = _CORE / "utilities" / "agentic_enhancer"
    loop = "".join(p.read_text(encoding="utf-8") for p in enhancer_dir.glob("*.py"))
    assert "cache_system_prefix" not in loop


def test_the_tracker_prices_the_five_minute_cache_write_at_the_cache_write_rate():
    """The accounting half (#661): a 5-minute cache creation is priced by the
    cache_write multiplier - the rate the ruling's TTL corresponds to."""
    from utilities.llm_client import CacheCounts, price_usage
    pricing = {"input": 3e-6, "output": 1.5e-5, "cache_read": 0.1, "cache_write": 1.25}
    priced = price_usage(0, 0, pricing, cache_counts=CacheCounts(write=1000))
    assert priced.cache_write_tokens == 1000
    assert abs(priced.cost_usd - 1000 / 1_000_000 * 3e-6 * 1.25) < 1e-12


def test_the_verify_stage_request_carries_the_opt_in():
    """The witness: the verify stage's own request to the adapter carries the
    opt-in - asserted on the recorded call, so the base (which sends no such
    kwarg) fails by assertion, not by the kwarg's absence."""
    from utilities.finding_verifier import FindingVerifier
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    from utilities.llm import CompletionResult, TextBlock, ToolUseBlock
    from utilities.llm.registry import PhaseBinding
    from utilities.llm_client import TokenTracker

    recorded = []

    class _ToolLoopAdapter:
        name = "fake"
        supports_tools = True
        pricing = {"fake-model": {"input": 1.0, "output": 2.0}}

        def __init__(self):
            self.turn = 0

        def complete(self, **kwargs):
            recorded.append(kwargs)
            self.turn += 1
            if self.turn == 1:
                return CompletionResult(content=(ToolUseBlock(id="t1", name="finish", input={}),),
                                        input_tokens=10, output_tokens=5, stop_reason="tool_use")
            return CompletionResult(content=(TextBlock("done"),), input_tokens=8, output_tokens=4,
                                    stop_reason="end_turn")

    binding = PhaseBinding(phase="verify", adapter=_ToolLoopAdapter(), model="fake-model", provider_name="fake")
    verifier = FindingVerifier(index=RepositoryIndex({}, repo_path=None), binding=binding, tracker=TokenTracker())
    verifier.verify_result(code="def f(): ...", finding="vulnerable", attack_vector="x", reasoning="r")
    assert recorded, "no request reached the adapter"
    assert recorded[0].get("cache_system_prefix") is True, recorded[0].keys()
