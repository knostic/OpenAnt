"""
Agentic Context Enhancer

Main agent loop that iteratively explores the codebase to gather context.
Uses Claude Sonnet with tool use to search and read code.

Supports reachability-aware classification to distinguish:
- EXPLOITABLE: Vulnerable + reachable from user input
- VULNERABLE_INTERNAL: Vulnerable but not user-reachable
- SECURITY_CONTROL: Defensive code
- NEUTRAL: No security relevance
"""

import json
import sys
from typing import Optional, Set, List

from core.file_boundary import boundary_for_language
from core.file_boundary import neutralize_boundaries
from ..llm_client import (TokenTracker, error_path_turn,
                          get_global_tracker, incomplete_markers,
                          record_accounting_error, unit_unpriced_kinds)
from ..llm import (
    Message,
    PhaseBinding,
    TextBlock,
    ToolDef,
    ToolResultBlock,
    ToolUseBlock,
    lookup_pricing,
)
# #290 sibling: same shape as finding_verifier — this loop bypasses
# simple_text and previously pinned its own 4096, so PR #242's raised default
# never reached enhance either. Shares the thinking-era budget; see
# llm/helpers.py:DEFAULT_MAX_TOKENS.
from ..llm.helpers import DEFAULT_MAX_TOKENS
from parsers.enhanced_code_budget import (
    DEFAULT_MAX_ENHANCED_CODE_CHARS,
    budget_chunks,
)
from .repository_index import RepositoryIndex
from .tools import TOOL_DEFINITIONS, ToolExecutor
from .prompts import SYSTEM_PROMPT, get_user_prompt
from .entry_point_detector import EntryPointDetector
from .reachability_analyzer import ReachabilityAnalyzer


# Safety limits
MAX_ITERATIONS = 20
# #730: the best-effort include set an early exit carries — the functions the
# agent READ before the exit (the tool result cap's size; a unit's analysis
# that ended early keeps the context it paid for, never a blank slate)
BEST_EFFORT_INCLUDE_CAP = 10
_BEST_EFFORT_REASON = "read before the analysis ended early"
MAX_TOKENS_PER_RESPONSE = DEFAULT_MAX_TOKENS

# Classification stamped on a degenerate exit (agent ended without a completed
# `finish` tool call: bare end_turn, no tool calls, or MAX_ITERATIONS reached).
# Distinct from "neutral" — a genuine "no security relevance" verdict — so
# downstream (analyzer filter, CSV, reporting) records the no-op/error state
# instead of silently bucketing an unanalyzed unit as a real neutral finding.
INCOMPLETE_CLASSIFICATION = "incomplete"

# Input budget.
# The conversation input had no budget: primary_code was inlined verbatim and
# raw tool results were appended every iteration, so input grew unbounded until
# it overflowed the model context (400). We cap each oversized input at its
# consumption point. ~4 chars/token, so these stay well under the model window.
MAX_PROMPT_CHARS = 60_000          # cap on inlined primary_code in the prompt
MAX_TOOL_RESULT_CHARS = 24_000     # cap on each serialized tool result


def cap_tool_result_content(result: dict, limit: int = MAX_TOOL_RESULT_CHARS) -> str:
    """Serialize a tool result to JSON, truncating to ``limit`` chars.

    Tool results (e.g. ``read_function`` returning a whole function body) are
    otherwise appended raw to the conversation, growing the input without
    bound across iterations. Small results round-trip as valid JSON; oversized
    results are truncated with an explicit marker so the model knows content
    was elided.
    """
    # #954: the cut keeps a #731 section marker the content carries (the same
    # class as #927 at the prompt caps) - the serialized result is cut and the
    # marker the reader needs survives after the generic one
    from parsers.enhanced_code_budget import cap_keeping_disclosure
    return cap_keeping_disclosure(json.dumps(result), limit, tail_only=True)


# Convert the dict-form TOOL_DEFINITIONS list to typed ToolDef instances
# once at import time so we're not rebuilding them on every iteration of
# every agent run.
_TOOL_DEFS: list[ToolDef] = [
    ToolDef(
        name=td["name"],
        description=td["description"],
        input_schema=td["input_schema"],
    )
    for td in TOOL_DEFINITIONS
]


class AgentResult:
    """Result from agent analysis."""

    def __init__(
        self,
        include_functions: list[dict],
        usage_context: str,
        security_classification: str,
        classification_reasoning: str,
        confidence: float,
        iterations: int,
        total_tokens: int,
        is_entry_point: bool = False,
        reachable_from_entry: Optional[bool] = None,
        entry_point_path: Optional[List[str]] = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        unpriced_models: Optional[list] = None,
        # #626/PR#661 hunt F4: the cache kind's own slot. AgentResult had
        # only the #216 one, so the six construction sites below could not
        # persist a cache-unpriced unit's attribution: every enhanced
        # dataset row and every per-unit checkpoint for such a unit read
        # COMPLETE. The F661-3 relabel is what made that total — before it,
        # the cache ids were (wrongly) inside ``unit_unpriced`` and at least
        # reached here.
        unpriced_cache_models: Optional[list] = None,
        usage_details: Optional[list] = None,
        # #615: WHICH degenerate exit produced this incomplete — the four
        # exits differ in kind and remedy (three cheap model-behavior
        # exits vs the budget-exhaustion one); a consumer reading only
        # classification cannot split the 4-vs-41. Empty string = a
        # completed analysis (NOT an incomplete marker).
        exit_kind: str = "",
    ):
        self.include_functions = include_functions
        self.usage_context = usage_context
        self.security_classification = security_classification
        self.classification_reasoning = classification_reasoning
        self.confidence = confidence
        self.iterations = iterations
        self.total_tokens = total_tokens
        self.is_entry_point = is_entry_point
        self.reachable_from_entry = reachable_from_entry
        self.entry_point_path = entry_point_path
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.cost_usd = cost_usd
        # #216: this unit's unpriced models (incomplete-cost marker).
        self.unpriced_models = unpriced_models
        # #626: this unit's cache-unpriced models — a DIFFERENT kind (the
        # model IS priced; only its cache multipliers are absent). Never
        # merged with the above: merging asserts a false statement about a
        # priced model in the persisted row (F661-3).
        self.unpriced_cache_models = unpriced_cache_models
        # #211 pass-through capture: per-turn detail dicts, verbatim.
        self.usage_details = usage_details
        self.exit_kind = exit_kind

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        result = {
            "include_functions": self.include_functions,
            "usage_context": self.usage_context,
            "security_classification": self.security_classification,
            "classification_reasoning": self.classification_reasoning,
            "confidence": self.confidence,
            # #615: present-only — a completed analysis (exit_kind="")
            # serializes without the key (the legacy byte-identity).
            **({"exit_kind": self.exit_kind} if self.exit_kind else {}),
            "agent_metadata": {
                "iterations": self.iterations,
                "total_tokens": self.total_tokens,
                "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens,
                "cost_usd": self.cost_usd,
                # #216 + #626: the unit's unpriced models, BOTH kinds —
                # flows into the per-unit checkpoint record so resume
                # restores the markers. One rule, one place
                # (utilities.llm_client.incomplete_markers), present-only:
                # a unit with neither kind serializes to exactly the five
                # pre-#216 agent_metadata keys.
                **incomplete_markers(self.unpriced_models,
                                     self.unpriced_cache_models),
                # #211: verbatim when captured; never summed, never in cost.
                **({"usage_details": self.usage_details}
                   if self.usage_details is not None else {}),
            },
            "reachability": {
                "is_entry_point": self.is_entry_point,
                "reachable_from_entry": self.reachable_from_entry,
                "entry_point_path": self.entry_point_path
            }
        }
        return result


class ContextAgent:
    """
    Agent that explores codebase to gather context for security analysis.
    Uses iterative tool use to trace call paths and understand code intent.

    Supports reachability-aware classification when entry_points and
    reachability analyzer are provided.
    """

    def __init__(
        self,
        index: RepositoryIndex,
        binding: PhaseBinding,
        tracker: TokenTracker = None,
        verbose: bool = False,
        entry_points: Optional[Set[str]] = None,
        reachability: Optional[ReachabilityAnalyzer] = None,
    ):
        """
        Initialize the agent.

        Args:
            index: RepositoryIndex for searching code
            binding: Phase binding for the enhance phase. Carries the
                adapter and model used for every iteration of the
                tool-use loop. Shared across workers (adapters are
                stateless dispatchers).
            tracker: TokenTracker for cost tracking
            verbose: If True, print debug information
            entry_points: Set of func_ids that are entry points (optional)
            reachability: ReachabilityAnalyzer for checking user input paths (optional)
        """
        if not binding.adapter.supports_tools:
            raise ValueError(
                f"Agentic enhancement requires a tool-supporting adapter, but "
                f"the binding for phase {binding.phase!r} uses adapter type "
                f"{binding.adapter.name!r} which does not support tools."
            )
        self.index = index
        self.binding = binding
        self.tracker = tracker or get_global_tracker()
        self.verbose = verbose
        self.tool_executor = ToolExecutor(index)
        self.entry_points = entry_points or set()
        self.reachability = reachability

    def _best_effort_includes(self) -> list[dict]:
        """#730: the functions the agent READ before an early exit.

        Every degenerate exit used to return ``include_functions=[]`` and
        discard what the agent had gathered through ``read_function``; the
        unit then reached analysis with no agent-gathered context at all.
        The exit now carries the reads as a best-effort include set — the
        SAME shape the finish tool's own list has (an object with a string
        ``id`` the consumer resolves through the index): every distinct
        successful read, in the order read (the consumer skips the bodies
        already present in the unit's code and caps the NEW ones at
        ``BEST_EFFORT_INCLUDE_CAP``). Only successful reads are recorded (a
        not-found id is not context).
        """
        # every recorded read is carried (ids only — small); the consumer
        # skips the bodies already present and caps the NEW ones
        return [{"id": fid, "reason": _BEST_EFFORT_REASON}
                for fid in self.tool_executor.read_function_ids]

    def _exit_usage_context(self, base: str) -> str:
        """#730: the exit's usage context names the carried context."""
        carried = len(self._best_effort_includes())
        if not carried:
            return base
        return (f"{base}; {carried} function(s) read before the exit are "
                "offered as best-effort context (the consumer keeps the first "
                "new ones within the budget)")

    def analyze_unit(
        self,
        unit_id: str,
        unit_type: str,
        primary_code: str,
        static_deps: list[str],
        static_callers: list[str]
    ) -> AgentResult:
        """
        Analyze a code unit to gather context.

        Args:
            unit_id: Function identifier
            unit_type: Type classification
            primary_code: Code with static dependencies
            static_deps: Static analysis dependencies
            static_callers: Static analysis callers

        Returns:
            AgentResult with gathered context
        """
        # #216: begin per-unit usage tracking on THIS thread — the unit's
        # unpriced-model set (thread-local) is what the AgentResult
        # construction sites read for agent_metadata. Without this call the
        # getattr chain always sees the default empty set and the marker is
        # dead code on the enhance path (union-checkpoint catch: no caller
        # on the worker thread ever started tracking).
        _start = getattr(self.tracker, "start_unit_tracking", None)
        if _start is not None:
            _start()

        is_entry_point = unit_id in self.entry_points
        reachable_from_entry: Optional[bool] = None
        entry_point_path: Optional[List[str]] = None
        reaching_entry_point: Optional[str] = None

        if self.reachability:
            reachable_from_entry = self.reachability.is_reachable_from_entry_point(unit_id)
            if reachable_from_entry:
                entry_point_path = self.reachability.get_entry_point_path(unit_id)
                reaching_entry_point = self.reachability.get_reaching_entry_point(unit_id)

        # Set static deps on tool executor for get_static_dependencies tool
        self.tool_executor.set_unit_context(static_deps, static_callers)

        # Build initial prompt with reachability info
        user_prompt = get_user_prompt(
            unit_id=unit_id,
            unit_type=unit_type,
            primary_code=primary_code,
            static_deps=static_deps,
            static_callers=static_callers,
            is_entry_point=is_entry_point,
            reachable_from_entry=reachable_from_entry,
            entry_point_path=entry_point_path,
            reaching_entry_point=reaching_entry_point
        )

        messages: list[Message] = [
            Message(role="user", content=[TextBlock(user_prompt)])
        ]

        iterations = 0
        total_input_tokens = 0
        total_output_tokens = 0
        # #211 pass-through capture: per-turn usage detail dicts, verbatim.
        per_turn_usage_details: list = []
        # #797: the per-turn PROVIDER-cost accumulator (the issue's
        # evidence path was agentic): each turn's reported cost sums; None
        # when no turn reported one (present-only semantics, never a
        # fabricated 0.0).
        per_turn_provider_cost: float | None = None

        # #697: the dropped-block per-kind accumulator for this call

        per_turn_dropped: dict[str, int] = {}

        while iterations < MAX_ITERATIONS:
            iterations += 1

            if self.verbose:
                print(f"  Iteration {iterations}...")

            # Call the model. The adapter handles the rate-limiter
            # wait/report dance internally — see AnthropicAdapter for
            # the cross-worker coordination logic.
            try:
                result = self.binding.adapter.complete(
                    model=self.binding.model,
                    max_tokens=MAX_TOKENS_PER_RESPONSE,
                    system=SYSTEM_PROMPT,
                    tools=_TOOL_DEFS,
                    messages=messages,
                )
            except Exception as exc:
                # #609: a failed attempt's spend must not vanish from
                # accounting. The exits record via record_call; the raise
                # did not, so the tracker and every summary/checkpoint
                # under-reported the provider's real bill. Mirror the
                # #616 idiom (finding_verifier.py's error-path record):
                # fold the raising turn's tokens when the exception
                # carries them (#537: an LLMResponseError's rejected reply
                # was billed), zero-token guard (a turn-1 connection
                # failure billed nothing — no $0 record, no spurious
                # unpriced marker), and a None per-turn entry for the
                # raising turn (the list length equals the turns billed).
                # #609 review: the coercions are GUARDED — a foreign
                # exception with a non-int-coercible token attr must not
                # replace the original (the ENG-1 class; in-tree carriers
                # int-coerce at construction, this is the belt).
                #
                # #626 round 4: that read — and the guard, and the per-turn
                # entry — now come from the ONE shared error-path constructor
                # (llm_client.error_path_turn, beside normalize_cache_usage;
                # the same channel the F-A1 fix built for
                # helpers.simple_completion). The guarded coercion moved
                # INSIDE it unchanged, and it carries the two things this
                # site had re-derived and got wrong:
                #   * the raising turn's own ``usage_details`` instead of a
                #     hard-coded None entry. #626 prices the cache entirely
                #     off usage_details, so the None dropped the rejected
                #     turn's cache read from the cost and from both cache
                #     line items — and agent_state is the ONLY carrier of a
                #     failed attempt's spend (agent_metadata is absent on
                #     error), so it was dropped from the enhance summary, the
                #     checkpoint and the resume at once. $0.075 against
                #     $0.120 real on the shipped claude-opus-5 rate.
                #   * ``billed``, which consults the CACHE counts: on the
                #     EXCLUSIVE (anthropic) shape a full cache hit arrives as
                #     0 input / 0 output with a 90k billed read, which the
                #     input/output-only guard dropped WHOLESALE.
                turn = error_path_turn(exc)
                exc_in = turn.input_tokens
                exc_out = turn.output_tokens
                attempt_cost = 0.0
                # #626/PR#661 hunt F4: the failed attempt's unpriced ids,
                # BOTH kinds (replaces the single ``attempt_unpriced``).
                # Pre-seeded here so the except-arm below — which must never
                # raise over the original exception — reads a defined value.
                attempt_kinds = {"unpriced_models": None,
                                 "unpriced_cache_models": None}
                if (total_input_tokens or total_output_tokens
                        or turn.billed):
                    # ENG-1 (#609 pre-code check): an accounting failure
                    # here must never replace the original exception —
                    # its retryability class (rate_limit vs connection vs
                    # structural) is what the enhance retry loop keys on.
                    # The guard is load-bearing, not hygiene: a poisoned
                    # pricing dict would otherwise reclassify a transient
                    # rate limit as a non-retryable KeyError.
                    try:
                        turn_details = per_turn_usage_details + turn.entries
                        # #797 (the r1-F4 catch): the raising turn's OWN
                        # billed usage has NO cost channel (the unifier's
                        # error paths attach tokens, never the harvested
                        # cost) — threading the accumulated provider cost
                        # here would label the conversation 'provider' while
                        # that turn's charge is missing (a silent under-
                        # count; at base the same shape took the LOUD path).
                        # Fall back to the table/loud path when the raising
                        # turn billed anything.
                        _err_provider_cost = (
                            per_turn_provider_cost
                            if not (exc_in or exc_out or turn.billed)
                            else None)
                        call_record = self.tracker.record_call(
                            model=self.binding.model,
                            input_tokens=total_input_tokens + exc_in,
                            output_tokens=total_output_tokens + exc_out,
                            pricing=lookup_pricing(self.binding),
                            **({"provider_cost_usd": _err_provider_cost}
                               if _err_provider_cost is not None else {}),
                            usage_details=turn_details,
                            turns=len(turn_details),
                            # #697 fable-F4: the raising path's record rides
                            # the per-turn accumulation like every exit.
                            dropped_block_kinds=(dict(per_turn_dropped)
                                                 if per_turn_dropped else None),
                        )
                        # the reads live INSIDE the guard's try: a double
                        # returning None from record_call must hit the
                        # guard, not turn into an AttributeError that
                        # replaces the original exception.
                        attempt_cost = call_record.get("cost_usd", 0.0)
                        # #626/PR#661 hunt F4: BOTH kinds — agent_state is
                        # the ONLY carrier of a failed attempt's spend
                        # (agent_metadata is absent on error), so a cache
                        # kind dropped here is dropped from the enhance
                        # summary, the checkpoint and the resume at once.
                        attempt_kinds = unit_unpriced_kinds(self.tracker)
                    except Exception:
                        # #609/#605: the swallowed accounting failure must be
                        # LOUD in the artifacts, not just stderr — tick the
                        # accounting-error counter so get_totals()/the step
                        # reports carry the marker (never a complete-looking
                        # artifact). The import is module-level: an import
                        # failure here would replace the original exception
                        # (the ENG-1 class). The print is itself guarded: a
                        # closed/encoding-broken stderr raising HERE would
                        # replace the original exception — the exact class
                        # this handler exists to prevent.
                        try:
                            record_accounting_error()
                        except Exception:
                            pass  # the counter is module-level: unreachable
                                  # in-tree; a poisoned registry module is the
                                  # concern — the original error outranks it
                        try:
                            print(f"[agent] accounting record failed for the "
                                  f"failed attempt of {unit_id}: "
                                  f"{sys.exc_info()[0].__name__} (the tracker "
                                  f"has no record of this attempt; "
                                  f"agent_state carries its tokens but "
                                  f"cost_usd=0.0 and no unpriced marker; the "
                                  f"original error is re-raised)",
                                  file=sys.stderr)
                        except Exception:
                            pass  # stderr unavailable — the #605 counter is
                                  # the durable signal
                # Attach agent state so the caller knows how far we got.
                # Covers LLMRateLimitError (adapter has already reported
                # to the global rate limiter) and anything else. #609:
                # the state carries the SAME numbers the tracker recorded
                # (tokens incl. the raising turn's; priced cost; the #216
                # unpriced marker, present-only) so the enhance summary,
                # checkpoints, and resume fold what the tracker has.
                exc.agent_state = {
                    "iteration": iterations,
                    "max_iterations": MAX_ITERATIONS,
                    "tokens_used": (total_input_tokens + exc_in)
                    + (total_output_tokens + exc_out),
                    "input_tokens": total_input_tokens + exc_in,
                    "output_tokens": total_output_tokens + exc_out,
                    "cost_usd": attempt_cost,
                    **incomplete_markers(
                        attempt_kinds["unpriced_models"],
                        attempt_kinds["unpriced_cache_models"]),
                }
                raise

            total_input_tokens += result.input_tokens
            total_output_tokens += result.output_tokens
            per_turn_usage_details.append(result.usage_details)
            # #797: accumulate the provider's own reported cost per turn
            if result.provider_cost_usd is not None:
                per_turn_provider_cost = (
                    (per_turn_provider_cost or 0.0) + result.provider_cost_usd)
            # #697: accumulate the dropped-block per-kind counts per turn
            # (the #625/#660 diagnostic rides every record like the cost does)
            if getattr(result, "dropped_block_kinds", None):
                for _kind, _n in result.dropped_block_kinds.items():
                    per_turn_dropped[_kind] = (per_turn_dropped.get(_kind, 0)
                                               + int(_n))

            assistant_content = result.content
            stop_reason = result.stop_reason

            if self.verbose:
                # Print text blocks
                for block in assistant_content:
                    if isinstance(block, TextBlock):
                        print(f"    Agent: {block.text[:200]}...")

            # Check if we're done (finish tool called or no more tool use)
            if stop_reason == "end_turn":
                # Model finished without calling finish tool
                # Return default result
                if self.verbose:
                    print("  Agent ended without calling finish tool")

                # Record spend even on this degenerate exit, so the tracker and the
                # per-unit metadata don't undercount tokens/cost.
                call_record = self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    provider_cost_usd=per_turn_provider_cost,
            dropped_block_kinds=(dict(per_turn_dropped)
                                 if per_turn_dropped else None),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                )
                return AgentResult(
                    include_functions=self._best_effort_includes(),
                    usage_context=self._exit_usage_context("Agent did not complete analysis"),
                    security_classification=INCOMPLETE_CLASSIFICATION,
                    classification_reasoning="Analysis incomplete",
                    confidence=0.3,
                    exit_kind="end_turn_without_finish",
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    is_entry_point=is_entry_point,
                    reachable_from_entry=reachable_from_entry,
                    entry_point_path=entry_point_path,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    cost_usd=call_record.get("cost_usd", 0.0),
                    **unit_unpriced_kinds(self.tracker),
                    usage_details=per_turn_usage_details,
                )

            tool_results: list[ToolResultBlock] = []
            finish_result = None

            for block in assistant_content:
                if isinstance(block, ToolUseBlock):
                    tool_name = block.name
                    tool_input = block.input
                    tool_use_id = block.id

                    if self.verbose:
                        print(f"    Tool: {tool_name}({json.dumps(tool_input)[:100]}...)")

                    tool_outcome = self.tool_executor.execute(tool_name, tool_input)

                    if self.verbose:
                        result_preview = str(tool_outcome)[:200]
                        print(f"    Result: {result_preview}...")

                    # Check for finish
                    if tool_name == "finish" and tool_outcome.get("status") == "complete":
                        finish_result = tool_outcome.get("result", {})
                        # Still add to tool_results so the conversation
                        # has a balanced tool_use / tool_result pair —
                        # some adapters validate this strictly.
                        tool_results.append(
                            ToolResultBlock(
                                tool_use_id=tool_use_id,
                                name=tool_name,
                                content=cap_tool_result_content(tool_outcome),
                            )
                        )
                        break
                    else:
                        tool_results.append(
                            ToolResultBlock(
                                tool_use_id=tool_use_id,
                                name=tool_name,
                                content=cap_tool_result_content(tool_outcome),
                            )
                        )

            # R2-B: a finish call on a turn the model TRUNCATED (stop_reason ==
            # "max_tokens") is not a trustworthy complete classification — a
            # truncated finish defaulting security_classification to "neutral"
            # would silently drop a unit from the analysed set (a coverage/recall
            # loss). Treat it as INCOMPLETE, mirroring this agent's degenerate-exit
            # handling and the verifier's max_tokens gate.
            if finish_result and stop_reason == "max_tokens":
                call_record = self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    provider_cost_usd=per_turn_provider_cost,
            dropped_block_kinds=(dict(per_turn_dropped)
                                 if per_turn_dropped else None),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                )
                return AgentResult(
                    include_functions=self._best_effort_includes(),
                    usage_context=self._exit_usage_context("Agent finish call truncated at max_tokens"),
                    security_classification=INCOMPLETE_CLASSIFICATION,
                    classification_reasoning="Analysis incomplete - finish call truncated",
                    confidence=0.3,
                    exit_kind="finish_truncated",
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    is_entry_point=is_entry_point,
                    reachable_from_entry=reachable_from_entry,
                    entry_point_path=entry_point_path,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    cost_usd=call_record.get("cost_usd", 0.0),
                    **unit_unpriced_kinds(self.tracker),
                    usage_details=per_turn_usage_details,
                )

            # If finish was called, return result
            if finish_result:
                # Record token usage
                call_record = self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    provider_cost_usd=per_turn_provider_cost,
            dropped_block_kinds=(dict(per_turn_dropped)
                                 if per_turn_dropped else None),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                )

                return AgentResult(
                    include_functions=finish_result.get("include_functions", []),
                    usage_context=finish_result.get("usage_context", ""),
                    security_classification=finish_result.get("security_classification", "neutral"),
                    classification_reasoning=finish_result.get("classification_reasoning", ""),
                    confidence=finish_result.get("confidence", 0.5),
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    is_entry_point=is_entry_point,
                    reachable_from_entry=reachable_from_entry,
                    entry_point_path=entry_point_path,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    cost_usd=call_record.get("cost_usd", 0.0),
                    **unit_unpriced_kinds(self.tracker),
                    usage_details=per_turn_usage_details,
                )

            # Add assistant message and tool results to conversation.
            # Echo only the block kinds the loop consumes (Text + ToolUse);
            # a future 4th block kind would throw on re-serialization.
            echoed = [b for b in assistant_content if isinstance(b, (TextBlock, ToolUseBlock))]
            messages.append(Message(role="assistant", content=echoed))

            # Only add user message with tool results if there are results
            # (empty content triggers API error: "user messages must have non-empty content")
            if tool_results:
                messages.append(Message(role="user", content=list(tool_results)))
            else:
                # No tool calls but model didn't end — treat as incomplete
                if self.verbose:
                    print("  No tool calls in response, treating as incomplete")
                # Record spend even on this degenerate exit.
                call_record = self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    provider_cost_usd=per_turn_provider_cost,
            dropped_block_kinds=(dict(per_turn_dropped)
                                 if per_turn_dropped else None),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                )
                return AgentResult(
                    include_functions=self._best_effort_includes(),
                    usage_context=self._exit_usage_context("Agent response had no tool calls"),
                    security_classification=INCOMPLETE_CLASSIFICATION,
                    classification_reasoning="Analysis incomplete - no tool calls",
                    confidence=0.3,
                    exit_kind="no_tool_calls",
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    is_entry_point=is_entry_point,
                    reachable_from_entry=reachable_from_entry,
                    entry_point_path=entry_point_path,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    cost_usd=call_record.get("cost_usd", 0.0),
                    **unit_unpriced_kinds(self.tracker),
                    usage_details=per_turn_usage_details,
                )

        # Max iterations reached
        if self.verbose:
            print(f"  Max iterations ({MAX_ITERATIONS}) reached")

        # Record token usage
        call_record = self.tracker.record_call(
            model=self.binding.model,
            input_tokens=total_input_tokens,
            output_tokens=total_output_tokens,
            pricing=lookup_pricing(self.binding),
            # #797 (the r1-F1 catch): the SIXTH record site — a tool-heavy
            # unit that exhausts MAX_ITERATIONS is the exit a rich agent run
            # most plausibly takes; the accumulated provider cost must ride
            # it like every other exit.
            provider_cost_usd=per_turn_provider_cost,
            dropped_block_kinds=(dict(per_turn_dropped)
                                 if per_turn_dropped else None),
            usage_details=per_turn_usage_details,
            turns=len(per_turn_usage_details),
        )

        return AgentResult(
            include_functions=self._best_effort_includes(),
            usage_context=self._exit_usage_context("Analysis terminated - max iterations reached"),
            security_classification=INCOMPLETE_CLASSIFICATION,
            classification_reasoning="Could not complete analysis within iteration limit",
            confidence=0.2,
            exit_kind="max_iterations",
            iterations=iterations,
            total_tokens=total_input_tokens + total_output_tokens,
            is_entry_point=is_entry_point,
            reachable_from_entry=reachable_from_entry,
            entry_point_path=entry_point_path,
            input_tokens=total_input_tokens,
            output_tokens=total_output_tokens,
            cost_usd=call_record.get("cost_usd", 0.0),
            **unit_unpriced_kinds(self.tracker),
            usage_details=per_turn_usage_details,
        )


def _assemble_include_parts(index, include_functions: list, current_code: str, boundary: str) -> list:
    """#730: the include list's parts for the budgeted assembly.

    Every entry resolves through the index to a body; a body is skipped when
    it is a duplicate (the same code as another part) — and, for a
    best-effort entry (one the agent READ before an early exit, not one the
    finish tool chose), when its code is already present in the unit's code
    (the unit's own body, or a static dependency the parser inlined). The
    best-effort parts are then capped at ``BEST_EFFORT_INCLUDE_CAP`` NEW
    bodies. Returns ``[(boundary-prefixed neutralized text, file_path)]`` in
    list order — the budget then keeps what fits.
    """
    parts: list = []
    seen_code = {current_code}
    seen_ids = set()
    best_effort_new = 0
    for func_info in include_functions:
        if not isinstance(func_info, dict):
            continue
        func_id = func_info.get("id", "")
        if not isinstance(func_id, str) or not func_id or func_id in seen_ids:
            continue
        func_data = index.get_function(func_id)
        if not (func_data and func_data.get("code")):
            continue
        code = func_data["code"]
        seen_ids.add(func_id)
        is_best_effort = func_info.get("reason") == _BEST_EFFORT_REASON
        # r2-F4: symmetric — a best-effort body that CONTAINS the unit's code
        # (an enclosing class or outer function) re-inlines the unit itself
        if code in seen_code or (is_best_effort and current_code
                                and (code in current_code or current_code in code)):
            continue
        if is_best_effort:
            if best_effort_new >= BEST_EFFORT_INCLUDE_CAP:
                continue
            best_effort_new += 1
        seen_code.add(code)
        # #723 (T1 round-6, the 8th producer): the joined parts are
        # scanned-repo source — a boundary-shaped line in them would split
        # the unit at the consumer and relabel the payload do-not-analyze.
        # The producers' contract: defang every part before it enters the blob.
        colon_idx = func_id.rfind(":")
        parts.append((boundary + neutralize_boundaries(code),
                      func_id[:colon_idx] if colon_idx > 0 else None))
    return parts


def enhance_unit_with_agent(
    unit: dict,
    index: RepositoryIndex,
    binding: PhaseBinding,
    tracker: TokenTracker = None,
    verbose: bool = False,
    entry_points: Optional[Set[str]] = None,
    reachability: Optional[ReachabilityAnalyzer] = None,
) -> dict:
    """
    Enhance a single unit using the agentic approach.

    Args:
        unit: Unit from dataset
        index: Repository index for searching
        binding: Phase binding for the enhance phase (provider+model).
        tracker: Token tracker
        verbose: Print debug info
        entry_points: Set of func_ids that are entry points (optional)
        reachability: ReachabilityAnalyzer for checking user input paths (optional)

    Returns:
        Enhanced unit with agent_context field including reachability info
    """
    agent = ContextAgent(
        index=index,
        binding=binding,
        tracker=tracker,
        verbose=verbose,
        entry_points=entry_points,
        reachability=reachability,
    )

    # Extract unit info
    unit_id = unit.get("id", "unknown")
    unit_type = unit.get("unit_type", "function")
    code_section = unit.get("code", {})
    primary_code = code_section.get("primary_code", "")
    static_deps = unit.get("metadata", {}).get("direct_calls", [])
    static_callers = unit.get("metadata", {}).get("direct_callers", [])

    # Run agent
    result = agent.analyze_unit(
        unit_id=unit_id,
        unit_type=unit_type,
        primary_code=primary_code,
        static_deps=static_deps,
        static_callers=static_callers
    )

    # Add result to unit
    unit["agent_context"] = result.to_dict()

    # Assemble additional code if functions were identified
    # #614: the assembly is PRESERVE-ON-FAILURE — a raise here must never
    # let the caller's except overwrite the completed, paid classification
    # stored above (the context_enhancer handler replaced it with an error
    # dict, destroying the verdict and its metadata). The completed
    # context stays; the assembly failure is marked separately.
    kept: list = []
    if result.include_functions:
        try:
            FILE_BOUNDARY = boundary_for_language(unit.get("language"))
            current_code = unit["code"]["primary_code"]
            # #730 (r1-F1/F2/F3): the include list is assembled through the
            # #721 budget (the agentic consumer never applied it — a completed
            # analysis's list was uncapped, and the best-effort list of an
            # early exit could carry ten full bodies into a context overflow
            # at analysis); bodies already present in the unit's code are
            # skipped for the best-effort entries (a self-read, or a static
            # dependency the parser already inlined — the prompt tells the
            # agent to read those FIRST, so they would otherwise spend the
            # ten slots on duplicates); every body is deduplicated by code.
            parts = _assemble_include_parts(index, result.include_functions, current_code, FILE_BOUNDARY)
            # C730-02: a list that added NO part leaves the primary exactly as
            # the parser left it — the agentic stage budgets the assembly it
            # grew, it never truncates a primary it did not touch (the
            # unresolved-id list of a completed finish used to be a no-op)
            if parts:
                # C730-06: the agentic stage budgets ONLY the parts it ADDS —
                # it never cuts the primary the parser already built. The cap
                # floor is the primary's own length, so the agent's parts are
                # selected against the budget REMAINING after the primary and
                # a primary that alone exceeds the cap degrades to the
                # marker-only path (every part omitted, the overflow recorded
                # by the marker + `enhanced_truncated`) instead of being
                # truncated. Reachable two ways: a primary parsed under a
                # raised `--max-enhanced-chars`, and the 60,001–60,110 band
                # `assemble_budgeted_parts` itself emits at the DEFAULT cap —
                # both were cut mid-line, the parser's own #721 marker
                # deleted, and `deps_inlined=False`/`files_included=[]`
                # written over dependency code that is still present.
                max_chars = max(DEFAULT_MAX_ENHANCED_CODE_CHARS, len(current_code))
                budget = budget_chunks([(current_code, None)] + parts,
                                       max_chars, FILE_BOUNDARY)
                kept = budget.included[1:]
                additional_files = {file_path for _, file_path in kept if file_path}
                # #614 review: compute the metadata into locals FIRST and
                # commit primary_code + primary_origin LAST — a raise in the
                # metadata computation no longer leaves inlined code with
                # deps_inlined unset (a partial state the wrap would swallow).
                origin = unit["code"].get("primary_origin", {})
                current_files = set(origin.get("files_included", []))
                if budget.primary_truncated:
                    # C730-05: the PRIMARY was cut — the parser's provenance
                    # may name dependency code that is no longer there.
                    # Unreachable by construction since C730-06 floors the cap
                    # at the primary's length; retained as the guard that
                    # holds if `budget_chunks`' primary rule ever changes.
                    origin["deps_inlined"] = False
                    origin["files_included"] = []
                else:
                    # r2-F2 + C730-05: deps_inlined describes the dependency
                    # code PRESENT in the assembled code (#721's rule): the
                    # parser's static inlining survives a budget that kept
                    # none of the agent's new parts (a marker-only assembly)
                    origin["deps_inlined"] = bool(kept) or bool(origin.get("deps_inlined"))
                    if kept:
                        origin["files_included"] = list(current_files | additional_files)
                assembled = "".join(text for text, _ in budget.included) + (budget.marker or "")
                origin["enhanced_length"] = len(assembled)
                unit["code"]["primary_code"] = assembled
                if budget.marker:
                    origin["enhanced_truncated"] = True
                unit["code"]["primary_origin"] = origin
        except Exception as exc:
            # #614: PRESERVE the completed classification + its usage — the
            # caller's except must never overwrite paid work with an error
            # dict. The failure is marked INSIDE the stored context (a
            # separate assembly_error key; the classification, the reasoning,
            # the confidence, and the recorded usage all survive).
            unit["agent_context"].setdefault("assembly_error", {
                "exception_class": type(exc).__name__,
                "message": str(exc)[:500],
            })
            print(f"[Enhance] assembly failed after a completed analysis "
                  f"({type(exc).__name__}): {exc} — the classification is "
                  "preserved; the additional code was not inlined",
                  file=sys.stderr)

    # r3-F1: what the consumer actually DELIVERED is stamped on EVERY unit
    # (0 without an include list, 0 when every read was already present — the
    # common early-exit shape: the prompt reads the inlined static deps
    # first — or resolved to nothing, and 0 after an assembly error), so the
    # stats never count a requested id as delivered context and a stale
    # value never survives a re-enhance
    _code = unit.get("code")
    if isinstance(_code, dict):
        # C730-04: a malformed non-dict origin failed inside the wrap above
        # — the stamp is skipped rather than raising outside it
        _origin = _code.get("primary_origin")
        if not _origin or isinstance(_origin, dict):
            _origin = _origin if isinstance(_origin, dict) else {}
            _origin["functions_inlined"] = len(kept) if result.include_functions and "assembly_error" not in unit["agent_context"] else 0
            _code["primary_origin"] = _origin
    return unit


def create_reachability_context(
    functions: dict,
    call_graph: dict,
    reverse_call_graph: dict
) -> tuple[Set[str], ReachabilityAnalyzer]:
    """
    Create entry points and reachability analyzer from call graph data.

    This is a convenience function to set up reachability analysis
    from the output of CallGraphBuilder.

    Args:
        functions: Dict mapping func_id to function metadata
        call_graph: Forward call graph (func_id -> [called_func_ids])
        reverse_call_graph: Reverse call graph (func_id -> [caller_func_ids])

    Returns:
        Tuple of (entry_points, reachability_analyzer)

    Example:
        # From call graph builder output
        entry_points, reachability = create_reachability_context(
            functions=call_graph_data['functions'],
            call_graph=call_graph_data['call_graph'],
            reverse_call_graph=call_graph_data['reverse_call_graph']
        )

        # Use with enhance_unit_with_agent
        enhanced = enhance_unit_with_agent(
            unit, index,
            entry_points=entry_points,
            reachability=reachability
        )
    """
    # Detect entry points
    detector = EntryPointDetector(functions, call_graph)
    entry_points = detector.detect_entry_points()

    # Create reachability analyzer
    reachability = ReachabilityAnalyzer(
        functions=functions,
        reverse_call_graph=reverse_call_graph,
        entry_points=entry_points
    )

    return entry_points, reachability
