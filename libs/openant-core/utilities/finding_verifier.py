"""
Stage 2 Finding Verifier (Enhanced)

Stage 2 of the two-stage vulnerability analysis pipeline.
Uses Opus with tool access to validate Stage 1 assessments by exploring
the codebase - searching function usages, reading definitions, and
tracing call paths.

Key Improvements:
    1. Explicit vulnerability definitions (exploitable NOW vs dangerous design)
    2. Required exploit path tracing (entry point -> sink)
    3. Consistency cross-check for similar code patterns
    4. Structured output with exploit_path field
    5. Batch verification with consistency validation

The verifier asks: "Can an attacker exploit this NOW in the current codebase?"
It validates by tracing the complete exploit path from attacker input to sink.

Available Tools:
    - search_usages: Find where a function is called
    - search_definitions: Find where a function is defined
    - read_function: Get full function code by ID
    - list_functions: List all functions in a file
    - finish: Complete verification with verdict and exploit path

Classes:
    VerificationResult: Dataclass containing verdict, exploit path, explanation
    FindingVerifier: Main verifier class with verify_result() and verify_batch() methods
"""

import json
import logging
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Optional

from .context_enhancer import _build_error_info, _summary_error_bucket
from .llm_client import (TokenTracker, error_path_turn,
                         get_global_tracker, incomplete_markers,
                         turn_has_spend, unpriced_kinds_from, usage_cost, usage_tokens)
from .llm import (
    LLMRateLimitError,
    Message,
    PhaseBinding,
    TextBlock,
    ToolDef,
    ToolResultBlock,
    ToolUseBlock,
    lookup_pricing,
)
# #290: this loop bypasses simple_text (it needs raw content blocks for the
# tool conversation), so it takes its output budget from the SAME constant as
# simple_text's default — a private 4096 here is how PR #242's raise never
# reached verify on any route.
from .llm.helpers import DEFAULT_MAX_TOKENS
from .json_extract import extract_json_object

# Null logger that discards all messages (used when no logger provided)
_null_logger = logging.getLogger("null_verifier")
_null_logger.addHandler(logging.NullHandler())
from .agentic_enhancer.repository_index import RepositoryIndex
from .agentic_enhancer.tools import ToolExecutor
# #291: the enhance loop has capped its conversation input since PR #133
# (MAX_PROMPT_CHARS on inlined primary_code, cap_tool_result_content on every
# serialized tool result) with a comment naming the failure mode — unbounded
# input growth until context overflow (400). This loop is structurally
# identical (20-iteration tool conversation) and applied NEITHER cap: raw
# json.dumps(outcome) appended every turn, so verify's input grew without
# bound. Reuse the enhance caps rather than redefining them, so the two
# loops cannot drift apart.
from .agentic_enhancer.agent import (
    MAX_PROMPT_CHARS,
    cap_tool_result_content,
)
# RE-EXPORT, not unused: core/verifier.py imports MAX_TOOL_RESULT_CHARS
# from THIS module (it feeds the "max_tool_result_chars" key in the
# verify output schema). A same-file usage scan will not see it — the
# #482-trap's from-import form. Keep the explicit re-export + noqa.
from .agentic_enhancer.agent import MAX_TOOL_RESULT_CHARS as MAX_TOOL_RESULT_CHARS  # noqa: F401
from prompts.verification_prompts import (
    get_verification_prompt,
    get_verification_system_prompt,
    get_consistency_check_prompt
)
from core.analysis_core import split_unit_id
from core.verdict_taxonomy import DISCLOSURE_DROPPED, FINDING_VERDICT_ORDER
from parsers.enhanced_code_budget import cap_keeping_disclosure

# #448 (wave r1, three axes): the correction targets are the verify `finish`
# enum — FINDING_VERDICT_ORDER, nothing else. STAGE2_VERDICTS is a DIFFERENT
# key (the reporter's derived stage2_verdict display field: no producer ever
# writes confirmed/agreed/unverified/rejected into `finding`, and admitting
# them re-opened the exact bucket-drop this fix closes — a conformant-looking
# "confirmed" is a MORE plausible model emission than "MAYBE VULNERABLE").
# error and insufficient_context are legitimate STATES of `finding` but not
# legitimate CORRECTION TARGETS: both are outside DISCLOSURE_DROPPED, so
# admitting them let a pattern-similarity pass move a conclusively-EXPLOITABLE
# row to an uncounted/unverified shape PAST the F-KB-1b guard (the exact class
# #195/#243 closed). With FINDING_VERDICT_ORDER alone, every admitted
# non-DROPPED value is vulnerable/bypassable — the guard's complement is
# well-defined.
_CORRECTABLE_STAGE2_FINDINGS = frozenset(FINDING_VERDICT_ORDER)

# Import application context type for type hints
try:
    from context.application_context import ApplicationContext
except ImportError:
    ApplicationContext = None


MAX_ITERATIONS = 20
# #290: was a private 4096 — half of simple_text's raised default, on the
# largest units in the scan, by a route PR #242 could not reach. A truncated
# finish call is deliberately downgraded to verification-incomplete (FN-safe
# direction), so an undersized cap silently converts adjudications into
# needs_review. Shares simple_text's thinking-era budget; see
# llm/helpers.py:DEFAULT_MAX_TOKENS.
MAX_TOKENS_PER_RESPONSE = DEFAULT_MAX_TOKENS

# #296: the ONE incomplete-verification marker the conclusive-exploit-path
# guards exact-match today. Deliberately a single string — introducing the
# constant must NOT change which inputs match. Widening it to the other
# incomplete markers ("Verification incomplete (finish call truncated at
# max_tokens)", "... (no tool calls)", the errored note, or model-authored
# text) would make BOTH guards return False more often, and for both that
# is the false-negative direction traced in #296: _has_conclusive_exploit_path
# stops protecting the Stage-1 verdict, and _has_conclusive_exploitable_path
# stops blocking the downgrade into DISCLOSURE_DROPPED — re-opening the
# silent vulnerable->safe/inconclusive/rejected family PR #195/#243 closed.
# Any behavior change here must be direction-aware first (see #296's
# suggested-fix section): an unfinished verification must not become the
# reason a finding is downgraded out of disclosure.
INCOMPLETE_VERIFICATION_MARKER = "Max iterations reached"


# Expected JSON shape of a verifier `finish` response — handed to JSONCorrector
# so a malformed-but-recoverable verifier reply is repaired into THIS shape (no
# verdict) rather than the default vuln schema, and its success is gated on the
# verifier's own required keys instead of a nonexistent ``verdict`` field.
_VERIFY_JSON_SCHEMA = """{
    "agree": true,
    "correct_finding": "safe | protected | bypassable | vulnerable | inconclusive",
    "exploit_path": {"entry_point": null, "data_flow": [], "sink_reached": false, "attacker_control_at_sink": "none", "path_broken_at": null},
    "explanation": "Detailed explanation of your analysis",
    "security_weakness": null
}"""


# Enhanced finish tool with exploit_path structure
VERIFICATION_TOOLS = [
    {
        "name": "search_usages",
        "description": "Search for all places where a function is called/used in the codebase. Use this to trace how attacker input flows through the code.",
        "input_schema": {
            "type": "object",
            "properties": {
                "function_name": {
                    "type": "string",
                    "description": "Name of the function to find usages of"
                }
            },
            "required": ["function_name"]
        }
    },
    {
        "name": "search_definitions",
        "description": "Search for where a function is defined. Use this to understand what a function does.",
        "input_schema": {
            "type": "object",
            "properties": {
                "function_name": {
                    "type": "string",
                    "description": "Name of the function to find definition of"
                }
            },
            "required": ["function_name"]
        }
    },
    {
        "name": "read_function",
        "description": "Read the full source code of a function by its ID. Use this to analyze function behavior.",
        "input_schema": {
            "type": "object",
            "properties": {
                "function_id": {
                    "type": "string",
                    "description": "Function identifier in format 'file/path.ts:functionName'"
                }
            },
            "required": ["function_id"]
        }
    },
    {
        "name": "list_functions",
        "description": "List all functions defined in a specific file.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to the file relative to repository root"
                }
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "finish",
        "description": "Complete the verification with your verdict and exploit path analysis.",
        "input_schema": {
            "type": "object",
            "properties": {
                "agree": {
                    "type": "boolean",
                    "description": "Whether you agree with Stage 1's assessment"
                },
                "correct_finding": {
                    "type": "string",
                    "enum": ["safe", "protected", "bypassable", "vulnerable", "inconclusive"],
                    "description": "The correct finding based on exploit path analysis"
                },
                "exploit_path": {
                    "type": "object",
                    "description": "Analysis of the exploit path from attacker input to sink",
                    "properties": {
                        "entry_point": {
                            "type": ["string", "null"],
                            "description": "Where attacker input enters (null if none found)"
                        },
                        "data_flow": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Steps showing how data flows from entry to sink"
                        },
                        "sink_reached": {
                            "type": "boolean",
                            "description": "Whether attacker-controlled data reaches the vulnerable operation"
                        },
                        "attacker_control_at_sink": {
                            "type": "string",
                            "enum": ["full", "partial", "none"],
                            "description": "Level of attacker control at the dangerous operation"
                        },
                        "path_broken_at": {
                            "type": ["string", "null"],
                            "description": "Where/why the exploit path breaks (null if complete)"
                        }
                    }
                },
                "explanation": {
                    "type": "string",
                    "description": "Detailed explanation of your analysis"
                },
                "security_weakness": {
                    "type": ["string", "null"],
                    "description": "Any dangerous patterns that exist but aren't currently exploitable (optional)"
                }
            },
            "required": ["agree", "correct_finding", "explanation"]
        }
    }
]


def _verify_body_sha(result: dict, code_by_route: dict) -> "str | None":
    """#724: the body this verification was (or would be) reached on — the
    code the verifier sends for the unit's route; a digest of it rides the
    verify row so a later resume can refuse a verdict reached on another
    body. None when no body is in hand."""
    import hashlib
    route_key = result.get("route_key", "unknown")
    body = code_by_route.get(route_key, "") if code_by_route else ""
    if not isinstance(body, str) or not body:
        return None
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


def _cp_verify_source_drift(cp_data: dict, current_sha: "str | None") -> bool:
    """#724: did this verify row verify ANOTHER body of the unit? True when the
    row records a digest and the fresh body's digest differs (a vanished
    fresh body is a change, as on the enhance and analyze legs). A row without
    a digest (pre-#724) restores as before."""
    recorded = (cp_data or {}).get("source_sha256")
    if not recorded:
        return False
    return recorded != current_sha


def _merge_prior_usage(prior, usage) -> dict | None:
    """#727: a retried unit's checkpoint usage is CUMULATIVE across attempts.

    The resume reader folds every persisted row's usage into the tracker at
    the start of a resume (correct within that resume), and a retry then
    SAVES its row under the same key — a row built from the current result
    only replaces the prior attempt's record, so the NEXT resume orphans it
    (the #609 class the agentic enhance fixed with ``prior_spend``). Both
    writers merge the prior row's usage into the retried row through this
    one helper: the three numbers sum, both unpriced kinds union, and the
    block is written only when the merged record has spend (the F661-3
    predicate — a zero-token retry after a billed failure keeps the
    failure's dollars). ``prior`` is the loaded row's usage block (any
    shape); ``usage`` is this attempt's per-unit record. None when nothing
    was ever spent.
    """
    prior = prior if isinstance(prior, dict) else {}
    usage = usage if isinstance(usage, dict) else {}
    # the shared readers: a hostile prior value never aborts the writer
    # nor fabricates a figure (a non-finite or negative cost reads as zero)
    merged = {
        "input_tokens": usage_tokens(prior.get("input_tokens")) + usage_tokens(usage.get("input_tokens")),
        "output_tokens": usage_tokens(prior.get("output_tokens")) + usage_tokens(usage.get("output_tokens")),
        "cost_usd": round(usage_cost(prior.get("cost_usd")) + usage_cost(usage.get("cost_usd")), 6),
    }
    _p_u, _p_c = unpriced_kinds_from(prior)
    _n_u, _n_c = unpriced_kinds_from(usage)
    if not turn_has_spend(merged, unpriced=_p_u + _n_u, unpriced_cache=_p_c + _n_c):
        return None
    if _p_u or _n_u:
        merged["unpriced_models"] = sorted(set(_p_u) | set(_n_u))
    if _p_c or _n_c:
        merged["unpriced_cache_models"] = sorted(set(_p_c) | set(_n_c))
    return merged


def _resolve_stage1_finding(result: dict) -> str:
    """Resolve a Stage-1 result's classification for verification.

    A verdict-only result (``{"verdict": "vulnerable"}`` with no ``finding``
    key) must fall back to its raw ``verdict`` before the ``inconclusive``
    default — otherwise a real VULNERABLE is silently downgraded to
    ``inconclusive`` and dropped from the report.
    """
    return str(result.get("finding") or result.get("verdict") or "inconclusive").lower()



def _pattern_key_for_route_key(route_key: str) -> str:
    """Group by file and function signature pattern
    (e.g., "pkg/logger/console.go:*Msg.json" groups all json methods).
    #925: the split is the unit-id contract's (the FIRST colon) - a route id's
    function part carries colons of its own."""
    if ":" not in route_key:
        return route_key
    file_part, func_part = split_unit_id(route_key)
    # Normalize function name to find similar patterns
    # e.g., "errorMsg.json" and "infoMsg.json" -> "*Msg.json"
    normalized_func = re.sub(r'^[a-z]+Msg', '*Msg', func_part)
    return f"{file_part}:{normalized_func}"

def _more_severe(a: str, b: str) -> str:
    """Return the more-severe of two verdicts per FINDING_VERDICT_ORDER
    (index 0 = most severe). An unknown verdict ranks least-severe. Used to pick
    the surfacing verdict on a self-contradictory finish so a vuln on EITHER side
    is not dropped (FAM-REPORT-2)."""
    def _rank(v: str) -> int:
        v = str(v or "").strip().lower()
        return FINDING_VERDICT_ORDER.index(v) if v in FINDING_VERDICT_ORDER else len(FINDING_VERDICT_ORDER)
    return a if _rank(a) <= _rank(b) else b


@dataclass
class ExploitPath:
    """Structured exploit path analysis."""
    entry_point: Optional[str] = None
    data_flow: list = field(default_factory=list)
    sink_reached: bool = False
    attacker_control_at_sink: str = "none"  # "full", "partial", "none"
    path_broken_at: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "entry_point": self.entry_point,
            "data_flow": self.data_flow,
            "sink_reached": self.sink_reached,
            "attacker_control_at_sink": self.attacker_control_at_sink,
            "path_broken_at": self.path_broken_at
        }

    def is_complete(self) -> bool:
        """Check if exploit path is complete (exploitable)."""
        return (
            self.entry_point is not None and
            self.sink_reached and
            self.attacker_control_at_sink in ["full", "partial"] and
            self.path_broken_at is None
        )


@dataclass
class VerificationResult:
    """Result from Stage 2 verification."""
    agree: bool
    correct_finding: str
    explanation: str
    iterations: int
    total_tokens: int
    exploit_path: Optional[ExploitPath] = None
    security_weakness: Optional[str] = None
    # First-class "incomplete verification" state (PR #69 F4/F5). True on the
    # four degenerate fail-safe paths (unparseable text, no tool calls, max
    # iterations, finish-without-agree) where Stage 2 could NOT COMPLETE a
    # verdict. Distinct from a genuine disagreement: those paths keep
    # ``agree=False`` + ``correct_finding=finding`` (the Stage-1 verdict is
    # preserved, the finding stays surfaced), but downstream consumers must
    # NOT read ``agree=False`` here as "Stage 2 actively rejected". This flag
    # lets the reporter render "unverified" (not "rejected") and lets the
    # metrics bucket it as needs-review (not "safe").
    incomplete: bool = False
    # #521: the model-supplied verdict withheld by the incomplete-finish
    # severity rule, verbatim (None when nothing was withheld). Serialized
    # so the triager can see what the unfinished verification proposed.
    withheld_correct_finding: Optional[str] = None
    # #211 pass-through capture: per-turn provider usage detail dicts
    # (verbatim; None entries for turns that reported none). Serialized
    # into the unit's verification record so results_verified.json is
    # reconcilable against a provider bill; never summed, never in cost.
    usage_details: Optional[list] = None

    def to_dict(self) -> dict:
        result = {
            "agree": self.agree,
            "correct_finding": self.correct_finding,
            "explanation": self.explanation,
            "iterations": self.iterations,
            "total_tokens": self.total_tokens
        }
        if self.usage_details is not None:
            result["usage_details"] = self.usage_details
        if self.exploit_path:
            result["exploit_path"] = self.exploit_path.to_dict()
        if self.security_weakness:
            result["security_weakness"] = self.security_weakness
        # Always serialize the incomplete flag so downstream consumers
        # (core/reporter.py, core/verifier.py) can branch on it explicitly.
        result["incomplete"] = self.incomplete
        if self.withheld_correct_finding is not None:
            result["withheld_correct_finding"] = self.withheld_correct_finding
        return result


@dataclass
class ConsistencyCheckResult:
    """Result from consistency cross-check."""
    pattern_identified: str
    consistent_verdict: str
    findings_updated: list
    explanation: str

    def to_dict(self) -> dict:
        return {
            "pattern_identified": self.pattern_identified,
            "consistent_verdict": self.consistent_verdict,
            "findings_updated": self.findings_updated,
            "explanation": self.explanation
        }


class FindingVerifier:
    """Validates Stage 1 assessments using Opus with tool access."""

    def __init__(
        self,
        index: RepositoryIndex,
        binding: PhaseBinding,
        tracker: TokenTracker = None,
        verbose: bool = False,
        app_context: "ApplicationContext" = None,
        logger: logging.Logger = None,
    ):
        if not binding.adapter.supports_tools:
            raise ValueError(
                f"Stage 2 verification requires a tool-supporting adapter, "
                f"but the binding for phase {binding.phase!r} uses adapter "
                f"type {binding.adapter.name!r} which does not support tools."
            )
        self.index = index
        self.binding = binding
        self.tracker = tracker or get_global_tracker()
        self.verbose = verbose
        self.app_context = app_context
        self.tool_executor = ToolExecutor(index)
        self.logger = logger or _null_logger
        self._use_logger = logger is not None

        # Build typed tool defs once per verifier instance.
        self._tool_defs: list[ToolDef] = [
            ToolDef(
                name=td["name"],
                description=td["description"],
                input_schema=td["input_schema"],
            )
            for td in VERIFICATION_TOOLS
        ]

    def _log(self, level: str, msg: str, **extras):
        """Log a message, using logger if available, otherwise print if verbose."""
        if self._use_logger:
            log_func = getattr(self.logger, level, self.logger.info)
            log_func(msg, extra=extras)
        elif self.verbose:
            # Fallback to print for CLI usage
            suffix = " ".join(f"{k}={v}" for k, v in extras.items() if v is not None)
            print(f"    {msg} {suffix}" if suffix else f"    {msg}")

    def verify_result(
        self,
        code: str,
        finding: str,
        attack_vector: str,
        reasoning: str,
        files_included: list = None
    ) -> VerificationResult:
        """
        Validate a Stage 1 assessment with exploit path tracing.

        Args:
            code: The code that was assessed
            finding: Stage 1's finding
            attack_vector: Stage 1's attack vector
            reasoning: Stage 1's reasoning
            files_included: Optional list of files in context

        Returns:
            VerificationResult with verdict, exploit path, and explanation
        """
        # #291: cap the inlined unit code the way the enhance loop caps its
        # primary_code (MAX_PROMPT_CHARS) — an oversized unit otherwise
        # overflows the model context on turn 1. Explicit marker so the model
        # knows content was elided.
        # #927: the cut keeps the #721 disclosure line (the include parts the
        # enhancer appends after the primary may leave it mid-text)
        code = cap_keeping_disclosure(code, MAX_PROMPT_CHARS)
        user_prompt = get_verification_prompt(
            code=code,
            finding=finding,
            attack_vector=attack_vector,
            reasoning=reasoning,
            files_included=files_included,
            app_context=self.app_context
        )

        # Get system prompt with app context if available
        system_prompt = get_verification_system_prompt(self.app_context)

        messages: list[Message] = [
            Message(role="user", content=[TextBlock(user_prompt)])
        ]
        iterations = 0
        total_input_tokens = 0
        total_output_tokens = 0
        # #211 pass-through capture: per-turn provider usage detail dicts,
        # verbatim (None entries for turns whose provider reported none).
        # Passed to record_call as a list; never summed, never in cost.
        per_turn_usage_details: list = []
        # #697: the dropped-block per-kind accumulator for this call
        # (the #625/#660 diagnostic rides every record like the usage does)
        per_turn_dropped: dict[str, int] = {}

        while iterations < MAX_ITERATIONS:
            iterations += 1

            self._log("debug", f"Iteration {iterations}", iterations=iterations)

            # Adapter handles the rate-limiter wait/report dance internally.
            # #616: a mid-conversation raise must not vanish the accumulated
            # usage — the conversation's spend (the frame-local accumulation
            # plus the raising turn's own reported tokens) reaches the
            # tracker BEFORE the re-raise (the #537/#549 idiom, applied at
            # the boundary the verifier actually uses — this loop bypasses
            # helpers.simple_completion). Exactly-once: every normal exit
            # returns immediately after its own record_call, so this handler
            # can only fire on a path no other record took.
            try:
                # #692: the verify stage's stable system prefix opts into prompt
                # caching (5-minute TTL, the maintainer's ruling of 2026-09-24)
                response = self.binding.adapter.complete(
                    model=self.binding.model,
                    max_tokens=MAX_TOKENS_PER_RESPONSE,
                    system=system_prompt,
                    tools=self._tool_defs,
                    messages=messages,
                    cache_system_prefix=True,
                )
            except Exception as exc:
                # Only LLMResponseError carries the raising turn's usage;
                # connection/auth/limit errors contribute nothing (and a
                # turn-1 failure with zero accumulated usage writes NO
                # record — the helpers' guard, mirrored: record_call
                # appends a $0 call record unconditionally otherwise).
                #
                # #626 round 4: the raising turn is read through the ONE
                # shared error-path constructor (llm_client.error_path_turn,
                # beside normalize_cache_usage) — the same channel the F-A1
                # fix built for helpers.simple_completion. It brings the two
                # things this site re-derived and got wrong:
                #   * the turn's own ``usage_details``, instead of a
                #     hard-coded None entry. #626 prices the cache entirely
                #     off usage_details, so the None dropped the rejected
                #     turn's cache read from the cost AND from both cache
                #     line items, with cost_incomplete FALSE: $0.075 against
                #     $0.120 real on the shipped claude-opus-5 rate.
                #   * ``billed``, which consults the CACHE counts. On the
                #     EXCLUSIVE (anthropic) shape a full cache hit arrives as
                #     0 input / 0 output with a 90k billed read, so the old
                #     input/output-only guard dropped that call WHOLESALE.
                # It also never raises (#609 ENG-1): the bare int() coercions
                # here could turn an accounting failure into a replacement of
                # the original exception, whose retryability class is what
                # the callers key on.
                turn = error_path_turn(exc)
                if (total_input_tokens or total_output_tokens or turn.billed):
                    # The raising turn's usage is ONLY on the exception
                    # (the accumulation below runs after complete returns).
                    # Its per-turn list entry is appended ONLY when the turn
                    # BILLED, so the list length stays the count of turns
                    # billed (#624). Conversation-level record, never
                    # relabeled per-request.
                    turn_details = per_turn_usage_details + turn.entries
                    self.tracker.record_call(
                        model=self.binding.model,
                        input_tokens=total_input_tokens + turn.input_tokens,
                        output_tokens=total_output_tokens + turn.output_tokens,
                        pricing=lookup_pricing(self.binding),
                        usage_details=turn_details,
                        turns=len(turn_details),
                    dropped_block_kinds=(dict(per_turn_dropped)
                                       if per_turn_dropped else None),
                    )
                raise

            total_input_tokens += response.input_tokens
            total_output_tokens += response.output_tokens
            per_turn_usage_details.append(response.usage_details)
            # #697: accumulate the dropped-block per-kind counts per turn
            if getattr(response, "dropped_block_kinds", None):
                for _kind, _n in response.dropped_block_kinds.items():
                    per_turn_dropped[_kind] = (per_turn_dropped.get(_kind, 0)
                                                + int(_n))

            assistant_content = response.content
            stop_reason = response.stop_reason

            # If model finished without calling finish tool, try to parse response
            if stop_reason == "end_turn":
                result = self._try_parse_text_response(
                    assistant_content, finding, iterations,
                    total_input_tokens, total_output_tokens,
                    usage_details=per_turn_usage_details,
                    dropped_block_kinds=dict(per_turn_dropped) or None,
                )
                if result:
                    return result

                # Fail-safe (R4-7): a degenerate path must NOT auto-agree with
                # Stage 1 (that reads downstream as "Verification agreed" — a
                # silent rubber-stamp for a security verifier). Mark agree=False
                # so it never reads as agreed/clean, but PRESERVE the Stage-1
                # verdict in correct_finding so the finding stays surfaced:
                # the agree=False consumer (:644-651, experiment.py:775-778)
                # sets result["finding"] = correct_finding, and the report
                # filters on that field — using "inconclusive" here would drop
                # a Stage-1 "vulnerable" from the report entirely.
                # C(a): record spend on this degenerate exit too — the three sibling
                # degenerate paths (finish, no-tool-calls, max-iterations) all record,
                # this one alone did not, undercounting the unit's tokens/cost.
                self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                    dropped_block_kinds=(dict(per_turn_dropped)
                                       if per_turn_dropped else None),
                )
                return VerificationResult(
                    agree=False,
                    correct_finding=finding,
                    usage_details=per_turn_usage_details,
                    explanation="Verification incomplete",
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    incomplete=True,
                )

            # Process tool calls
            tool_results: list[ToolResultBlock] = []
            finish_result = None

            for block in assistant_content:
                if isinstance(block, ToolUseBlock):
                    tool_name = block.name
                    tool_input = block.input
                    tool_use_id = block.id

                    self._log("debug", f"Tool call: {tool_name}")

                    if tool_name == "finish":
                        finish_result = tool_input
                        tool_results.append(
                            ToolResultBlock(
                                tool_use_id=tool_use_id,
                                name=tool_name,
                                content=json.dumps({"status": "complete"}),
                            )
                        )
                        break
                    else:
                        outcome = self.tool_executor.execute(tool_name, tool_input)
                        tool_results.append(
                            ToolResultBlock(
                                tool_use_id=tool_use_id,
                                name=tool_name,
                                # #291: capped, not raw json.dumps — the
                                # enhance loop's cap_tool_result_content
                                # (PR #133) with the same 24k limit; raw
                                # appends grew verify's input without bound
                                # across the 20 iterations.
                                content=cap_tool_result_content(outcome),
                            )
                        )

            # A finish call on a turn the model TRUNCATED (stop_reason == "max_tokens")
            # is not a trustworthy completed verdict: a well-formed
            # finish(agree=False, "safe") from a cut-off turn would silently downgrade a
            # Stage-1 vulnerable. Treat it as verification-incomplete (preserve the
            # Stage-1 verdict for triage) — honoring the adapter's truncation signal
            # (the responses/chat paths relabel abnormal terminations to "max_tokens")
            # rather than reading a truncated reply as a clean verdict.
            if finish_result and stop_reason == "max_tokens":
                self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                    dropped_block_kinds=(dict(per_turn_dropped)
                                       if per_turn_dropped else None),
                )
                return VerificationResult(
                    agree=False,
                    correct_finding=finding,
                    usage_details=per_turn_usage_details,
                    explanation="Verification incomplete (finish call truncated at max_tokens)",
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    incomplete=True,
                )

            if finish_result:
                self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                    dropped_block_kinds=(dict(per_turn_dropped)
                                       if per_turn_dropped else None),
                )
                return self._parse_finish_result(
                    finish_result, finding, iterations,
                    total_input_tokens + total_output_tokens,
                    usage_details=per_turn_usage_details,
                )

            # Echo only the block kinds the loop consumes (Text + ToolUse);
            # a future 4th block kind would otherwise throw when the next
            # turn re-serializes the assistant history.
            echoed = [b for b in assistant_content if isinstance(b, (TextBlock, ToolUseBlock))]
            messages.append(Message(role="assistant", content=echoed))
            # Mirror the enhancer's guard: an empty tool_results turn (the
            # model truncated at max_tokens / stop_sequence before any tool
            # call) would send an empty-content user message, which the next
            # complete() rejects. Treat it as verification-incomplete.
            if not tool_results:
                self.tracker.record_call(
                    model=self.binding.model,
                    input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens,
                    pricing=lookup_pricing(self.binding),
                    usage_details=per_turn_usage_details,
                    turns=len(per_turn_usage_details),
                    dropped_block_kinds=(dict(per_turn_dropped)
                                       if per_turn_dropped else None),
                )
                # Fail-safe (R4-7): see the :380 path above. Don't auto-agree;
                # keep the Stage-1 verdict surfaced for human triage.
                return VerificationResult(
                    agree=False,
                    correct_finding=finding,
                    usage_details=per_turn_usage_details,
                    explanation="Verification incomplete (no tool calls)",
                    iterations=iterations,
                    total_tokens=total_input_tokens + total_output_tokens,
                    incomplete=True,
                )
            messages.append(Message(role="user", content=list(tool_results)))

        # Max iterations reached
        self.tracker.record_call(
            model=self.binding.model,
            input_tokens=total_input_tokens,
            output_tokens=total_output_tokens,
            pricing=lookup_pricing(self.binding),
            usage_details=per_turn_usage_details,
            turns=len(per_turn_usage_details),
                    dropped_block_kinds=(dict(per_turn_dropped)
                                       if per_turn_dropped else None),
        )
        # Fail-safe (R4-7): exhausting the iteration budget is not agreement.
        # Don't auto-agree; keep the Stage-1 verdict surfaced for human triage.
        return VerificationResult(
            agree=False,
            correct_finding=finding,
            usage_details=per_turn_usage_details,
            explanation="Max iterations reached",
            iterations=iterations,
            total_tokens=total_input_tokens + total_output_tokens,
            incomplete=True,
        )

    def verify_batch(
        self,
        results: list,
        code_by_route: dict,
        progress_callback: Optional[Callable] = None,
        workers: int = 10,
        checkpoint=None,
        restored_callback: Optional[Callable] = None,
        phase_baseline: dict | None = None,
    ) -> list:
        """
        Verify a batch of results with consistency cross-check.

        Uses ThreadPoolExecutor for parallel verification when workers > 1.
        Supports checkpoint/resume via the checkpoint parameter.

        Args:
            results: List of Stage 1 results to verify
            code_by_route: Dict mapping route_key to code
            progress_callback: Optional callback(unit_id, detail, unit_elapsed)
                called after each finding is verified.
            workers: Number of parallel workers (default: 10).
            checkpoint: Optional StepCheckpoint instance for resume support.
            restored_callback: Optional callback(count) called after checkpoint
                loading with the number of restored units.

        Returns:
            Updated results with verification and consistency check
        """
        total = len(results)

        # Load checkpoint state
        checkpointed = {}
        if checkpoint is not None:
            checkpointed = checkpoint.load()

        def _cp_is_error(cp_data):
            """A verify checkpoint is errored (retryable on resume) when:
            verification is missing/empty, correct_finding == 'error',
            OR the checkpoint carries the adapter-raise ``error`` string.

            #286: the verify ERROR path (adapter raise — the retryable
            class) writes the error string on the RESULT dict; the checkpoint
            writer now copies it into ``cp_data["error"]``. That field is
            the SURGICAL retry signal. ``verification.incomplete`` alone is
            deliberately NOT a retry signal: five non-error fail-safe
            writers set incomplete=True (degenerate finish, truncated
            finish, no tool calls, max iterations, plus the error path) —
            those are deterministic outcomes, and retrying them on every
            resume is unbounded waste (wave catches F1/F2: Opus 5 refusals
            are deterministic; they would retry forever).
            """
            if not cp_data:
                return True
            v = cp_data.get("verification", {})
            if not v:
                return True
            if v.get("correct_finding") == "error":
                return True
            return bool(cp_data.get("error"))

        # Separate already-done (successful) from to-do (new + errored)
        results_to_verify = []
        _restored_ok = 0
        _restored_incomplete = 0
        _errored_retried = 0
        _source_changed = 0   # #724: rows refused because the body changed
        # #802: the current population's keys — the verify census keys the
        # delta on these (the checkpoint rows NOT in this batch are the
        # prior run's rows whose findings left scope).
        _current_keys: set = set()
        for r in results:
            key = r.get("unit_id") or r.get("route_key", "unknown")
            _current_keys.add(key)
            cp_data = checkpointed.get(key)
            if cp_data and not _cp_is_error(cp_data) and _cp_verify_source_drift(
                    cp_data, _verify_body_sha(r, code_by_route)):
                # #724: the row verified another body of this unit — the fresh
                # Stage-1 verdict is kept and the unit is re-verified
                _source_changed += 1
                cp_data = None
            if cp_data and not _cp_is_error(cp_data):
                # Restore verification data from checkpoint
                if "verification" in cp_data:
                    r["verification"] = cp_data["verification"]
                if "finding" in cp_data:
                    r["finding"] = cp_data["finding"]
                if "verification_note" in cp_data:
                    r["verification_note"] = cp_data["verification_note"]
                # #293: a restored INCOMPLETE checkpoint (verdict present but
                # incomplete) is restored work, but not a completion — seed
                # the third bucket so the summary never counts it completed.
                _ver = cp_data.get("verification", {})
                if isinstance(_ver, dict) and _ver.get("incomplete"):
                    _restored_incomplete += 1
                else:
                    _restored_ok += 1
            else:
                # Either no checkpoint, or an errored one — re-verify
                results_to_verify.append(r)
                if cp_data:
                    _errored_retried += 1

        if _restored_ok or _restored_incomplete:
            print(f"[Verify] Restored {_restored_ok + _restored_incomplete} findings "
                  f"from checkpoints", file=sys.stderr, flush=True)
            if restored_callback:
                restored_callback(_restored_ok + _restored_incomplete)
        errored_retries = _errored_retried
        if errored_retries:
            print(f"[Verify] Retrying {errored_retries} previously errored findings",
                  file=sys.stderr, flush=True)

        # Initialize summary tracking for _summary.json
        _summary_completed = _restored_ok
        _summary_incomplete = _restored_incomplete
        _summary_errors = 0
        _summary_error_breakdown = {}
        _summary_input_tokens = 0
        _summary_output_tokens = 0
        _summary_cost_usd = 0.0
        _summary_unpriced: set[str] = set()
        # #626/PR#661 hunt F4: the cache kind's own set — the per-unit
        # checkpoint carries ``unpriced_cache_models`` and this restore read
        # ``unpriced_models`` only, so verify/_summary.json and the resume
        # both reported a complete cost after cache-unpriced spend.
        _summary_unpriced_cache: set[str] = set()

        # Sum usage from ALL existing checkpoints (including errored ones
        # — their cost was already spent in a prior run)
        for _key, _cp in checkpointed.items():
            _cp_usage = _cp.get("usage", {})
            # #727 (r4-F2): a usage block that is not an object is no usage
            # block (the single-shot fold's guard, mirrored)
            if not isinstance(_cp_usage, dict):
                _cp_usage = {}
            # #727 (r3-F1): the shared readers — a hostile prior value never
            # aborts the resume nor poisons the totals (a non-finite or
            # negative cost reads as zero)
            _summary_input_tokens += usage_tokens(_cp_usage.get("input_tokens"))
            _summary_output_tokens += usage_tokens(_cp_usage.get("output_tokens"))
            _summary_cost_usd += usage_cost(_cp_usage.get("cost_usd"))
            # #216 + #626: restore BOTH incomplete-cost kinds per unit,
            # through the one reader that knows which keys carry them.
            _u, _c = unpriced_kinds_from(_cp_usage)
            _summary_unpriced.update(_u)
            _summary_unpriced_cache.update(_c)

        # #802: the kept-set delta — the verify leg's foreign rows
        # (checkpoint keys NOT in this batch) were never visited: a prior
        # run's ERRORED verify row whose finding left scope is unfinished
        # work silently absorbed (the same 88-casualty class the analyze
        # and enhance legs report). Classify each dropped row by THIS
        # phase's own errored-row predicate and thread the block into
        # every summary write, present-only.
        _resume_delta = None
        if checkpoint is not None:
            from core.checkpoint import build_resume_delta
            _dropped_rows = [
                (_key, _cp_is_error(_cp))
                for _key, _cp in checkpointed.items()
                if _key not in _current_keys
            ]
            _resume_delta = build_resume_delta(_dropped_rows)

        def _usage_dict():
            usage = {"input_tokens": _summary_input_tokens,
                     "output_tokens": _summary_output_tokens,
                     "cost_usd": round(_summary_cost_usd, 6)}
            # #216 + #626: persist both unpriced kinds into _summary.json
            # (mirrors analyzer's — a resume-of-resume keeps the markers),
            # each under its own key and present-only.
            # #699: the #605 accounting-error counter rides the same
            # builder — the #644 shape (counter => flag), the one pairing
            # rule every _summary.json writer shares (the enhance sibling's
            # #609 review note: an inner-guard firing leaves THIS stage's
            # summary no longer complete-looking while the step report
            # carries the marker).
            from utilities.llm_client import _accounting_error_count
            usage.update(incomplete_markers(_summary_unpriced,
                                            _summary_unpriced_cache,
                                            _accounting_error_count()))
            return usage

        # Inject prior usage into tracker so step_report captures the total
        # F661-3: the ONE spend predicate — cost included (astra's falsifier
        # measured exactly this site: $0.120 restored, $0.000 injected).
        if turn_has_spend(input_tokens=_summary_input_tokens,
                          output_tokens=_summary_output_tokens,
                          cost_usd=_summary_cost_usd,
                          unpriced=_summary_unpriced,
                          unpriced_cache=_summary_unpriced_cache):
            self.tracker.add_prior_usage(
                _summary_input_tokens, _summary_output_tokens, _summary_cost_usd,
                unpriced_models=sorted(_summary_unpriced) or None,
                unpriced_cache_models=sorted(_summary_unpriced_cache) or None)
            # #281: refresh the caller's phase baseline AFTER the injection
            # so its "Stage 2" delta excludes the restored usage.
            if phase_baseline is not None:
                from core import tracking as _tracking
                phase_baseline["usage"] = _tracking.get_usage()

        if checkpoint is not None:
            checkpoint.write_summary(total, _summary_completed, _summary_errors,
                                     _summary_error_breakdown, phase="in_progress",
                                     usage=_usage_dict(), incomplete=_summary_incomplete,
                                     resume_delta=_resume_delta,
                                             source_changed=_source_changed)

        def _summary_callback(detail, usage=None, error_msg=None,
                             error_info=None):
            """Update summary counters after each unit. Called from main thread."""
            nonlocal _summary_completed, _summary_incomplete, _summary_errors
            nonlocal _summary_error_breakdown
            nonlocal _summary_input_tokens, _summary_output_tokens, _summary_cost_usd
            if detail == "error":
                _summary_errors += 1
                # #800: the taxonomy split — the analyze sibling's shape
                # (a context-overflow 400 files under its own class,
                # distinct from a transient 429; the hardcoded "api"
                # bucket made the two indistinguishable).
                _bucket = _summary_error_bucket(error_msg, error_info)
                _summary_error_breakdown[_bucket] = \
                    _summary_error_breakdown.get(_bucket, 0) + 1
            elif detail.startswith("incomplete"):
                # #293: the third state — the loop never reached a verdict.
                # _verify_one tags incomplete units "incomplete:<finding>"
                # (our own deterministic prefix, not model text).
                _summary_incomplete += 1
            else:
                _summary_completed += 1
            if usage:
                _summary_input_tokens += usage.get("input_tokens", 0)
                _summary_output_tokens += usage.get("output_tokens", 0)
                _summary_cost_usd += usage.get("cost_usd", 0.0)
                # #626/PR#661 V1: fold the FRESH unit's incompleteness, BOTH
                # kinds. This hop folded the three numeric keys and neither
                # ID set, while ``_usage_dict`` reads only the restore
                # loop's accumulators (:833-837) — so verify/_summary.json
                # reported a COMPLETE cost after a first run's unpriced
                # spend, and a resumed run kept the restored ids while
                # silently losing this run's. The ids DO arrive here:
                # ``_verify_one`` returns ``tracker.get_unit_usage()``,
                # which stamps both kinds via ``incomplete_markers``.
                # The sets are mutated in place (no ``nonlocal``) and both
                # batch runners invoke this callback from the MAIN thread
                # (the sequential loop and the ``as_completed`` loop), the
                # same contract the counter folds above rely on.
                _fresh_u, _fresh_c = unpriced_kinds_from(usage)
                _summary_unpriced.update(_fresh_u)
                _summary_unpriced_cache.update(_fresh_c)
            if checkpoint is not None:
                checkpoint.write_summary(total, _summary_completed, _summary_errors,
                                         _summary_error_breakdown, phase="in_progress",
                                         usage=_usage_dict(), incomplete=_summary_incomplete,
                                         resume_delta=_resume_delta,
                                             source_changed=_source_changed)

        remaining = len(results_to_verify)
        # #542 (the #435 family, PR #472's verify sibling): "already done"
        # derives from the RESTORED-COMPLETE counts, not the raw checkpoint
        # store — the store includes the errored rows being re-queued, so
        # the old line narrated "3 to verify (3 already done)" over a
        # population of 4 (1 complete + 2 being retried). Done + remaining
        # must reconcile to the findings population.
        _done = _restored_ok + _restored_incomplete
        mode = "sequential" if workers <= 1 else f"parallel ({workers} workers)"
        print(f"[Verify] Mode: {mode}, {remaining} findings to verify "
              f"({_done} already done)", file=sys.stderr, flush=True)

        if workers <= 1:
            self._verify_batch_sequential(
                results_to_verify, code_by_route, progress_callback, checkpoint,
                summary_callback=_summary_callback, prior_rows=checkpointed)
        else:
            self._verify_batch_parallel(
                results_to_verify, code_by_route, progress_callback, workers, checkpoint,
                summary_callback=_summary_callback, prior_rows=checkpointed)

        # Write final summary with phase="done"
        if checkpoint is not None:
            checkpoint.write_summary(total, _summary_completed, _summary_errors,
                                     _summary_error_breakdown, phase="done",
                                     usage=_usage_dict(), incomplete=_summary_incomplete,
                                     resume_delta=_resume_delta,
                                             source_changed=_source_changed)

        # Step 2: Consistency cross-check (barrier — needs all results)
        results = self._check_consistency(results, code_by_route)

        return results

    def _verify_one(self, result, code_by_route):
        """Verify a single result. Returns (route_key, detail, elapsed, worker, usage).

        Mutates the result dict in-place (each result is unique, no contention).
        """
        route_key = result.get("route_key", "unknown")
        stage1_finding = _resolve_stage1_finding(result)
        worker = threading.current_thread().name

        self.tracker.start_unit_tracking()
        unit_start = time.monotonic()
        detail = ""
        try:
            code = code_by_route.get(route_key, "")
            verification = self.verify_result(
                code=code,
                finding=stage1_finding,
                attack_vector=result.get("attack_vector"),
                reasoning=result.get("reasoning", ""),
                files_included=result.get("files_included", [])
            )

            result["verification"] = verification.to_dict()

            # #293: an INCOMPLETE verification (the loop never reached a
            # verdict) is neither a completion nor a disagreement — it is
            # un-adjudicated. Before this branch it fell into the disagreed
            # else: counted as a completion by the summary callback AND
            # stamped with the false "Changed from X to X" note (Stage-1
            # verdict is preserved in incomplete results, so X == X).
            if verification.incomplete:
                # FAM-REPORT-2 (wave catch): the self-contradictory-finish
                # path returns incomplete=True with correct_finding set to
                # the MORE-SEVERE verdict — propagate it or the upgraded
                # vuln is silently dropped at the reporter's disclosure
                # filter. For the ordinary incomplete paths correct_finding
                # IS the Stage-1 verdict, so this is a no-op there.
                result["finding"] = verification.correct_finding
                detail = f"incomplete:{verification.correct_finding}"
                result["verification_note"] = (
                    f"Verification incomplete: {verification.explanation}"
                    if verification.explanation else "Verification incomplete")
                self._log("info", f"Verification incomplete: {stage1_finding}",
                          unit_id=route_key, total_tokens=verification.total_tokens,
                          iterations=verification.iterations)
            elif verification.agree:
                detail = f"agreed:{verification.correct_finding}"
                self._log("info", f"Verification agreed: {verification.correct_finding}",
                          unit_id=route_key, total_tokens=verification.total_tokens,
                          iterations=verification.iterations)
            else:
                detail = f"disagreed:{stage1_finding}->{verification.correct_finding}"
                result["finding"] = verification.correct_finding
                result["verification_note"] = f"Changed from {stage1_finding} to {verification.correct_finding}"
                self._log("info", f"Verification disagreed: {stage1_finding} -> {verification.correct_finding}",
                          unit_id=route_key, total_tokens=verification.total_tokens,
                          iterations=verification.iterations)

        except Exception as e:
            detail = "error"
            # L4 (PR #69 round-5): record the error ON the result dict, not just
            # in the local ``detail``. The downstream counter (core/verifier.py)
            # buckets on ``r.get("error")``; without this the errored finding
            # falls through to "disagreed" and is folded into the ``safe`` count.
            # Fail-safe: an adapter raise (e.g. R4-1/R4-2 empty/refusal) must
            # NEVER read as safe — it is unverified and needs manual review.
            err_msg = f"{type(e).__name__}: {e}"
            result["error"] = err_msg
            # #800 (r1-F2): the structured taxonomy on the verify path
            # too — analyze's results carry error_info (the #663 route);
            # without it the classifier sees only the string and the
            # word-bounded codes must carry the class.
            result["error_info"] = _build_error_info(e)
            # Surface a minimal verification dict marked incomplete so any
            # consumer that branches on ``verification.incomplete`` also treats
            # it as needs-review rather than a clean verdict.
            result.setdefault("verification", {})
            result["verification"]["incomplete"] = True
            result["verification_note"] = f"Verification errored: {err_msg}"
            print(f"[Verify] ERROR {route_key}: {err_msg}", file=sys.stderr, flush=True)

        unit_elapsed = time.monotonic() - unit_start
        usage = self.tracker.get_unit_usage()
        return route_key, detail, unit_elapsed, worker, usage

    def _verify_batch_sequential(self, results, code_by_route, progress_callback,
                                 checkpoint=None, summary_callback=None, prior_rows=None):
        """Verify all results sequentially.

        ``prior_rows`` (#727): the checkpoint rows loaded at the start of
        this resume, keyed the way the writers key their saves — the prior
        attempt's record a retried row must keep.
        """
        try:
            for i, result in enumerate(results):
                route_key = result.get("route_key", "unknown")
                stage1_finding = _resolve_stage1_finding(result)
                self._log("info", f"Verifying finding {i+1}/{len(results)}",
                          unit_id=route_key, classification=stage1_finding)

                route_key, detail, unit_elapsed, _worker, usage = self._verify_one(result, code_by_route)
                if checkpoint is not None:
                    key = result.get("unit_id") or route_key
                    cp_data = {
                        "verification": result.get("verification", {}),
                        "finding": result.get("finding", ""),
                        "verification_note": result.get("verification_note", ""),
                        "source_sha256": _verify_body_sha(result, code_by_route),   # #724
                    }
                    # #286: the adapter-raise error string lives on the
                    # RESULT dict — copy it into the checkpoint so the
                    # resume classifier can distinguish a retryable ERROR
                    # (adapter raised) from a deterministic incomplete
                    # (max-iterations / truncated finish / no tool calls —
                    # those are stable outcomes, retrying them forever is
                    # unbounded waste).
                    if result.get("error"):
                        cp_data["error"] = result["error"]
                    # #727: a retried row keeps the prior attempt's spend
                    # (the loaded row's usage merged with this attempt's)
                    _merged_usage = _merge_prior_usage(
                        ((prior_rows or {}).get(key) or {}).get("usage"), usage)
                    if _merged_usage:
                        cp_data["usage"] = _merged_usage
                    checkpoint.save(key, cp_data)
                if summary_callback:
                    summary_callback(detail, usage=usage,
                                     error_msg=result.get("error"),
                                     error_info=result.get("error_info"))
                if progress_callback:
                    progress_callback(route_key, detail, unit_elapsed)
        except KeyboardInterrupt:
            print("[Verify] Interrupted — progress saved to checkpoints",
                  file=sys.stderr, flush=True)
            # #419 (the #417 class): the checkpoints hold the progress (every
            # completed unit is saved as it completes) — the interrupt itself
            # PROPAGATES so the CLI exits 130 with an interrupted envelope.
            # Falling through made the scan continue with partially-verified
            # results and complete with a SUCCESS envelope.
            raise

    def _verify_batch_parallel(self, results, code_by_route, progress_callback, workers,
                                checkpoint=None, summary_callback=None, prior_rows=None):
        """Verify all results in parallel using ThreadPoolExecutor.

        ``prior_rows`` (#727): the checkpoint rows loaded at the start of
        this resume (see the sequential writer).
        """
        executor = ThreadPoolExecutor(max_workers=workers)
        future_to_result = {}
        for result in results:
            future = executor.submit(self._verify_one, result, code_by_route)
            future_to_result[future] = result

        try:
            for future in as_completed(future_to_result):
                result = future_to_result[future]
                route_key, detail, unit_elapsed, worker, usage = future.result()
                if checkpoint is not None:
                    key = result.get("unit_id") or route_key
                    cp_data = {
                        "verification": result.get("verification", {}),
                        "finding": result.get("finding", ""),
                        "verification_note": result.get("verification_note", ""),
                        # #724: the body this verdict was reached on
                        "source_sha256": _verify_body_sha(result, code_by_route),
                    }
                    # #286: copy the adapter-raise error into the
                    # checkpoint (see the sequential writer's note).
                    if result.get("error"):
                        cp_data["error"] = result["error"]
                    # #727: a retried row keeps the prior attempt's spend
                    # (the loaded row's usage merged with this attempt's)
                    _merged_usage = _merge_prior_usage(
                        ((prior_rows or {}).get(key) or {}).get("usage"), usage)
                    if _merged_usage:
                        cp_data["usage"] = _merged_usage
                    checkpoint.save(key, cp_data)
                if summary_callback:
                    summary_callback(detail, usage=usage,
                                     error_msg=result.get("error"),
                                     error_info=result.get("error_info"))
                if progress_callback:
                    progress_callback(route_key, f"{detail}  [{worker}]", unit_elapsed)
        except KeyboardInterrupt:
            print("[Verify] Interrupted — cancelling pending work...",
                  file=sys.stderr, flush=True)
            executor.shutdown(wait=False, cancel_futures=True)
            print("[Verify] Progress saved to checkpoints",
                  file=sys.stderr, flush=True)
            # #419 (the #417 class): a bare `return` here swallowed the
            # interrupt on the parallel path — the scan completed with a
            # success envelope, no exit 130. Propagate (the checkpoints hold
            # the completed units). Wave r1 (opus) residual, documented:
            # cancel_futures cancels only QUEUED work — the <=workers
            # in-flight verification loops keep running in non-daemon
            # threads, and under the Go CLI the raise is bounded by the 5s
            # SIGKILL; a DIRECT python -m openant invocation blocks in
            # interpreter shutdown until they finish. Not a regression, and
            # their results are not checkpointed (the save loop has exited)
            # — the retry owns them on resume.
            raise
        executor.shutdown(wait=False)

    def _check_consistency(
        self,
        results: list,
        code_by_route: dict
    ) -> list:
        """
        Check for inconsistent verdicts among similar code patterns.

        Groups findings by code pattern similarity and ensures consistent verdicts.

        IMPORTANT: Does NOT override findings that have conclusive exploit path analysis
        showing the path is broken (sink_reached=false, attacker_control=none, or path_broken_at set).
        """
        # Group by vulnerability pattern (simplified: by file and function type)
        pattern_groups = self._group_by_pattern(results)

        inconsistent_groups = []
        for pattern, group in pattern_groups.items():
            if len(group) < 2:
                continue

            # #448 (wave r2 opus): normalize HERE — _parse_finish_result stores
            # correct_finding verbatim, so a group all-vulnerable but stamped
            # "VULNERABLE"/"vulnerable" read as inconsistent and spent a full
            # _resolve_inconsistency LLM call on every batch, every run. This
            # compare ALWAYS runs; the round-1 fix normalized only the (rarely
            # reachable) apply-side compare.
            def _norm_v(r):
                v = (r.get("verification", {}).get("correct_finding")
                     or r.get("finding"))
                # #448 (wave r6 opus): a NON-STRING verdict (a list/dict from a
                # text-mode reply or a checkpoint restore — never
                # type-coerced on the way in) must not reach the set()
                # construction: unhashable values crashed the Verify phase
                # HERE, in the detector that ALWAYS runs. The Stage-1 twin
                # coerces to "" on the same line (stage1_consistency.py:224).
                return v.strip().lower() if isinstance(v, str) else ""
            verdicts = set(_norm_v(r) for r in group)
            if len(verdicts) > 1:
                inconsistent_groups.append((pattern, group))

        if not inconsistent_groups:
            self._log("info", "Consistency check: All similar patterns have consistent verdicts")
            return results

        # Fix inconsistencies
        for pattern, group in inconsistent_groups:
            # #448 (wave r3 opus): the LOG keeps the RAW stamps — a
            # case/whitespace anomaly in stored data is the same
            # upstream-bug signal the audit `from` field preserves, and with
            # the detector now normalized this line is the only surface where
            # the anomaly is visible for an inconsistent group.
            verdicts = [
                (r.get("verification", {}).get("correct_finding") or r.get("finding"))
                for r in group]
            self._log("warning", f"Inconsistency detected in pattern: {pattern}",
                      details={"findings": [r.get('route_key') for r in group],
                               "verdicts": verdicts})

            # Run consistency check
            consistency_result = self._resolve_inconsistency(group, code_by_route)

            if consistency_result:
                # Apply consistent verdict, but respect exploit path analysis.
                # #448 (wave r3 opus): an update is scoped to the GROUP that
                # fired the call — a hallucinated route_key naming any OTHER
                # row in the batch previously moved that row (or stamped its
                # audit) regardless of the pattern the model was shown. The
                # apply gate's threat model (a fully hallucinated
                # findings_to_update payload) is precisely the case where the
                # route_key is hallucinated too.
                _group_rks = {r.get("route_key") for r in group}
                for finding_update in consistency_result.findings_updated:
                    # #448 (wave r4 opus): the ELEMENT is guarded — the
                    # hallucinated payload's members may be strings, numbers,
                    # or null (the shipped prompt never defines the key's
                    # shape); .get on a non-dict crashed the Verify phase.
                    if not isinstance(finding_update, dict):
                        self._log("warning",
                                  f"Malformed consistency update "
                                  f"{finding_update!r}; ignored",
                                  step="verify")
                        continue
                    route_key = finding_update.get("route_key")
                    # #448 (wave r4 fable): a NON-STRING route_key (list/dict)
                    # must not reach the set membership — r3's in-check raised
                    # TypeError where the pre-r3 == compare harmlessly missed
                    # (a hallucinated list-valued route_key IS the threat
                    # model).
                    if (not isinstance(route_key, str)
                            or route_key not in _group_rks):
                        self._log("warning",
                                  f"Consistency update named out-of-group route "
                                  f"{route_key!r}; ignored (the reply is "
                                  "hallucinated or misaddressed)",
                                  unit_id=route_key if isinstance(route_key, str) else None)
                        continue
                    raw_should_be = finding_update.get("should_be")
                    # #448 (the #425 escape's Stage-2 twin): should_be is
                    # unconstrained model output — this site wrote it into
                    # `finding` VERBATIM (no strip, no validation), the key
                    # `_count_verdicts` and the disclosure filters read FIRST:
                    # a garbage value ("MAYBE VULNERABLE") passed the downgrade
                    # guard (not in DISCLOSURE_DROPPED) and silently dropped a
                    # real VULNERABLE finding from every count and from
                    # disclosure; a PADDED value ("  vulnerable  ") landed raw
                    # and missed every downstream lowercase vocabulary read.
                    # Normalize (strip/lower — this module's storage
                    # convention is lowercase `correct_finding`), then validate
                    # against the canonical `finding` vocabulary; unrecognized
                    # values are REJECTED with an audit record (the
                    # #316/#324/#425/#427 producer discipline).
                    #
                    # REACHABILITY NOTE (wave r2 opus+fable, re-derived
                    # twice): the shipped consistency prompt asks only for
                    # should_be_consistent / consistent_verdict / explanation —
                    # it NEVER requests findings_to_update, so on a
                    # prompt-conformant reply this apply loop does not fire
                    # (findings_updated is empty) and the parsed
                    # consistent_verdict is unused downstream. The loop IS the
                    # defense layer for NON-conformant replies, and the
                    # reachability mechanism is _parse_json_from_text's DIRECT
                    # brace-slice json.loads (filters NO keys — a hallucinated
                    # findings_to_update in any well-formed JSON object passes
                    # straight through). The JSON-corrector branch CANNOT
                    # deliver the payload for a consistency-shaped reply (it
                    # requires the verify keys agree/correct_finding/
                    # explanation and errors out otherwise) — do not cite it as
                    # the path. The hallucinated-Stage-1-shape reply is the
                    # exact untrusted-model-output class this gate exists for.
                    # Wiring consistent_verdict through would ACTIVATE
                    # pattern-corrections that never ran — a new capability,
                    # out of scope per the fixes-only rule; recorded as the
                    # follow-up question.
                    new_verdict = (raw_should_be.strip().lower()
                                   if isinstance(raw_should_be, str) else "")
                    if not new_verdict:
                        # #448 (wave r2 fable, r3 opus): None or any string
                        # that normalizes empty (whitespace-only) = "no
                        # proposal" — silent skip; a NON-STRING (list/dict/
                        # number) is a MALFORMED proposal — audited, not
                        # silently dropped (the reject-with-audit contract).
                        if raw_should_be is not None and not isinstance(raw_should_be, str):
                            for result in results:
                                if result.get("route_key") == route_key:
                                    result["consistency_invalid_verdict_blocked"] = {
                                        "proposed": raw_should_be,
                                        "reason": finding_update.get("reason"),
                                        "pattern": consistency_result.pattern_identified,
                                    }
                        continue
                    if new_verdict not in _CORRECTABLE_STAGE2_FINDINGS:
                        for result in results:
                            if result.get("route_key") == route_key:
                                result["consistency_invalid_verdict_blocked"] = {
                                    "proposed": raw_should_be,
                                    "reason": finding_update.get("reason"),
                                    "pattern": consistency_result.pattern_identified,
                                }
                                self._log(
                                    "warning",
                                    f"Blocked consistency correction of {route_key} "
                                    f"to unrecognized verdict: {raw_should_be!r}",
                                    unit_id=route_key)
                        continue

                    for result in results:
                        if result.get("route_key") == route_key:
                            # Check if this result has conclusive exploit path analysis
                            # (#296's direction-aware fix: an INCOMPLETE
                            # verification never counts as conclusive, even
                            # with a populated exploit_path — the finish-path
                            # shapes (agree-missing, self-contradictory)
                            # preserve the path and model text while marking
                            # the run incomplete, and that unfinished evidence
                            # must not veto a correction. The marker check
                            # below stays: it covers the same signal for
                            # rows that predate the structured flag.)
                            verification = result.get("verification", {})
                            if verification.get("incomplete"):
                                self._log("debug",
                                          f"Skipping conclusive-path check for {route_key}: "
                                          "verification is incomplete",
                                          unit_id=route_key)
                            elif self._has_conclusive_exploit_path(result):
                                self._log("debug", f"Skipping {route_key}: has conclusive exploit path analysis",
                                          unit_id=route_key)
                                continue

                            # #296 + astra-round guard: a correction of an
                            # INCOMPLETE verification into any DISCLOSURE_DROPPED
                            # verdict is blocked (mirroring the conclusive-
                            # exploitable block below). The mirror alone cannot
                            # catch the broken-path shapes: its return requires
                            # a reached sink, attacker control, and no break —
                            # so an incomplete result with a broken path would
                            # pass straight through into a disclosure drop.
                            if (verification.get("incomplete")
                                    and str(new_verdict or "").strip().lower() in DISCLOSURE_DROPPED):
                                self._log("warning",
                                          f"Blocked disclosure-dropping correction of incomplete {route_key} -> {new_verdict}",
                                          unit_id=route_key)
                                result["consistency_downgrade_blocked"] = {
                                    "proposed": new_verdict,
                                    "reason": finding_update.get("reason"),
                                    "pattern": consistency_result.pattern_identified,
                                    "incomplete": True,
                                }
                                continue

                            # F-KB-1b: a conclusively-exploitable finding must not be
                            # silently downgraded to ANY disclosure-dropping verdict by
                            # pattern matching (mirror of the conclusive-broken guard
                            # above). The block-set MUST reference
                            # core.verdict_taxonomy.DISCLOSURE_DROPPED directly rather
                            # than a hardcoded {safe, protected}: the original guard
                            # covered only {safe, protected} while DISCLOSURE_DROPPED also
                            # contains {inconclusive, rejected}, so a downgrade to
                            # inconclusive/rejected silently dropped the finding from
                            # disclosure (an identical security false-negative) while
                            # bypassing the guard. Referencing the canonical set keeps the
                            # two from drifting apart again — that drift WAS the bug.
                            if (self._has_conclusive_exploitable_path(result)
                                    and str(new_verdict or "").strip().lower() in DISCLOSURE_DROPPED):
                                self._log("warning",
                                          f"Blocked consistency downgrade of conclusively-exploitable {route_key} -> {new_verdict}",
                                          unit_id=route_key)
                                result["consistency_downgrade_blocked"] = {
                                    "proposed": new_verdict,
                                    "reason": finding_update.get("reason"),
                                    "pattern": consistency_result.pattern_identified,
                                }
                                continue

                            # #448 (wave r1/r2): the old side is normalized
                            # for the COMPARE (an uppercase-stamped row vs a
                            # normalized proposal must not produce a spurious
                            # record) — but the audit `from` field keeps the RAW
                            # stored stamp (wave r2 fable+sonnet+opus): a
                            # case/whitespace anomaly in stored data is itself
                            # an upstream-bug signal, and experiment.py prints
                            # this field verbatim. The Stage-1 twin keeps raw
                            # in `from` while comparing normalized — same
                            # convention.
                            raw_old = (result.get("verification", {}).get("correct_finding")
                                       or result.get("finding"))
                            old_verdict = (raw_old.strip().lower()
                                          if isinstance(raw_old, str) else raw_old)
                            if old_verdict != new_verdict:
                                result["finding"] = new_verdict
                                if "verification" not in result:
                                    result["verification"] = {}
                                result["verification"]["correct_finding"] = new_verdict
                                result["consistency_update"] = {
                                    "from": raw_old,
                                    "to": new_verdict,
                                    "reason": finding_update.get("reason"),
                                    "pattern": consistency_result.pattern_identified
                                }
                                self._log("info", f"Consistency update: {old_verdict} -> {new_verdict}",
                                          unit_id=route_key)

        return results

    def _has_conclusive_exploit_path(self, result: dict) -> bool:
        """
        Check if a result has conclusive exploit path analysis that should not be overridden.

        A conclusive exploit path analysis is one where:
        1. The exploit path was analyzed (not just max iterations reached)
        2. The path shows either:
           - sink_reached = false (attacker data doesn't reach the sink)
           - attacker_control_at_sink = "none" (no control at sink)
           - path_broken_at is set (explicit explanation of where path breaks)

        These findings are based on detailed code analysis and should not be
        overridden by superficial pattern matching.
        """
        verification = result.get("verification", {})

        # If max iterations was reached, the analysis is not conclusive
        # (#296: the marker is a named constant; the match set is UNCHANGED)
        if verification.get("explanation") == INCOMPLETE_VERIFICATION_MARKER:
            return False

        # Check for exploit path analysis. A model may emit ``exploit_path``
        # as a truthy non-dict (e.g. the bare string "reached"); the ``.get``
        # calls below would then raise AttributeError. Treat any non-dict as
        # not-conclusive, matching a missing exploit_path.
        exploit_path = verification.get("exploit_path")
        if not isinstance(exploit_path, dict):
            return False

        # Check if the exploit path analysis shows the path is broken
        sink_reached = exploit_path.get("sink_reached", True)
        attacker_control = exploit_path.get("attacker_control_at_sink", "unknown")
        path_broken_at = exploit_path.get("path_broken_at")

        # Conclusive if: path is broken OR sink not reached OR no attacker control
        if not sink_reached:
            return True
        if attacker_control == "none":
            return True
        if path_broken_at:
            return True

        return False

    def _has_conclusive_exploitable_path(self, result: dict) -> bool:
        """Mirror of _has_conclusive_exploit_path: True when analysis conclusively
        shows the path IS reachable, attacker-controlled, and unbroken. Defaults
        require proof — a missing field must NOT read as exploitable."""
        verification = result.get("verification", {})
        # #296: the marker is a named constant; the match set is UNCHANGED.
        # DO NOT widen this test without reading #296 first: this guard
        # BLOCKS the downgrade into DISCLOSURE_DROPPED — making it False
        # more often re-opens the silent vulnerable->safe family PR
        # #195/#243 closed.
        if verification.get("explanation") == INCOMPLETE_VERIFICATION_MARKER:
            return False
        exploit_path = verification.get("exploit_path")
        if not isinstance(exploit_path, dict):
            return False
        sink_reached = exploit_path.get("sink_reached", False)
        attacker_control = exploit_path.get("attacker_control_at_sink", "none")
        path_broken_at = exploit_path.get("path_broken_at")
        return bool(sink_reached) and attacker_control in ("full", "partial") and not path_broken_at

    def _group_by_pattern(self, results: list) -> dict:
        """Group results by code pattern for consistency checking."""
        groups = {}

        for result in results:
            # #744 (the r1-F6 catch): an ESCALATED row (origin inconclusive —
            # stage2_candidates admitted it carrying a claim) does not join
            # the pattern groups: its Stage-1 verdict is a different
            # population from the vulnerable-origin rows, a mixed group
            # would spend a consistency LLM call on a non-comparison, and
            # the group's verdict negotiation must never anchor a
            # vulnerable sibling toward the inconclusive candidate.
            # #743: the SAFE-disagreement origin is excluded for the same
            # three reasons — a {vulnerable, escalated-safe} group is a
            # non-comparison, and the negotiation must never anchor a
            # vulnerable sibling toward the escalated candidate.
            _stage1 = str(result.get("stage1_finding", "")).lower()
            if _stage1 in ("inconclusive", "safe"):
                continue
            # Extract pattern key from route_key
            route_key = result.get("route_key", "")

            pattern_key = _pattern_key_for_route_key(route_key)

            if pattern_key not in groups:
                groups[pattern_key] = []
            groups[pattern_key].append(result)

        return groups

    def _resolve_inconsistency(
        self,
        group: list,
        code_by_route: dict
    ) -> Optional[ConsistencyCheckResult]:
        """
        Use LLM to resolve inconsistent verdicts for similar code patterns.
        """
        prompt = get_consistency_check_prompt(group, code_by_route)

        try:
            # Adapter handles rate-limit coordination internally.
            from .llm import simple_text

            text = simple_text(
                self.binding,
                prompt,
                system="You are checking verdict consistency across similar code patterns.",
                max_tokens=MAX_TOKENS_PER_RESPONSE,
                tracker=self.tracker,
            )
            result = self._parse_json_from_text(text)

            if result:
                # #448 (wave r2 fable): honor the one conformant field that
                # says DO NOT APPLY — a reply carrying should_be_consistent
                # FALSE plus a hallucinated findings_to_update (the exact
                # non-conformant shape the apply-gate exists for) must not
                # apply its hallucinated corrections anyway.
                # #448 (wave r3 fable+opus): the tolerant read — the reply
                # class this gate exists for is NON-conformant; a
                # "should_be_consistent": "false" / "no" / 0 must not sail
                # past an identity check on True/False only.
                sbc = result.get("should_be_consistent")
                if sbc is not None and str(sbc).strip().lower() in ("false", "no", "0"):
                    return None
                # #448 (wave r4 fable+opus): the payload CONTAINER is coerced —
                # a hallucinated "findings_to_update": null / string / dict
                # previously reached the apply loop and crashed the Verify
                # phase (after every per-unit LLM call was paid for): null
                # raised TypeError at the for; a string iterated characters
                # and AttributeError'd at .get. The Stage-1 twin wraps its
                # apply loop in try/except; this site coerces at the source.
                ftu = result.get("findings_to_update")
                if ftu is None:
                    ftu = []
                elif not isinstance(ftu, list):
                    self._log("warning",
                              f"findings_to_update is not a list "
                              f"({type(ftu).__name__}); ignored",
                              step="verify")
                    ftu = []
                return ConsistencyCheckResult(
                    pattern_identified=result.get("pattern_identified", "unknown"),
                    consistent_verdict=result.get("consistent_verdict", "inconclusive"),
                    findings_updated=ftu,
                    explanation=result.get("explanation", "")
                )

        except LLMRateLimitError as e:
            # Adapter already reported the 429; just log it locally.
            self._log("error", f"Consistency resolution rate limited", error=str(e))
        except Exception as e:
            self._log("error", f"Consistency resolution failed", error=str(e))

        return None

    def _parse_finish_result(
        self,
        finish_result: dict,
        original_finding: str,
        iterations: int,
        total_tokens: int,
        usage_details: list | None = None,
    ) -> VerificationResult:
        """Parse the finish tool result into VerificationResult."""
        # Parse exploit path if present
        exploit_path = None
        # FAM-ROBUST: finish_result is raw model tool-args; only treat
        # exploit_path as structured when it is actually a dict. A non-dict
        # (str/list/int from a non-Anthropic model) has no path fields — skip
        # it (normalized to None) instead of crashing on ep.get(...).
        ep = finish_result.get("exploit_path")
        if isinstance(ep, dict) and ep:
            exploit_path = ExploitPath(
                entry_point=ep.get("entry_point"),
                data_flow=ep.get("data_flow", []),
                sink_reached=ep.get("sink_reached", False),
                attacker_control_at_sink=ep.get("attacker_control_at_sink", "none"),
                path_broken_at=ep.get("path_broken_at")
            )

        # Fail-safe (R4-7): a `finish` call that omits `agree` must NOT
        # default to agreement — an absent field is not a confirmed verdict.
        # Default to False so it can never silently read as "Verification
        # agreed"; correct_finding still falls back to the Stage-1 verdict,
        # keeping the finding surfaced.
        #
        # F4/F5: an absent `agree` is the fourth degenerate path — the model
        # finished without asserting a verdict, so the verification did NOT
        # COMPLETE. Mark it incomplete so downstream reads "unverified" /
        # needs-review rather than "rejected" / "safe". A finish call that DOES
        # carry `agree` (True or False) is a real, completed verdict and stays
        # incomplete=False.
        agree_missing = "agree" not in finish_result
        agree = finish_result.get("agree", False)
        supplied_correct_finding = finish_result.get("correct_finding", original_finding)
        correct_finding = supplied_correct_finding
        incomplete = agree_missing
        withheld_correct_finding = None

        # FAM-REPORT-2: a self-contradictory finish — `agree=True` (claims to
        # agree with Stage-1) while `correct_finding` diverges from the Stage-1
        # verdict — is NOT a clean agreement. The `finish` schema declares the
        # two fields independently (no cross-field constraint), so a model can
        # emit it. Reading it as agreed leaves result["finding"] at the Stage-1
        # verdict (the write-back consumers only propagate correct_finding on the
        # disagree branch), so an UPGRADE contradiction (stage1=safe,
        # correct_finding=vulnerable) silently DROPS the vuln at the reporter's
        # disclosure filter. Surface it: treat as a disagreement toward the
        # MORE-SEVERE verdict (so a vuln on either side is never dropped, and a
        # downgrade cannot silence a real Stage-1 vuln) and flag incomplete so
        # the reporter renders "unverified" (needs manual review), not "agreed".
        # Mirrors this file's R4-7 fail-safe philosophy (abnormal signal ->
        # surface, don't silently resolve).
        if agree and str(correct_finding or "").strip().lower() != str(original_finding or "").strip().lower():
            # FAM-REPORT-2: contradiction detected. The verdict resolution
            # lives in the shared incomplete rule below (one site), so the
            # withheld audit record fires here too (agree=True + downgrade).
            agree = False
            incomplete = True

        # #521 finding 2: an INCOMPLETE finish never authors a downgrade.
        # One rule, stated once, shared with FAM-REPORT-2 above: whether the
        # finish was self-contradictory or simply did not assert `agree`, an
        # unfinished verification's model-supplied verdict may not move a
        # row DOWN FINDING_VERDICT_ORDER — a downgrade here wrote result
        # ["finding"] and the row silently left disclosure (verifier's
        # confirmed_findings admits only vulnerable|bypassable) while the
        # metrics still counted it needs_review. Upgrades are honoured; the
        # withheld supplied verdict is recorded for the triager (the
        # consistency pass's #518 block may separately record its own
        # withheld proposal on the same row — both should be visible).
        if incomplete:
            normalized = str(supplied_correct_finding or "").strip().lower()
            if not normalized:
                # a null/blank supplied verdict: the Stage-1 verdict stands
                correct_finding = original_finding
            else:
                # normalize the returned verdict (the #448 storage convention)
                correct_finding = _more_severe(original_finding, normalized)
                if str(correct_finding or "").strip().lower() != normalized:
                    # a downgrade was withheld — record the supplied verdict
                    # for the triager (the consistency pass's #518 block may
                    # separately record its own withheld proposal on the same
                    # row; both should be visible)
                    withheld_correct_finding = supplied_correct_finding

        return VerificationResult(
            agree=agree,
            correct_finding=correct_finding,
            explanation=finish_result.get("explanation", ""),
            iterations=iterations,
            total_tokens=total_tokens,
            usage_details=usage_details,
            exploit_path=exploit_path,
            security_weakness=finish_result.get("security_weakness"),
            incomplete=incomplete,
            withheld_correct_finding=withheld_correct_finding,
        )

    def _try_parse_text_response(
        self,
        assistant_content: list,
        original_finding: str,
        iterations: int,
        total_input_tokens: int,
        total_output_tokens: int,
        usage_details: list | None = None,
        dropped_block_kinds: dict | None = None,
    ) -> Optional[VerificationResult]:
        """Try to parse a text response as JSON."""
        for block in assistant_content:
            if isinstance(block, TextBlock):
                result = self._parse_json_from_text(block.text)
                if result:
                    self.tracker.record_call(
                        model=self.binding.model,
                        input_tokens=total_input_tokens,
                        output_tokens=total_output_tokens,
                        pricing=lookup_pricing(self.binding),
                        usage_details=usage_details,
                        # #624: the conversation's billed turns — the list
                        # the caller accumulated (None entries here are
                        # turns whose provider supplied no detail, not
                        # raising turns — the raising path records at its
                        # own site above).
                        turns=len(usage_details) if usage_details is not None else 1,
                        # #697: the caller's per-turn accumulation rides this
                        # record too (present-only).
                        dropped_block_kinds=(dict(dropped_block_kinds)
                                             if dropped_block_kinds else None),
                    )
                    return self._parse_finish_result(
                        result, original_finding, iterations,
                        total_input_tokens + total_output_tokens,
                        usage_details=usage_details,
                    )
        return None

    def _parse_json_from_text(self, text: str) -> Optional[dict]:
        """Extract JSON object from text, with LLM correction fallback."""
        # #673: the shared depth-0 scanner, not a first-{/last-} slice -- a
        # brace anywhere in the surrounding prose invalidated that span and
        # sent a perfectly-extractable verification to the paid corrector.
        recovered = extract_json_object(text)
        if recovered is not None:
            return recovered

        # Fallback: use LLM to correct malformed JSON. Pass the verifier's
        # `finish` schema so the corrector recovers verifier shape (no verdict)
        # instead of rewriting it into the vuln verdict schema — otherwise a
        # perfectly-extractable verification is rejected by the verdict-only
        # success gate and the finding is silently dropped.
        if text.strip():
            try:
                from utilities.json_corrector import JSONCorrector
                corrector = JSONCorrector(self.binding)
                corrected = corrector.attempt_correction(
                    text,
                    schema=_VERIFY_JSON_SCHEMA,
                    required_keys=["agree", "correct_finding", "explanation"],
                )
                if corrected.get("verdict") != "ERROR":
                    corrected["json_corrected"] = True
                    return corrected
            except Exception:
                pass
        return None
