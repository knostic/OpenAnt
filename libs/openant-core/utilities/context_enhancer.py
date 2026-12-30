"""
Context Enhancer

Uses Claude Sonnet to enhance the static analysis output from the JavaScript parser.
Identifies missing dependencies, additional callers, and extracts data flow information.

Supports two modes:
1. Single-shot (default): Fast, one prompt per unit
2. Agentic (--agentic): Iterative exploration with tool use, traces call paths

This replaces the JavaScript LLM integration in unit_generator.js and llm_context_analyzer.js.
All LLM calls are now centralized in Python.
"""

import json
import argparse
import logging
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Optional

from .llm_client import (TokenTracker, get_global_tracker,
                         incomplete_markers, turn_has_spend, usage_cost, usage_tokens,
                         unpriced_kinds_from)
from .llm import (
    LLMAuthError,
    LLMConnectionError,
    LLMNotFoundError,
    LLMRateLimitError,
    LLMResponseError,
    PhaseBinding,
    simple_text,
)
from .agentic_enhancer import (
    enhance_unit_with_agent,
    load_index_from_file,
    INCOMPLETE_CLASSIFICATION,
)
from .rate_limiter import get_rate_limiter, is_retryable_error
from .file_io import read_json, write_json
from .json_extract import extract_json_object
import re as _re

# Avoid circular import — import checkpoint at usage site
_StepCheckpoint = None
def _get_step_checkpoint():
    global _StepCheckpoint
    if _StepCheckpoint is None:
        from core.checkpoint import StepCheckpoint
        _StepCheckpoint = StepCheckpoint
    return _StepCheckpoint


# Null logger that discards all messages (used when no logger provided)
_null_logger = logging.getLogger("null")
_null_logger.addHandler(logging.NullHandler())


# Max bounded rounds of the post-loop transient-error retry. Each round
# re-attempts units still carrying a retryable error; rounds stop early once
# none remain or a round recovers nothing.
MAX_RETRY_ROUNDS = 3

# Expected JSON shape of an enhancer response — handed to JSONCorrector so a
# malformed-but-recoverable enhancer reply is repaired into THIS shape (no
# verdict) rather than the default vuln schema.
# #321 (wave r1): the corrector's recovery schema carries the classification
# too — a strictly-schema-following corrector model re-emitted the reply
# WITHOUT the field, and the validated literal then wrote "unknown": an
# exploitable unit whose reply needed correction was silently excluded from
# --exploitable-only, the exact bug class this issue fixes, surviving on the
# correction sub-path.
_ENHANCE_JSON_SCHEMA = """{
    "missing_dependencies": [{"name": "functionName", "reason": "why missed", "likely_location": "file or module"}],
    "additional_callers": [{"name": "callerName", "reason": "why it likely calls the target"}],
    "data_flow": {"inputs": [], "outputs": [], "tainted_variables": [], "security_relevant_flows": []},
    "imports": [{"module": "name", "used_for": "purpose"}],
    "reasoning": "Brief explanation of your analysis",
    "confidence": 0.0,
    "security_classification": "exploitable | vulnerable_internal | security_control | neutral | unknown"
}"""


def _summary_error_bucket(error_msg, error_info=None) -> str:
    """#800: classify an analyze/verify summary error into the triage
    taxonomy. The hardcoded ``"api"`` bucket mixed permanent,
    deterministic failures with transient ones — the two demand opposite
    operator responses (never retry vs. retry later) — and a
    context-overflow 400 was indistinguishable from a 402/429 storm in
    ``_summary.json``.

    The buckets (checked most-specific first):

    * ``context_overflow`` — the permanent token-ceiling 400s. The
      campaign's two message shapes: ``prompt is too long`` (Anthropic's
      wording, which the Bedrock adapter's SDK also emits) and
      ``maximum context length`` (the unattributed OpenAI-style shape);
      the ``context_length_exceeded`` literal (OpenAI's error code);
      Google's ``exceeds the maximum number of input tokens`` / ``input
      token count`` shape. Retrying can never help: the projection
      exceeds the provider ceiling.
    * ``payload_too_large`` — the permanent byte-size 400s (the
      campaign's ``total text input size exceeds 8 MB`` shape and the
      request-entity family).
    * ``quota`` — the #663/#790 entitlement class: an
      ``LLMRateLimitError`` whose ``kind`` is ``quota`` (a spend cap, a
      daily cap — the retry gate refuses these; the breakdown must not
      tell the operator "retry later" for a class the retry pass will
      not retry).
    * ``rate_limit`` — the transient 429 class (the adapter's
      LLMRateLimitError taxonomy via ``error_info["type"]``, or the
      string shapes — with the HTTP codes WORD-BOUNDED, the #292
      lesson: an unanchored ``" 429"`` substring matched "afford 42900
      tokens" on the error_info-less verify path).
    * ``payment_required`` — the 402 billing class (the campaign's
      4,894 storm under the old single bucket).
    * ``api`` — the fallback (the legacy bucket name: an LLM/API
      failure this taxonomy does not name — backwards-compatible).

    Order matters, twice over:

    * the message signatures are decisive even when the structured
      ``error_info`` is generic (an api_status dict with status_code 400
      carries no distinction the classifier could use);
    * but a NON-generic structured type is decisive over the payload-size
      SIGNATURE (r5-F4): OpenAI's single-request-over-TPM 429 says
      ``Request too large for gpt-4o ... on tokens per min`` — the
      adapter types it ``rate_limit`` and the retry gate retries it, so
      the breakdown must agree (the r1-F4 consistency), not call a
      retryable throttle a permanent payload failure. The token-ceiling
      signatures stay FIRST: a 400 prompt-too-long is never typed
      rate_limit, and its message is the campaign's own evidence.
    * a ``parse_error`` type (the producer's unparseable-response class)
      resolves to the legacy ``api`` (r5-F3): its message is a JSON
      parser position, which can EMBED a bare 3-digit number
      (``line 1 column 429 (char 428)``) — a permanent producer fault
      must never file as a transient HTTP class through the
      word-bounded code scan.
    """
    # #800 (r4-F1): the analyze producer emits a DICT error for the
    # unparseable-response class (analysis_core.py: "error": {"type":
    # "parse_error", "message": ...} — the repo's own established shape;
    # rate_limiter.is_retryable_error dispatches on dict-vs-str for
    # exactly this producer). Accept BOTH shapes: the dict's message is
    # the string arm's input, and the dict itself serves as the
    # structured error_info when none was passed (a parse_error files
    # under the legacy "api" — its own class is #432-family territory).
    if isinstance(error_msg, dict):
        if error_info is None:
            error_info = error_msg
        error_msg = (error_msg.get("message")
                     or error_msg.get("type") or "")
    msg = str(error_msg or "").lower()

    # The permanent token-ceiling class (the campaign's executed shapes +
    # Google's first-class wording + Anthropic's input+max_tokens band).
    for sig in ("prompt is too long", "maximum context length",
                "context_length_exceeded",
                "exceeds the maximum number of input tokens",
                "input token count", "exceed context limit"):
        if sig in msg:
            return "context_overflow"

    # The structured route BEFORE the payload signature (r5-F4): a
    # NON-generic type (the adapter's own taxonomy) names the class;
    # only the generic api_status/unknown dicts fall through to the
    # message signatures.
    if isinstance(error_info, dict):
        # r5-F3: the parse producer's own type — its message is a parser
        # position that can embed a bare 3-digit number; the structured
        # dict NAMES the class, so it is decisive (the word-bounded code
        # scan must never see it).
        if error_info.get("type") == "parse_error":
            return "api"
        if error_info.get("type") == "rate_limit":
            # #663/#790: the throttle/quota split rides the kind — a
            # quota is a hard entitlement limit (never retryable); a
            # throttle is short-window throughput (retry later).
            if error_info.get("kind") == "quota":
                return "quota"
            return "rate_limit"
        status = error_info.get("status_code")
        if status == 402:
            return "payment_required"
        if status == 429:
            return "rate_limit"

    # The permanent payload-size class.
    for sig in ("total text input size exceeds", "request too large",
                "payload too large", "request entity too large"):
        if sig in msg:
            return "payload_too_large"

    # The verify path carries the adapter's exception CLASS NAME as the
    # string prefix (finding_verifier's f"{type(e).__name__}: {e}") —
    # consume it when the structured dict is absent.
    if msg.startswith("llmratelimiterror"):
        return "rate_limit"

    # WORD-BOUNDED HTTP codes (the #292 lesson: an unanchored " 429"
    # matched "afford 42900 tokens" — a 402 body, misfiled). The leading
    # "error code: NNN" (the adapters' own prefix) wins when present, so
    # a 402 body carrying a bounded 429 elsewhere ("can only afford
    # 429.") resolves by its OWN code (r2-F4).
    m = _re.search(r"error code: (\d{3})\b", msg)
    if m:
        # the LEADING code resolves by ITSELF (the arm's own principle):
        # a 400/5xx body carrying a standalone 429 elsewhere must not
        # fall through to the bounded scan (the r3-F2 catch —
        # "invalid parameter 'n': 429" and "too many requests queued
        # upstream" misfiled as rate_limit)
        code = m.group(1)
        if code == "429":
            return "rate_limit"
        if code == "402":
            return "payment_required"
        return "api"
    if _re.search(r"\b429\b", msg) or "too many requests" in msg:
        return "rate_limit"
    if _re.search(r"\b402\b", msg) or "payment required" in msg:
        return "payment_required"

    return "api"


def _build_error_info(exc: Exception) -> dict:
    """Build a structured error dict from an exception.

    Captures exception type, message, and any agent iteration state
    attached by agent.py. Errors are classified by the adapter-layer
    :class:`LLMError` taxonomy rather than provider-native types,
    so this works for every provider plugin.
    """
    info = {
        "type": "unknown",
        "exception_class": type(exc).__name__,
        "message": str(exc),
    }

    # Adapter-layer error taxonomy (provider-neutral).
    if isinstance(exc, LLMConnectionError):
        info["type"] = "connection"
    elif isinstance(exc, LLMRateLimitError):
        info["type"] = "rate_limit"
        # #663: the throttle/quota split rides the dict — a quota (a hard
        # limit: entitlement exhausted, a daily cap, a spend cap) is NOT
        # retryable; a throttle (short-window throughput) is.
        info["kind"] = getattr(exc, "kind", "throttle")
        if exc.retry_after is not None:
            info["retry_after"] = exc.retry_after
    elif isinstance(exc, LLMAuthError):
        info["type"] = "auth"
    elif isinstance(exc, LLMNotFoundError):
        info["type"] = "not_found"
    elif isinstance(exc, LLMResponseError):
        info["type"] = "api_status"
        # #292: the transient empty-completion raise is its OWN type, so the
        # retry decision does not depend on a status_code the exception
        # cannot carry (the raise is bare — no `from`, no __cause__). Same
        # substrings + refusal guard as is_retryable_error's string branch;
        # LLMRefusalError subclasses LLMResponseError, so the guard matters.
        msg = str(exc).lower()
        if "refused the request" not in msg and (
                "no usable content" in msg or "empty completion" in msg):
            info["type"] = "empty_completion"

    # Best-effort diagnostics. The unified LLMError taxonomy is
    # provider-neutral and does not itself carry status_code/request_id,
    # but the original SDK exception is chained on ``__cause__`` (adapters
    # re-raise ``... from exc``) and the major SDKs expose those there.
    # Surface them when present without reaching into adapter internals.
    # #770: the status read falls back to the validated ``.code`` shape —
    # the google-genai SDK's ServerError/APIError carries the HTTP code
    # there; without the fallback the ``api_status`` dict a Google 5xx
    # builds carries no status and ``is_retryable_error(dict)`` defaults
    # it to 0 -> never retried, where the string arm of the same error
    # retried (the #716 preference flip's silent regression).
    from .llm._redact import _http_status_from
    for source in (exc, getattr(exc, "__cause__", None)):
        if source is None:
            continue
        if "status_code" not in info:
            status_code = _http_status_from(source)
            if status_code is not None:
                info["status_code"] = status_code
        if "request_id" not in info:
            request_id = getattr(source, "request_id", None)
            if request_id is not None:
                info["request_id"] = request_id

    # Agent iteration state (attached by agent.py)
    agent_state = getattr(exc, "agent_state", None)
    if agent_state:
        info["agent_state"] = agent_state

    return info


def get_context_enhancement_prompt(
    function_id: str,
    function_name: str,
    function_code: str,
    unit_type: str,
    class_name: Optional[str],
    static_deps: list[str],
    static_callers: list[str],
    context_functions: list[dict]
) -> str:
    """
    Generate a prompt for the LLM to enhance function context.

    Args:
        function_id: Unique identifier (file:functionName)
        function_name: Function name
        function_code: The function's source code
        unit_type: Type classification (route_handler, middleware, etc.)
        class_name: Class name if method, else None
        static_deps: Dependencies identified by static analysis
        static_callers: Callers identified by static analysis
        context_functions: Other functions in the same file
    """
    from prompts._fence import Untrusted, collapse_inline, fence_block
    # #709 (the fable-r7 F2 catch): the header/label fields are scanned
    # identifiers (the same producer field as the ctx-fn name — the same
    # class the branch collapses in agentic_enhancer/context_reviewer)
    fid_label = collapse_inline(Untrusted(function_id))
    fname_label = collapse_inline(Untrusted(function_name))
    class_label = collapse_inline(Untrusted(class_name)) if class_name else ""
    deps_list = "\n".join(f"- {collapse_inline(Untrusted(d))}" for d in static_deps) if static_deps else "- None identified"
    callers_list = "\n".join(f"- {collapse_inline(Untrusted(c))}" for c in static_callers) if static_callers else "- None identified"

    context_section = ""
    if context_functions:
        context_section = "## Other Functions in Same File\n"
        for f in context_functions[:5]:  # Limit to 5 to avoid token overflow
            # #709 (the C4-green pin's own catch): the ctx-fn NAME is a
            # scanned identifier — collapsed (a raw label at base)
            context_section += (f"### {collapse_inline(Untrusted(f.get('name', 'unknown')))} "
                                f"({f.get('unit_type', 'function')})\n")
            code_preview = f.get('code', '')[:200]
            if len(f.get('code', '')) > 200:
                code_preview += '...'
            # #709: the complete block from the single home
            context_section += f"{fence_block(Untrusted(code_preview), language='javascript')}\n\n"
    else:
        context_section = "## Other Functions in Same File\nNo other functions in file.\n"

    return f"""You are analyzing a JavaScript/TypeScript function to identify all relevant context needed for security analysis.

## Target Function
**ID:** `{fid_label}`
**Name:** `{fname_label}`
**Type:** {unit_type}
{f'**Class:** {class_label}' if class_name else ''}

{fence_block(Untrusted(function_code), language='javascript')}

## Static Analysis Results
**Already identified dependencies (functions called):**
{deps_list}

**Already identified callers (functions that call this):**
{callers_list}

{context_section}

## Your Task
Analyze this function and identify:

1. **Missing Dependencies**: Functions called in the code that static analysis missed
2. **Additional Callers**: Functions that likely call this function based on naming patterns
3. **Data Flow**: What data flows in and out, especially security-relevant data
4. **Imports**: External modules/files this function depends on
5. **Security Classification**: whether this unit is exploitable (vulnerable +
   reachable from user input), vulnerable_internal (vulnerable but not user-reachable),
   security_control (defensive code), or neutral (no security relevance) — the same
   enum the agentic enhancer uses; write "unknown" only if you genuinely cannot tell

## Response Format
Respond with JSON only:

```json
{{
  "missing_dependencies": [
    {{"name": "functionName", "reason": "why this was missed", "likely_location": "file.ts or module"}}
  ],
  "additional_callers": [
    {{"name": "callerName", "reason": "why this likely calls the target"}}
  ],
  "data_flow": {{
    "inputs": ["req.body", "req.params.id", "etc"],
    "outputs": ["res.json(...)", "database write", "etc"],
    "tainted_variables": ["userInput", "unsanitized vars"],
    "security_relevant_flows": [
      {{"source": "req.body.query", "sink": "sql.query()", "type": "potential SQL injection"}}
    ]
  }},
  "imports": [
    {{"module": "express", "used_for": "routing"}},
    {{"module": "./utils", "used_for": "helper functions"}}
  ],
  "reasoning": "Brief explanation of your analysis",
  "confidence": 0.0-1.0,
  "security_classification": "exploitable | vulnerable_internal | security_control | neutral | unknown"
}}
```"""


# #724: "write no source term" for _save_unit_checkpoint's source_sha
# (None means "fall back to the run's map"; this object means "none at all")
_NO_SOURCE_TERM = object()


class ContextEnhancer:
    """
    Enhances static analysis output with LLM-identified context.
    Uses Claude Sonnet for cost-effective context gathering.
    Tracks token usage and costs for all LLM calls.
    """

    def __init__(
        self,
        binding: PhaseBinding,
        tracker: TokenTracker = None,
        logger: logging.Logger = None,
    ):
        """
        Initialize the enhancer.

        Args:
            binding: Phase binding for the enhance phase.
            tracker: Token tracker instance. Uses global tracker if not provided.
            logger: Optional logger for structured logging. If not provided, uses print().
        """
        self.tracker = tracker or get_global_tracker()
        self.binding = binding
        self.logger = logger or _null_logger
        # #802: the kept-set delta holder — set by both resume paths at
        # their stale-restored intersections (the rows a prior run left in
        # the monotonic checkpoint dir whose units are not in THIS run's
        # population); core/enhancer.py reads it onto the EnhanceResult.
        self._resume_delta = None
        self._use_logger = logger is not None
        self.stats = {
            "units_processed": 0,
            "units_enhanced": 0,
            "dependencies_added": 0,
            "callers_added": 0,
            "data_flows_extracted": 0,
            "errors": 0
        }

    def _log(self, level: str, msg: str, **extras):
        """Log a message, using logger if available, otherwise print to stderr."""
        if self._use_logger:
            log_func = getattr(self.logger, level, self.logger.info)
            log_func(msg, extra=extras)
        else:
            # Fallback to stderr for CLI usage (stdout is reserved for JSON envelope)
            suffix = " ".join(f"{k}={v}" for k, v in extras.items() if v is not None)
            print(f"{msg} {suffix}" if suffix else msg, file=sys.stderr)

    def enhance_unit(self, unit: dict, all_units: dict) -> dict:
        """
        Enhance a single analysis unit with LLM-identified context.

        Args:
            unit: The analysis unit to enhance
            all_units: Dict of all units keyed by ID (for context lookup)

        Returns:
            Enhanced unit with data_flow field populated
        """
        self.stats["units_processed"] += 1

        function_id = unit.get("id", "unknown")
        code_section = unit.get("code", {})

        # Extract info for prompt
        function_name = code_section.get("primary_origin", {}).get("function_name", "unknown")
        function_code = code_section.get("primary_code", "")
        unit_type = unit.get("unit_type", "function")
        class_name = code_section.get("primary_origin", {}).get("class_name")

        # Get static analysis results
        static_deps = unit.get("metadata", {}).get("direct_calls", [])
        static_callers = unit.get("metadata", {}).get("direct_callers", [])

        # Gather context functions from same file
        file_path = code_section.get("primary_origin", {}).get("file_path", "")
        context_functions = []
        for other_id, other_unit in all_units.items():
            if other_id == function_id:
                continue
            other_file = other_unit.get("code", {}).get("primary_origin", {}).get("file_path", "")
            if other_file == file_path:
                context_functions.append({
                    "id": other_id,
                    "name": other_unit.get("code", {}).get("primary_origin", {}).get("function_name", "unknown"),
                    "code": other_unit.get("code", {}).get("primary_code", ""),
                    "unit_type": other_unit.get("unit_type", "function")
                })

        # Build and send prompt
        prompt = get_context_enhancement_prompt(
            function_id=function_id,
            function_name=function_name,
            function_code=function_code,
            unit_type=unit_type,
            class_name=class_name,
            static_deps=static_deps,
            static_callers=static_callers,
            context_functions=context_functions
        )

        # #727: the call's own spend rides the unit's context — the tracker's
        # per-unit idiom the verifier uses (start / get_unit_usage), so the
        # checkpoint writer can persist it and a resume can fold it. Before
        # this the single-shot producer's spend lived only in the tracker's
        # running totals: the checkpoint carried no usage block and a
        # resume dropped every restored unit's history. (A harness may run
        # the producer without a tracker: then there is no per-unit record
        # to carry, and nothing is written — never an AttributeError.)
        if self.tracker is not None:
            self.tracker.start_unit_tracking()
        try:
            response = simple_text(self.binding, prompt, max_tokens=4096, tracker=self.tracker)
            analysis = self._parse_json_response(response)

            if analysis:
                self.stats["units_enhanced"] += 1

                # Count new items
                new_deps = len(analysis.get("missing_dependencies", []))
                new_callers = len(analysis.get("additional_callers", []))
                self.stats["dependencies_added"] += new_deps
                self.stats["callers_added"] += new_callers

                if analysis.get("data_flow", {}).get("security_relevant_flows"):
                    self.stats["data_flows_extracted"] += 1

                # Add enhancement to unit
                # #321: security_classification is threaded, VALIDATED to the
                # agentic enum — the six-key literal dropped it even when the
                # model volunteered it, so --exploitable-only/-all selected
                # ZERO units after every single-shot enhance (a total false
                # negative; analyzer.py:59-74 reads a key nobody wrote). One
                # shape ALWAYS: an in-enum value verbatim, anything else the
                # explicit "unknown" — the consumer's contract holds and the
                # [Enhance] Classifications counter is honest.
                _cls = analysis.get("security_classification")
                unit["llm_context"] = {
                    "missing_dependencies": analysis.get("missing_dependencies", []),
                    "additional_callers": analysis.get("additional_callers", []),
                    "data_flow": analysis.get("data_flow", {}),
                    "imports": analysis.get("imports", []),
                    "reasoning": analysis.get("reasoning", ""),
                    "confidence": analysis.get("confidence", 0.5),
                    "security_classification": (
                        _cls if isinstance(_cls, str)
                        and _cls in ("exploitable", "vulnerable_internal",
                                     "security_control", "neutral")
                        else "unknown"),
                }
            else:
                # enhancer-failed-context: a parse failure is an error, not a
                # silent non-event. Count it like the exception branch below so the
                # [Enhance] Errors telemetry does not under-report parse failures.
                self.stats["errors"] += 1
                unit["llm_context"] = self._get_default_context(
                    error={"type": "parse_error",
                           "message": "LLM response could not be parsed as JSON"}
                )

        except Exception as e:
            self.stats["errors"] += 1
            self._log("error", f"Error enhancing unit", unit_id=function_id, error=str(e))
            unit["llm_context"] = self._get_default_context(error=_build_error_info(e))

        # #727: billed on every path alike — a parsed reply, a parse failure
        # after a billed call, a raise whose rejected call was recorded
        # before the re-raise (#537); present-only under the ONE spend
        # predicate (a cache-only call is real dollars at zero tokens).
        _usage = self.tracker.get_unit_usage() if self.tracker is not None else None
        if _usage and turn_has_spend(_usage):
            unit["llm_context"]["usage"] = _usage
        return unit

    def enhance_dataset(
        self,
        dataset: dict,
        batch_size: int = 10,
        progress_callback: Optional[Callable] = None,
        workers: int = 10,
        checkpoint_path: str = None,
        restored_callback: Optional[Callable] = None,
        phase_baseline: dict | None = None,
    ) -> dict:
        """
        Enhance all units in a dataset (single-shot mode).

        Uses ThreadPoolExecutor for parallel processing when workers > 1.

        Supports checkpoint/resume symmetrically with the agentic path
        when ``checkpoint_path`` is provided, each completed
        unit's ``llm_context`` is saved to its own file under that directory and
        an interrupted run resumes without re-enhancing finished units.

        Args:
            dataset: The dataset from unit_generator.js
            batch_size: Number of units to process before printing progress
            progress_callback: Optional callback(unit_id, classification, unit_elapsed)
                called after each unit completes.
            workers: Number of parallel workers (default: 10).
            checkpoint_path: Path to a checkpoint directory (enables resume).
                When None, no checkpoints are written (prior behavior).
            restored_callback: Optional callback(count) invoked once with the
                number of units restored from a checkpoint, so the progress
                reporter can exclude them from the session rate (#218).

        Returns:
            Enhanced dataset
        """
        units = dataset.get("units", [])

        # Preserve the full unit list before diff filtering so units_by_id below
        # can span ALL units — enhance_unit's same-file cross-unit context lookup
        # must still resolve unchanged units outside the diff scope.
        all_units = units

        # Diff filter: honor diff_selected when set by the parse step. Only the
        # diff-selected subset is *processed*, but context lookup uses all_units.
        if any("diff_selected" in u for u in units):
            _pre = len(units)
            units = [u for u in units if u.get("diff_selected")]
            self._log("info", f"Diff filter: {_pre} -> {len(units)} units")

        total = len(units)

        # Checkpoint directory setup + resume (mirror enhance_dataset_agentic).
        checkpoint_dir = None
        processed_ids = set()
        if checkpoint_path:
            checkpoint_dir = (
                checkpoint_path
                if os.path.isdir(checkpoint_path) or not checkpoint_path.endswith(".json")
                else os.path.splitext(checkpoint_path)[0] + "_checkpoints"
            )
            os.makedirs(checkpoint_dir, exist_ok=True)
            processed_ids = self._load_completed_units(checkpoint_dir, context_key="llm_context")
            # #748 (the sibling of the agentic path's fix): the raw dir scan
            # counts stale ids (units from a prior dataset / outside a diff
            # scope / manual strays) as restored, inflating the #218 baseline
            # rebase and the skip set's counts — intersect with THIS dataset.
            _dataset_ids = {u.get("id") for u in units}
            # #724: the content term — every unit's source body as this run
            # received it, hashed BEFORE any restore or enhancement; a
            # checkpoint written for another body is not restored.
            from core.checkpoint import unit_source_sha
            self._source_sha_by_id = {u.get("id"): unit_source_sha(u) for u in units}
            self._source_stale = 0
            # #802: the kept-set delta — the census is the DIR (all rows,
            # completed AND errored), not the completed set: a FOREIGN
            # ERRORED row (a prior run's unfinished work whose unit left
            # scope) is deliberately absent from processed_ids, so the
            # stale-restored intersection below never sees it — exactly
            # the 88-casualty class this delta exists to name. This path
            # writes no _summary.json, so the delta's surfaces are the
            # phase holder (the EnhanceResult, read by the standalone
            # enhance CLI's envelope) — the scan-level step report does NOT
            # aggregate it (a named follow-up, the r1-F3 finding; the
            # agentic leg's _summary.json is the durable surface inside
            # scan); the prior-verdict predicate is the error key THIS
            # path's own error branch stamps (enhancer.py's counter reads
            # the same key).
            from core.checkpoint import build_resume_delta
            _drop_map = self._id_keyed_checkpoint_map(checkpoint_dir)
            _dropped = []
            for _sid in set(_drop_map) - _dataset_ids:
                _row = read_json(_drop_map[_sid])
                # r1-F2: the row's own context_key (both modes share this
                # dir; a mode switch between runs must not misclassify a
                # prior-mode ERRORED row as completed).
                _ctx_key = (_row or {}).get("context_key", "llm_context")
                if not isinstance(_ctx_key, str):
                    _ctx_key = "llm_context"
                _ctx = (_row or {}).get(_ctx_key, {})
                _dropped.append(
                    (_sid, isinstance(_ctx, dict) and bool(_ctx.get("error"))))
            self._resume_delta = build_resume_delta(_dropped)
            _stale_restored = processed_ids - _dataset_ids
            if _stale_restored:
                # the sample is capped: a diff-scope resume over a shared
                # checkpoint dir (core/enhancer.py's {output_dir}/enhance_
                # checkpoints) can carry ~1800 stale ids — the count rides
                # the message, the units kwarg carries the first 20.
                self._log("info",
                          f"Ignoring {len(_stale_restored)} checkpoint id(s) not in this run's unit set",
                          units=sorted(str(s) for s in _stale_restored)[:20])
                processed_ids = processed_ids & _dataset_ids
            _ckpt_map = self._id_keyed_checkpoint_map(checkpoint_dir)
            # Restore llm_context for already-completed units.
            _stale_source = set()
            for unit in units:
                unit_id = unit.get("id")
                if unit_id in processed_ids:
                    cp_file = _ckpt_map.get(unit_id)
                    if cp_file:
                        cp_data = read_json(cp_file)
                        if not self._checkpoint_source_matches(cp_data, unit):
                            # #724: written for another body — not restored
                            _stale_source.add(unit_id)
                            continue
                        restored_ctx = cp_data.get("llm_context", {})
                        # #321 (wave r1 finding 2): a checkpoint written by a
                        # pre-fix run (or the current release resuming a
                        # pre-fix scan) carries the six-key shape with NO
                        # security_classification — restored verbatim, those
                        # units still yield None from the reader and
                        # --exploitable-only/-limit treat them exactly as
                        # pre-fix, silently. "One shape ALWAYS" holds across
                        # resume too: backfill the explicit "unknown" (an
                        # old artifact is honest about what it knows; the
                        # unit can be re-enhanced deliberately if needed).
                        if "security_classification" not in restored_ctx:
                            restored_ctx["security_classification"] = "unknown"
                        unit["llm_context"] = restored_ctx
                        if "code" in cp_data:
                            unit["code"] = cp_data["code"]
            processed_ids -= _stale_source
            self._source_stale = len(_stale_source)
            if _stale_source:
                self._log("info",
                          f"{len(_stale_source)} checkpoint(s) not restored: the unit's source "
                          "changed since the checkpoint was written (re-enhanced)",
                          units=sorted(str(u) for u in _stale_source)[:20])
            if processed_ids:
                self._log("info",
                          f"Restored {len(processed_ids)} already-processed units from checkpoints",
                          units=len(processed_ids))
                # #218: rebase the progress reporter's session baseline so the
                # restored units are excluded from the per-unit rate — the
                # single-shot resume path needs this exactly as the agentic one.
                if restored_callback:
                    restored_callback(len(processed_ids))

        # #727: the restored rows' historical spend reaches the tracker — the
        # agentic branch's resume rule, which this branch never had: the
        # completed rows are adopted (their spend is this run's cost basis),
        # the errored rows are re-attempted below and their spend is seeded
        # as prior_spend so the overwrite keeps it (#609's rule). Before
        # this a single-shot resume reported only the fresh units' spend.
        _prior_spend: dict = {}
        if checkpoint_dir:
            _fold_in = _fold_out = 0
            _fold_cost = 0.0
            _fold_unpriced, _fold_unpriced_cache = set(), set()
            for unit in units:
                uid = unit.get("id", "unknown")
                cp_file = _ckpt_map.get(uid)
                if not cp_file:
                    continue
                try:
                    cp_usage = read_json(cp_file).get("usage", {})
                except (json.JSONDecodeError, OSError):
                    continue
                if not isinstance(cp_usage, dict):
                    continue
                # usage_tokens / usage_cost: a hostile prior value never aborts
                # the resume nor fabricates a figure (a non-finite or negative
                # cost reads as zero; a negative count never cancels a row)
                _n_in = usage_tokens(cp_usage.get("input_tokens"))
                _n_out = usage_tokens(cp_usage.get("output_tokens"))
                _n_cost = usage_cost(cp_usage.get("cost_usd"))
                _fold_in += _n_in
                _fold_out += _n_out
                _fold_cost += _n_cost
                _u, _c = unpriced_kinds_from(cp_usage)
                _fold_unpriced.update(_u)
                _fold_unpriced_cache.update(_c)
                if uid not in processed_ids:
                    _prior_spend[uid] = {
                        "input_tokens": _n_in,
                        "output_tokens": _n_out,
                        "cost_usd": _n_cost,
                        "unpriced_models": list(_u),
                        "unpriced_cache_models": list(_c),
                    }
            # F661-3: the ONE spend predicate — the cost disjunct keeps
            # cache-only restored spend (0 tokens, real dollars) reachable.
            if turn_has_spend(input_tokens=_fold_in, output_tokens=_fold_out,
                              cost_usd=_fold_cost, unpriced=_fold_unpriced,
                              unpriced_cache=_fold_unpriced_cache):
                self.tracker.add_prior_usage(
                    _fold_in, _fold_out, _fold_cost,
                    unpriced_models=sorted(_fold_unpriced) or None,
                    unpriced_cache_models=sorted(_fold_unpriced_cache) or None)
                # #281: refresh the caller's phase baseline AFTER the injection
                # so its "Enhance" delta excludes the restored usage.
                if phase_baseline is not None:
                    from core import tracking as _tracking
                    phase_baseline["usage"] = _tracking.get_usage()

        self._log("info", f"Enhancing {total} units with LLM context (single-shot mode)", units=total)
        self._log("info", f"Provider: {self.binding.provider_name}, Model: {self.binding.model}")
        mode = "sequential" if workers <= 1 else f"parallel ({workers} workers)"
        self._log("info", f"Mode: {mode}")

        # Build lookup dict for context gathering (over ALL units, so cross-unit
        # context lookup still works even when some are restored/skipped or
        # filtered out of the diff scope).
        units_by_id = {u.get("id"): u for u in all_units}
        units_to_process = [u for u in units if u.get("id") not in processed_ids]

        # #724 / r2-F2: a unit re-paid here OVERWRITES its prior row — the
        # row's spend (a stale-source row, or the other mode's completion
        # this run re-enhances) rides along as the base, never orphaned. The
        # other-mode rows are counted too (the mode-switch re-pay is
        # diagnosed nowhere else on this path).
        # MERGE #724+#727: this block must NOT rebind _prior_spend. The #727
        # fold above already seeded it for EVERY re-paid row (the same
        # `uid not in processed_ids` set this loop walks) through the
        # hardened readers; a second raw seed here would shadow that and
        # feed a hostile persisted number ("abc", a list, 10**400) straight
        # into _save_unit_checkpoint's arithmetic. So: count the other-mode
        # re-pays (#724) and only FILL a row the fold left unseeded (a
        # non-object usage block), reading through the same #727 readers.
        _mode_requeued = 0
        if checkpoint_dir:
            _prior_map = self._id_keyed_checkpoint_map(checkpoint_dir)
            for _u in units_to_process:
                # r4-F2: the saver's own key (an id-less unit saves as "unknown")
                _uid_key = _u.get("id", "unknown")
                _row_path = _prior_map.get(_uid_key)
                if not _row_path:
                    continue
                try:
                    _row = read_json(_row_path)
                except (json.JSONDecodeError, OSError):
                    continue
                _row_key = _row.get("context_key", "agent_context")
                # #727 (C727-02): a hostile key is no key — it reads under
                # THIS leg's own key, exactly as _load_completed_units now
                # reads it, so the two never disagree about the row's mode.
                if not isinstance(_row_key, str):
                    _row_key = "llm_context"
                if _row_key != "llm_context":
                    _mode_requeued += 1
                _u_usage = _row.get("usage", {})
                # #727 (r4-F2): a usage block that is not an object is no
                # usage block
                if not isinstance(_u_usage, dict):
                    _u_usage = {}
                _pu, _pc = unpriced_kinds_from(_u_usage)
                _prior_spend.setdefault(_uid_key, {
                    "input_tokens": usage_tokens(_u_usage.get("input_tokens")),
                    "output_tokens": usage_tokens(_u_usage.get("output_tokens")),
                    "cost_usd": usage_cost(_u_usage.get("cost_usd")),
                    "unpriced_models": list(_pu),
                    "unpriced_cache_models": list(_pc),
                })
        self._mode_requeued = _mode_requeued
        if _mode_requeued:
            self._log("info",
                      f"{_mode_requeued} unit(s) left by the other mode are re-enhanced "
                      "in single-shot mode (completion is mode-keyed)", units=_mode_requeued)

        def _process_one(unit):
            """Process a single unit. Mutates unit in-place."""
            unit_start = time.monotonic()
            self.enhance_unit(unit, units_by_id)
            unit_elapsed = time.monotonic() - unit_start
            ctx = unit.get("llm_context", {})
            classification = ctx.get("confidence", "unknown")
            worker = threading.current_thread().name
            if checkpoint_dir:
                # #727: a re-attempted (errored) row's prior spend rides the
                # overwrite — the #609 rule on this path too
                self._save_unit_checkpoint(unit, checkpoint_dir, context_key="llm_context",
                                          prior_spend=_prior_spend)
            return unit.get("id", "?"), str(classification), unit_elapsed, worker

        if workers <= 1:
            try:
                for unit in units_to_process:
                    uid, classification, elapsed, _worker = _process_one(unit)
                    if progress_callback:
                        progress_callback(uid, classification, elapsed)
            except KeyboardInterrupt:
                self._log("warning", "Interrupted — progress saved to checkpoints")
                # #417: stop swallowing the interrupt. The per-unit checkpoints
                # are already on disk and logged; returning the dataset let the
                # pipeline continue (analyze → verify → report) and the Go layer
                # never saw an interrupt (empty-stdout short-circuit never
                # fires → no exit 130) — the analyze stage's #313 fix, mirrored.
                raise
        else:
            executor = ThreadPoolExecutor(max_workers=workers)
            futures = {executor.submit(_process_one, unit): unit for unit in units_to_process}
            try:
                for future in as_completed(futures):
                    uid, classification, elapsed, worker = future.result()
                    if progress_callback:
                        progress_callback(uid, f"{classification}  [{worker}]", elapsed)
            except KeyboardInterrupt:
                self._log("warning", "Interrupted — cancelling pending work...")
                executor.shutdown(wait=False, cancel_futures=True)
                self._log("info", "Progress saved to checkpoints")
                # #417: same contract as the sequential path — after cancelling
                # pending work and logging the checkpoint state, RE-RAISE so
                # the interrupt reaches the caller (never complete the scan).
                raise
            executor.shutdown(wait=False)

        # Recompute stats from unit results (thread-safe)
        self.stats = {
            "units_processed": 0,
            "units_enhanced": 0,
            "dependencies_added": 0,
            "callers_added": 0,
            "data_flows_extracted": 0,
            "errors": 0,
        }
        for unit in units:
            ctx = unit.get("llm_context", {})
            self.stats["units_processed"] += 1
            if ctx.get("reasoning") != "LLM analysis failed, using static analysis only":
                self.stats["units_enhanced"] += 1
                self.stats["dependencies_added"] += len(ctx.get("missing_dependencies", []))
                self.stats["callers_added"] += len(ctx.get("additional_callers", []))
                if ctx.get("data_flow", {}).get("security_relevant_flows"):
                    self.stats["data_flows_extracted"] += 1
            if ctx.get("confidence", 1.0) <= 0.3 and ctx.get("reasoning", "").startswith("LLM analysis failed"):
                self.stats["errors"] += 1

        # Get token usage stats
        token_stats = self.tracker.get_totals()

        # Update dataset metadata
        dataset["metadata"] = dataset.get("metadata", {})
        dataset["metadata"]["llm_enhanced"] = True
        dataset["metadata"]["llm_model"] = self.binding.model
        dataset["metadata"]["enhancement_stats"] = self.stats
        dataset["metadata"]["token_usage"] = token_stats

        self._log("info", "Enhancement complete",
                  units=self.stats['units_processed'],
                  details={
                      "units_enhanced": self.stats['units_enhanced'],
                      "dependencies_added": self.stats['dependencies_added'],
                      "callers_added": self.stats['callers_added'],
                      "data_flows_extracted": self.stats['data_flows_extracted'],
                      "errors": self.stats['errors']
                  })
        # #786: the marker renders on the phase line — an unpriced model's
        # under-count never reads as a complete figure.
        from core.tracking import cost_marker
        self._log("info", "Token usage",
                  input_tokens=token_stats['total_input_tokens'],
                  output_tokens=token_stats['total_output_tokens'],
                  total_tokens=token_stats['total_tokens'],
                  cost=f"${token_stats['total_cost_usd']:.4f}"
                       f"{cost_marker(token_stats)}")

        return dataset

    def enhance_dataset_agentic(
        self,
        dataset: dict,
        analyzer_output_path: str,
        repo_path: str = None,
        batch_size: int = 5,
        verbose: bool = False,
        checkpoint_path: str = None,
        progress_callback: Optional[Callable] = None,
        restored_callback: Optional[Callable] = None,
        workers: int = 10,
        phase_baseline: dict | None = None,
    ) -> dict:
        """
        Enhance all units using agentic approach with tool use.

        This mode traces call paths iteratively to understand code intent.
        More accurate but slower and more expensive than single-shot mode.

        Uses ThreadPoolExecutor for parallel processing when workers > 1.

        Supports checkpoint/resume: if checkpoint_path is provided, each completed
        unit is saved to a separate file under a checkpoints directory. On resume,
        completed units are loaded from their individual checkpoint files.

        Args:
            dataset: The dataset from unit_generator.js
            analyzer_output_path: Path to analyzer_output.json
            repo_path: Repository root path (for file reading)
            batch_size: Number of units to process before printing progress
            verbose: Print debug information
            checkpoint_path: Path to checkpoint directory (enables resume).
                If provided, per-unit results are saved under this directory.
            progress_callback: Optional callback(unit_id, classification, unit_elapsed)
                called after each unit completes.
            restored_callback: Optional callback(count) called after checkpoint
                loading with the number of restored units.
            workers: Number of parallel workers (default: 10).

        Returns:
            Enhanced dataset with agent_context field
        """
        units = dataset.get("units", [])

        # Diff filter: honor diff_selected when set by the parse step.
        if any("diff_selected" in u for u in units):
            _pre = len(units)
            units = [u for u in units if u.get("diff_selected")]
            self._log("info", f"Diff filter: {_pre} -> {len(units)} units")

        total = len(units)

        # Checkpoint directory setup
        checkpoint_dir = None
        processed_ids = set()
        if checkpoint_path:
            # Use checkpoint_path as a directory for per-unit files
            checkpoint_dir = checkpoint_path if os.path.isdir(checkpoint_path) or not checkpoint_path.endswith(".json") else os.path.splitext(checkpoint_path)[0] + "_checkpoints"
            os.makedirs(checkpoint_dir, exist_ok=True)

            # #724 / r2-F1: the content term must exist BEFORE the legacy
            # migration writes its rows, or a migrated row carries no hash
            # and is restored as "legacy" on every later resume.
            from core.checkpoint import unit_source_sha
            self._source_sha_by_id = {u.get("id"): unit_source_sha(u) for u in units}
            # Check for legacy single-file checkpoint and migrate
            if os.path.isfile(checkpoint_path) and checkpoint_path.endswith(".json"):
                self._migrate_legacy_checkpoint(checkpoint_path, checkpoint_dir, units)

            # Load completed unit IDs from per-unit checkpoint files
            processed_ids = self._load_completed_units(checkpoint_dir)
            # #748: the raw dir scan counts whatever a checkpoint file names
            # — a stale id (a unit from a prior dataset, an unchanged unit
            # outside a diff scope, a manual stray) is not a member of THIS
            # dataset, but it inflated the restored count, _summary_completed
            # past total_units (the corpus's `Done: 1825/1819`), and the
            # remaining-unit count. The counters key on DATASET membership:
            # intersect once, here, and every count downstream (the restore
            # log, restored_callback, _summary_completed, remaining) is
            # dataset-scoped. The restore loop and units_to_process were
            # already dataset-keyed (they iterate units) — only the COUNTS
            # were raw.
            _dataset_ids = {u.get("id") for u in units}
            # #802: the campaign's 105-orphan shape — the prior run's rows
            # whose units are not in THIS population were counted nowhere.
            # The census is the DIR (all rows, completed AND errored), not
            # the completed set: _load_completed_units deliberately
            # excludes errored rows, so a FOREIGN ERRORED row — the exact
            # unfinished work a resume exists to finish — is invisible to
            # the stale-restored intersection below (the 88-casualty
            # class). The delta (classified by each row's prior verdict:
            # the agent_context.error key this path's own error branch
            # stamps) reaches the enhance _summary.json and the phase
            # holder (the EnhanceResult seam).
            from core.checkpoint import build_resume_delta
            _drop_map = self._id_keyed_checkpoint_map(checkpoint_dir)
            _dropped = []
            for _sid in set(_drop_map) - _dataset_ids:
                _row = read_json(_drop_map[_sid])
                # r1-F2: honor the ROW's own context_key (the same
                # predicate _load_completed_units uses) — both modes share
                # this dir, so a mode switch between runs (agentic ->
                # single-shot after a quota storm) must not misclassify a
                # prior-mode ERRORED row as completed (the 88-casualty
                # class labeled as its opposite).
                _ctx_key = (_row or {}).get("context_key", "agent_context")
                if not isinstance(_ctx_key, str):
                    _ctx_key = "agent_context"
                _ctx = (_row or {}).get(_ctx_key, {})
                _dropped.append(
                    (_sid, isinstance(_ctx, dict) and bool(_ctx.get("error"))))
            self._resume_delta = build_resume_delta(_dropped)
            _stale_restored = processed_ids - _dataset_ids
            if _stale_restored:
                # the sample is capped: a diff-scope resume over a shared
                # checkpoint dir (core/enhancer.py's {output_dir}/enhance_
                # checkpoints) can carry ~1800 stale ids — the count rides
                # the message, the units kwarg carries the first 20.
                self._log("info",
                          f"Ignoring {len(_stale_restored)} checkpoint id(s) not in this run's unit set",
                          units=sorted(str(s) for s in _stale_restored)[:20])
                processed_ids = processed_ids & _dataset_ids
            _ckpt_map = self._id_keyed_checkpoint_map(checkpoint_dir)

            # Restore agent_context from checkpoint files into units
            _stale_source = set()
            for unit in units:
                unit_id = unit.get("id")
                if unit_id in processed_ids:
                    cp_file = _ckpt_map.get(unit_id)
                    if cp_file:
                        cp_data = read_json(cp_file)
                        if not self._checkpoint_source_matches(cp_data, unit):
                            # #724: written for another body — not restored
                            _stale_source.add(unit_id)
                            continue
                        unit["agent_context"] = cp_data.get("agent_context", {})
                        if "code" in cp_data:
                            unit["code"] = cp_data["code"]
            processed_ids -= _stale_source
            self._source_stale = len(_stale_source)
            if _stale_source:
                self._log("info",
                          f"{len(_stale_source)} checkpoint(s) not restored: the unit's source "
                          "changed since the checkpoint was written (re-enhanced)",
                          units=sorted(str(u) for u in _stale_source)[:20])

            if processed_ids:
                self._log("info", f"Restored {len(processed_ids)} already-processed units from checkpoints", units=len(processed_ids))
                if restored_callback:
                    restored_callback(len(processed_ids))

        # Initialize summary tracking for _summary.json
        # Counts are updated in the main thread (as_completed loop) — no lock needed.
        _summary_cp = None
        # #293: restored INCOMPLETE units (agent degenerate exit) are restored
        # work but not completions — seed the third bucket, not completed.
        _restored_incomplete = sum(
            1 for u in units
            if u.get("id") in processed_ids
            and (u.get("agent_context", {}) or {}).get("security_classification")
                == INCOMPLETE_CLASSIFICATION)
        _summary_completed = len(processed_ids) - _restored_incomplete
        _summary_incomplete = _restored_incomplete
        _summary_errors = 0
        _summary_error_breakdown = {}
        # #748: the dataset units the resume seed counted as errors, with the
        # error TYPE each carried. The seed keys on units whose checkpoint is
        # errored; those units are re-attempted by this run's main loop, so
        # _update_summary must RETIRE the seed when one lands non-error (the
        # corpus's `errors: 528` with zero errored checkpoints on disk) —
        # and it retires the BREAKDOWN type too: the retry round decrements
        # errors only because it cannot know which type it re-covers; the
        # seed knows. The dict is also what keeps a re-errored seed from
        # double-counting: one unit, one error.
        _seeded_error_types: dict[str, str] = {}
        _summary_input_tokens = 0
        _summary_output_tokens = 0
        _summary_cost_usd = 0.0
        _summary_unpriced: set[str] = set()
        # #626/PR#661 hunt F4: the cache kind's own set. Every fold below
        # that touches ``_summary_unpriced`` has a cache twin — the enhance
        # phase has FIVE spend sources (checkpoint, agent_metadata, the
        # error path's agent_state, the retry's state, the discarded-attempt
        # prior map) and the kind had to be taught to all five or it died on
        # whichever path a given run took.
        _summary_unpriced_cache: set[str] = set()
        # #609: prior-attempt spend per unit, keyed by unit id. Written on
        # the MAIN THREAD ONLY, at exactly two discard points (the retry
        # wipe below, and the errored-checkpoint seed in the resume loop)
        # — workers read it inside _save_unit_checkpoint but never write
        # it. This invariant is load-bearing: a future in-flight-retry
        # refactor must keep the writes off the worker threads.
        _prior_spend: dict[str, dict] = {}
        _mode_requeued = 0   # #724: rows completed by the other mode, re-paid here

        def _usage_dict() -> dict:
            """#609: one usage-dict builder for every write_summary site —
            the verifier's phase-scoped shape (finding_verifier.py): the
            #216 marker comes from THIS stage's unpriced set only, never
            unioned with the global tracker (enhance runs same-process
            after other phases; a union would import their markers).
            #609 review (deep-refute): the #605 accounting-error counter
            folds HERE too — the sibling builders (llm_reachability.py:560,
            dynamic_tester:321) carry it; without it, an inner-guard firing
            (the agent's record attempt failed) leaves THIS stage's summary
            complete-looking while the step report carries the marker —
            run-cumulative, the accepted step_report.py:147-163 trade."""
            usage = {"input_tokens": _summary_input_tokens,
                     "output_tokens": _summary_output_tokens,
                     "cost_usd": round(_summary_cost_usd, 6)}
            # #626/PR#661 hunt F4: both kinds, one rule
            # (utilities.llm_client.incomplete_markers), present-only.
            # #699: the counter's pairing (the #644 shape this writer alone
            # shipped by hand) moves INTO the builder — one rule for all
            # five _summary.json writers now.
            from utilities.llm_client import _accounting_error_count
            usage.update(incomplete_markers(_summary_unpriced,
                                            _summary_unpriced_cache,
                                            _accounting_error_count()))
            return usage

        if checkpoint_dir:
            SC = _get_step_checkpoint()
            _summary_cp = SC.__new__(SC)
            _summary_cp.step_name = "enhance"
            _summary_cp.dir = checkpoint_dir

            # Count errors and sum usage from already-loaded checkpoints
            _ckpt_map = self._id_keyed_checkpoint_map(checkpoint_dir)
            for unit in units:
                # #609: the checkpoint map keys on the SAVED id (the save
                # stamps unit.get("id", "unknown")) — the seed reads with
                # the SAME default, so the wipe/save/prior keys agree (the
                # "" default diverged: an id-less unit's saved "unknown"
                # key would never match here).
                uid = unit.get("id", "unknown")
                cp_file = _ckpt_map.get(uid)
                if not cp_file:
                    continue
                try:
                    cp_data = read_json(cp_file)
                    # Sum usage from all existing checkpoints (completed + errored)
                    cp_usage = cp_data.get("usage", {})
                    # #727 (r4-F2): a usage block that is not an object (a
                    # list, null, a bare string) is no usage block — the row
                    # is still read for its error below, nothing is summed
                    if not isinstance(cp_usage, dict):
                        cp_usage = {}
                    # #727 (r3-F1/r9-F1): the shared readers — a hostile prior
                    # value never aborts the resume nor poisons the totals
                    _n_in = usage_tokens(cp_usage.get("input_tokens"))
                    _n_out = usage_tokens(cp_usage.get("output_tokens"))
                    _n_cost = usage_cost(cp_usage.get("cost_usd"))
                    _summary_input_tokens += _n_in
                    _summary_output_tokens += _n_out
                    _summary_cost_usd += _n_cost
                    # #216 + #626: restore BOTH incomplete-cost kinds.
                    _cp_u, _cp_c = unpriced_kinds_from(cp_usage)
                    _summary_unpriced.update(_cp_u)
                    _summary_unpriced_cache.update(_cp_c)
                    # #724 / r3-F1: EVERY re-paid row (errored, stale-source,
                    # or completed by the other mode) is overwritten by this
                    # run — its prior spend is the base of the rewritten row.
                    if uid not in processed_ids:
                        # MERGE #724+#727: the #727 readers, not the raw row —
                        # this seed covers the NON-errored re-paid rows (the
                        # errored branch below re-seeds with the same values),
                        # so a hostile persisted number must read as zero here
                        # or it reaches _save_unit_checkpoint's arithmetic.
                        _prior_spend[uid] = {
                            "input_tokens": _n_in,
                            "output_tokens": _n_out,
                            "cost_usd": _n_cost,
                            "unpriced_models": list(_cp_u),
                            "unpriced_cache_models": list(_cp_c),
                        }
                        if cp_data.get("context_key", "agent_context") != "agent_context":
                            _mode_requeued += 1
                    # Count errors for non-completed units
                    # #727 (r1-F1): the error key lives under the row's OWN
                    # context key — both modes share this dir, and a
                    # single-shot ERRORED row re-attempted by an agentic
                    # resume must be seeded like any other (its spend is
                    # mode-agnostic); the #802 r1-F2 drop-map rule.
                    _row_key = cp_data.get("context_key", "agent_context")
                    if not isinstance(_row_key, str):
                        _row_key = "agent_context"   # a hostile key never aborts the seed
                    _row_ctx = cp_data.get(_row_key, {})
                    if uid not in processed_ids and isinstance(_row_ctx, dict) and _row_ctx.get("error"):
                        _summary_errors += 1
                        err = _row_ctx["error"]
                        err_type = err.get("type", "unknown") if isinstance(err, dict) else "unknown"
                        # #748: remember WHICH dataset units the seed counted
                        # and the error TYPE each carried — the main loop
                        # re-attempts them and _update_summary retires the
                        # seed (errors AND the type) on a non-error landing,
                        # or refuses a second count on a re-error (one unit,
                        # one error).
                        _seeded_error_types[uid] = err_type
                        _summary_error_breakdown[err_type] = _summary_error_breakdown.get(err_type, 0) + 1
                        # #609: an errored unit is re-attempted by this run
                        # and its checkpoint OVERWRITTEN — seed the run-1
                        # attempt spend as the base so it is not orphaned
                        # (a run-3 resume would otherwise lose it).
                        _prior_spend[uid] = {
                            "input_tokens": _n_in,
                            "output_tokens": _n_out,
                            "cost_usd": _n_cost,
                            "unpriced_models": list(_cp_u),
                            "unpriced_cache_models": list(_cp_c),
                        }
                except (json.JSONDecodeError, OSError):
                    pass

            if _mode_requeued:
                self._log("info",
                          f"{_mode_requeued} unit(s) left by the other mode are re-enhanced "
                          "in agentic mode (completion is mode-keyed)", units=_mode_requeued)
            _summary_cp.write_summary(total, _summary_completed, _summary_errors,
                                      _summary_error_breakdown, phase="in_progress",
                                      incomplete=_summary_incomplete,
                                      usage=_usage_dict(),
                                      resume_delta=self._resume_delta,
                                      source_changed=getattr(self, "_source_stale", 0))

            # Inject prior usage into tracker so step_report captures the total
            # F661-3: the ONE spend predicate — the cost disjunct is what
            # keeps cache-only restored spend (0 tokens, real dollars) from
            # being orphaned while _usage_dict() reports it in full.
            if turn_has_spend(input_tokens=_summary_input_tokens,
                              output_tokens=_summary_output_tokens,
                              cost_usd=_summary_cost_usd,
                              unpriced=_summary_unpriced,
                              unpriced_cache=_summary_unpriced_cache):
                self.tracker.add_prior_usage(
                    _summary_input_tokens, _summary_output_tokens, _summary_cost_usd,
                    unpriced_models=sorted(_summary_unpriced) or None,
                    unpriced_cache_models=sorted(_summary_unpriced_cache) or None)
                # #281: refresh the caller's phase baseline AFTER the
                # injection so its "Enhance" delta excludes restored usage.
                if phase_baseline is not None:
                    from core import tracking as _tracking
                    phase_baseline["usage"] = _tracking.get_usage()

        remaining = total - len(processed_ids)
        self._log("info", f"Enhancing {remaining} units with agentic analysis ({len(processed_ids)} already done)", units=remaining)
        self._log("info", "Mode: Iterative tool use (traces call paths)")
        self._log("info", f"Provider: {self.binding.provider_name}, Model: {self.binding.model}")
        mode = "sequential" if workers <= 1 else f"parallel ({workers} workers)"
        self._log("info", f"Workers: {mode}")
        if checkpoint_dir:
            self._log("info", f"Checkpoint dir: {checkpoint_dir}")

        # Load repository index
        self._log("info", f"Loading repository index from {analyzer_output_path}")
        index = load_index_from_file(analyzer_output_path, repo_path)
        stats = index.get_statistics()
        self._log("info", f"Indexed {stats['total_functions']} functions from {stats['total_files']} files")

        # The enhance phase's adapter is held on self.binding and is
        # shared across workers; adapters are stateless dispatchers and
        # the underlying SDK clients are thread-safe, so sharing is
        # correct. (Previously this code spun up a fresh anthropic SDK
        # per worker and exhausted FDs on large repos — the adapter
        # layer makes that footgun structural rather than informal.)

        # Filter to unprocessed units
        units_to_process = [(i, unit) for i, unit in enumerate(units) if unit.get("id") not in processed_ids]

        def _enhance_one(unit):
            """Enhance a single unit. Mutates unit in-place, returns metadata."""
            unit_id = unit.get("id")
            unit_start = time.monotonic()
            classification = "neutral"
            try:
                enhance_unit_with_agent(unit, index, self.binding, self.tracker, verbose)

                agent_ctx = unit.get("agent_context", {})
                classification = agent_ctx.get("security_classification", "neutral")

            except Exception as e:
                classification = "error"
                error_info = _build_error_info(e)
                self._log("error", f"Error processing unit",
                          unit_id=unit_id,
                          error=error_info.get("message", str(e)),
                          error_type=error_info.get("type", "unknown"))
                # #614: a POST-RESULT assembly failure (agent.py's preserve
                # path marks assembly_error inside the completed context)
                # must NOT destroy the paid classification — a bare error
                # dict replaced it (the 12-raise-class data loss). NOTE the
                # reachability: agent.py's assembly catch does NOT
                # re-raise, so this branch is defense-in-depth for a
                # FUTURE raise-after-store (a print failure in the catch,
                # or a regression that re-raises) — today the preservation
                # itself is delivered by agent.py's marker alone. When it
                # does fire, the classification must be re-read from the
                # PRESERVED context (the summary/stats keying depends on
                # it — a stale "error" classification against a completed
                # context breaks the identity).
                _preserved = unit.get("agent_context") or {}
                if _preserved.get("assembly_error"):
                    unit["agent_context"] = _preserved
                    classification = _preserved.get(
                        "security_classification", classification)
                else:
                    unit["agent_context"] = {
                        "error": error_info,
                        # An errored unit has NO verdict. Tagging it "neutral" made the
                        # exploitable-filter / CSV read the failure as a genuine benign
                        # result (same masquerade as the agent-degenerate exit); "error"
                        # is a non-verdict marker the filter never keeps and the CSV
                        # shows honestly.
                        "security_classification": "error",
                        "confidence": 0.0
                    }

            unit_elapsed = time.monotonic() - unit_start
            worker = threading.current_thread().name

            # Save per-unit checkpoint (no lock — each file is unique)
            if checkpoint_dir:
                self._save_unit_checkpoint(unit, checkpoint_dir,
                                           prior_spend=_prior_spend)

            return unit_id or "?", classification, unit_elapsed, worker

        def _retire_seeded_error(uid: str) -> None:
            """#748: retire a seeded error EXACTLY — errors and the breakdown
            type the seed recorded for this unit. The retry round cannot
            know which type it re-covers, so its own decrement (unchanged
            here) leaves the breakdown stale for a unit it recovers — a
            pre-existing divergence this closure does not touch; the seed
            KNOWS, so it retires both, and a zeroed count drops the key."""
            nonlocal _summary_errors, _summary_error_breakdown
            _summary_errors = max(0, _summary_errors - 1)
            _t = _seeded_error_types.pop(uid, None)
            if _t is None:
                return
            _n = max(0, _summary_error_breakdown.get(_t, 0) - 1)
            if _n:
                _summary_error_breakdown[_t] = _n
            else:
                _summary_error_breakdown.pop(_t, None)

        def _update_summary(classification, unit):
            """Update summary counters after a unit completes. Called from main thread."""
            nonlocal _summary_completed, _summary_incomplete, _summary_errors
            nonlocal _summary_error_breakdown
            nonlocal _summary_input_tokens, _summary_output_tokens, _summary_cost_usd
            uid = unit.get("id", "unknown")
            if classification == "error":
                err = unit.get("agent_context", {}).get("error", {})
                if uid in _seeded_error_types:
                    # #748: the resume seed already counted this unit's error
                    # (the checkpoint it restored WAS the error) — one unit,
                    # one error, and the breakdown keeps the SEEDED type (the
                    # unit is still one error; a re-errored landing does not
                    # re-count or re-type it — the retry round's contract).
                    # Fold the new attempt's spend only.
                    _seeded_error_types.pop(uid, None)
                else:
                    _summary_errors += 1
                    err_type = err.get("type", "unknown") if isinstance(err, dict) else "unknown"
                    _summary_error_breakdown[err_type] = _summary_error_breakdown.get(err_type, 0) + 1
                # #609: fold the failed attempt's spend — the error path's
                # agent_state (attached by agent.py alongside its record_call)
                # is the ONLY place it exists: agent_metadata is absent on
                # error. Tolerant of stubbed/legacy errors without state
                # (the isinstance + `or {}` guards mirror :735/:850), and
                # int()/float()-coerced so a malformed legacy payload cannot
                # TypeError in this main-thread fold.
                state = ((err.get("agent_state") or {})
                         if isinstance(err, dict) else {})
                _summary_input_tokens += int(state.get("input_tokens", 0) or 0)
                _summary_output_tokens += int(state.get("output_tokens", 0) or 0)
                _summary_cost_usd += float(state.get("cost_usd", 0.0) or 0.0)
                _st_u, _st_c = unpriced_kinds_from(state)
                _summary_unpriced.update(_st_u)
                _summary_unpriced_cache.update(_st_c)
            elif classification == INCOMPLETE_CLASSIFICATION:
                # #293: the agent's degenerate exit (no completed finish call)
                # is the third state — not a completion, not an error.
                if uid in _seeded_error_types:
                    # #748: retire the seed — the unit landed incomplete, not
                    # errored (the retry round's flip, mirrored for the main
                    # loop's landing).
                    _retire_seeded_error(uid)
                _summary_incomplete += 1
            else:
                if uid in _seeded_error_types:
                    # #748: retire the seed — the re-attempted unit landed a
                    # verdict; the errored checkpoint it restored is gone.
                    _retire_seeded_error(uid)
                _summary_completed += 1
            # Accumulate per-unit usage
            meta = unit.get("agent_context", {}).get("agent_metadata", {})
            _summary_input_tokens += meta.get("input_tokens", 0)
            _summary_output_tokens += meta.get("output_tokens", 0)
            _summary_cost_usd += meta.get("cost_usd", 0.0)
            _mu, _mc = unpriced_kinds_from(meta)
            _summary_unpriced.update(_mu)
            _summary_unpriced_cache.update(_mc)
            # #609 hunt r2: folds run unconditionally; only the WRITE is
            # checkpoint-gated — the no-checkpoint-dir path accumulates
            # the same totals as the checkpointed one (nothing reads them
            # without a checkpoint dir today, but the symmetry is the
            # invariant, matching the retry loop's fold-always shape).
            if _summary_cp is not None:
                _summary_cp.write_summary(total, _summary_completed, _summary_errors,
                                          _summary_error_breakdown, phase="in_progress",
                                          usage=_usage_dict(), incomplete=_summary_incomplete,
                                          resume_delta=self._resume_delta,
                                      source_changed=getattr(self, "_source_stale", 0))

        if workers <= 1:
            # Sequential mode
            try:
                for _, unit in units_to_process:
                    uid, classification, elapsed, _worker = _enhance_one(unit)
                    _update_summary(classification, unit)
                    if progress_callback:
                        progress_callback(uid, classification, elapsed)
            except KeyboardInterrupt:
                self._log("warning", "Interrupted — progress saved to checkpoints")
                # #417: stop swallowing the interrupt. The per-unit checkpoints
                # are already on disk and logged; returning the dataset let the
                # pipeline continue (analyze → verify → report) and the Go layer
                # never saw an interrupt (empty-stdout short-circuit never
                # fires → no exit 130) — the analyze stage's #313 fix, mirrored.
                raise
        else:
            # Parallel mode
            executor = ThreadPoolExecutor(max_workers=workers)
            futures = {executor.submit(_enhance_one, unit): unit for _, unit in units_to_process}
            try:
                for future in as_completed(futures):
                    unit = futures[future]
                    uid, classification, elapsed, worker = future.result()
                    _update_summary(classification, unit)
                    if progress_callback:
                        progress_callback(uid, f"{classification}  [{worker}]", elapsed)
            except KeyboardInterrupt:
                self._log("warning", "Interrupted — cancelling pending work...")
                executor.shutdown(wait=False, cancel_futures=True)
                self._log("info", "Progress saved to checkpoints")
                # #417: same contract as the sequential path — after cancelling
                # pending work and logging the checkpoint state, RE-RAISE so
                # the interrupt reaches the caller (never complete the scan).
                raise
            executor.shutdown(wait=False)

        # Auto-retry failed units with transient errors (rate limit, connection,
        # timeout, 5xx). This is a BOUNDED MULTI-ROUND loop: a unit that fails
        # again with a still-transient error gets re-attempted on the next round
        # (up to MAX_RETRY_ROUNDS). The previous single-pass version abandoned a
        # unit after one retry even if its error was still transient
        # Rounds stop early once no retryable
        # units remain or no progress is made.
        for _retry_round in range(MAX_RETRY_ROUNDS):
            retryable_units = [
                (i, unit) for i, unit in enumerate(units)
                if is_retryable_error(unit.get("agent_context", {}).get("error"))
            ]
            if not retryable_units:
                break

            rate_limiter = get_rate_limiter()
            backoff = rate_limiter.time_until_ready()
            if backoff > 0:
                self._log("info",
                    f"Retry round {_retry_round + 1}/{MAX_RETRY_ROUNDS}: "
                    f"{len(retryable_units)} failed units "
                    f"(waiting {backoff:.0f}s for rate limit to clear)...")
                rate_limiter.wait_if_needed()
            else:
                self._log("info",
                    f"Retry round {_retry_round + 1}/{MAX_RETRY_ROUNDS}: "
                    f"{len(retryable_units)} failed units (transient errors)...")

            round_recovered = 0
            # Retry sequentially to avoid re-triggering rate limit
            for i, unit in retryable_units:
                # #609: before the wipe discards the error context, move the
                # about-to-be-wiped attempt's spend into the prior map — the
                # re-attempt's checkpoint must carry the CUMULATIVE per-unit
                # total (its error event already folded it into the running
                # summary; this is the checkpoint's copy). Tolerant of
                # stubbed/legacy errors without state, and all-zero moves are
                # skipped (nothing to preserve).
                _wiped_err = unit.get("agent_context", {}).get("error")
                _wiped_state = ((_wiped_err.get("agent_state") or {})
                                if isinstance(_wiped_err, dict) else {})
                _wiped_u, _wiped_c = unpriced_kinds_from(_wiped_state)
                # F661-3: the ONE spend predicate. The kinds are passed
                # explicitly so the gate and the accumulate below agree on the
                # same merged sets.
                if turn_has_spend(_wiped_state, unpriced=_wiped_u,
                                  unpriced_cache=_wiped_c):
                    # key: the SAME expression the save reads (get("id",
                    # "unknown") - #609 hunt: an id-less unit's moved spend
                    # was silently dropped when the keys diverged).
                    _prev = _prior_spend.setdefault(unit.get("id", "unknown"), {
                        "input_tokens": 0, "output_tokens": 0,
                        "cost_usd": 0.0, "unpriced_models": [],
                        "unpriced_cache_models": []})
                    _prev["input_tokens"] += int(
                        _wiped_state.get("input_tokens", 0) or 0)
                    _prev["output_tokens"] += int(
                        _wiped_state.get("output_tokens", 0) or 0)
                    _prev["cost_usd"] += float(
                        _wiped_state.get("cost_usd", 0.0) or 0.0)
                    _prev["unpriced_models"] = sorted(
                        set(_prev["unpriced_models"]) | set(_wiped_u))
                    _prev["unpriced_cache_models"] = sorted(
                        set(_prev.get("unpriced_cache_models") or [])
                        | set(_wiped_c))
                # Clear previous error
                unit["agent_context"] = {}
                uid, classification, elapsed, _ = _enhance_one(unit)

                # Update summary: retry produced an outcome → flip the error
                # to completed OR incomplete (#293: a retried unit can land
                # on the agent's degenerate exit, which is not a completion)
                if classification == INCOMPLETE_CLASSIFICATION:
                    round_recovered += 1
                    _summary_errors = max(0, _summary_errors - 1)
                    _summary_incomplete += 1
                elif classification != "error":
                    round_recovered += 1
                    _summary_errors = max(0, _summary_errors - 1)
                    _summary_completed += 1
                    # Decrement the old error type count (best effort)
                    # The error was already counted in _update_summary during initial pass
                # #609: a retry that lands on "error" again folds the NEW
                # attempt's state (the prior attempt folded at its own error
                # event). Counters stay as the initial pass left them: a
                # re-errored retry does NOT re-increment errors and the
                # breakdown keeps the ORIGINAL type — stale by design (the
                # unit is still one error; the usage fold below is the only
                # thing that moves).
                if classification == "error":
                    _re_err = unit.get("agent_context", {}).get("error")
                    _re_state = ((_re_err.get("agent_state") or {})
                                 if isinstance(_re_err, dict) else {})
                    _summary_input_tokens += int(
                        _re_state.get("input_tokens", 0) or 0)
                    _summary_output_tokens += int(
                        _re_state.get("output_tokens", 0) or 0)
                    _summary_cost_usd += float(
                        _re_state.get("cost_usd", 0.0) or 0.0)
                    _re_u, _re_c = unpriced_kinds_from(_re_state)
                    _summary_unpriced.update(_re_u)
                    _summary_unpriced_cache.update(_re_c)
                # Accumulate retry usage
                meta = unit.get("agent_context", {}).get("agent_metadata", {})
                _summary_input_tokens += meta.get("input_tokens", 0)
                _summary_output_tokens += meta.get("output_tokens", 0)
                _summary_cost_usd += meta.get("cost_usd", 0.0)
                # #609: the retry's unpriced ids reach the tracker via its
                # record_call; the summary marker must follow (the same
                # fold _update_summary does for the initial pass) — #626:
                # both kinds.
                _rm_u, _rm_c = unpriced_kinds_from(meta)
                _summary_unpriced.update(_rm_u)
                _summary_unpriced_cache.update(_rm_c)
                # Folds run BEFORE the _summary_cp guard (fold-always,
                # guard-the-write — the no-checkpoint-dir path accumulates
                # the same totals as the checkpointed one).
                if _summary_cp is not None:
                    _summary_cp.write_summary(total, _summary_completed, _summary_errors,
                                              _summary_error_breakdown, phase="in_progress",
                                              incomplete=_summary_incomplete,
                                              usage=_usage_dict(),
                                              resume_delta=self._resume_delta,
                                      source_changed=getattr(self, "_source_stale", 0))

                # Save checkpoint (overwrite error with result)
                if checkpoint_dir:
                    self._save_unit_checkpoint(unit, checkpoint_dir,
                                               prior_spend=_prior_spend)

                if progress_callback:
                    progress_callback(uid, f"{classification} (retry)", elapsed)

            # No unit recovered this round → further rounds would just repeat the
            # same persistent failures. Stop to avoid burning quota.
            if round_recovered == 0:
                break

        # Write final summary with phase="done"
        if _summary_cp is not None:
            _summary_cp.write_summary(total, _summary_completed, _summary_errors,
                                      _summary_error_breakdown, phase="done",
                                      incomplete=_summary_incomplete,
                                      usage=_usage_dict(),
                                      resume_delta=self._resume_delta,
                                      source_changed=getattr(self, "_source_stale", 0))

        # Compute stats from all units (including previously checkpointed ones)
        agentic_stats = self._compute_agentic_stats(units)

        # Get token usage stats
        token_stats = self.tracker.get_totals()

        # Update dataset metadata
        dataset["metadata"] = dataset.get("metadata", {})
        dataset["metadata"]["agentic_enhanced"] = True
        dataset["metadata"]["enhancement_mode"] = "agentic"
        dataset["metadata"]["agentic_stats"] = agentic_stats
        dataset["metadata"]["token_usage"] = token_stats

        avg_iterations = agentic_stats['total_iterations'] / max(1, agentic_stats['units_processed'])
        self._log("info", "Agentic enhancement complete",
                  units=agentic_stats['units_processed'],
                  functions_added=agentic_stats['functions_added'],
                  iterations=agentic_stats['total_iterations'],
                  details={
                      "units_with_context": agentic_stats['units_with_context'],
                      "avg_iterations_per_unit": round(avg_iterations, 1),
                      "security_controls": agentic_stats['security_controls_found'],
                      "exploitable": agentic_stats['exploitable_found'],
                      "vulnerable_internal": agentic_stats['vulnerable_found'],
                      "neutral": agentic_stats['neutral_found'],
                      "incomplete": agentic_stats['incomplete_found'],
                      "errors": agentic_stats['errors']
                  })
        # #786: the marker renders on the phase line — an unpriced model's
        # under-count never reads as a complete figure.
        from core.tracking import cost_marker
        self._log("info", "Token usage",
                  input_tokens=token_stats['total_input_tokens'],
                  output_tokens=token_stats['total_output_tokens'],
                  total_tokens=token_stats['total_tokens'],
                  cost=f"${token_stats['total_cost_usd']:.4f}"
                       f"{cost_marker(token_stats)}")

        return dataset

    @staticmethod
    def _id_keyed_checkpoint_map(checkpoint_dir: str) -> dict:
        """#317: {unit_id: checkpoint path} keyed by the id INSIDE each file
        (one listdir+read pass) — restoration must not compute filenames:
        a computed lookup strands old-scheme files (detected complete,
        restore no-ops -> empty contexts -> fewer findings) and restores
        the WRONG unit's data when the computed name is taken by a
        case-only sibling."""
        from core.checkpoint import id_keyed_checkpoint_map
        return id_keyed_checkpoint_map(checkpoint_dir)

    def _save_unit_checkpoint(self, unit: dict, checkpoint_dir: str,
                              context_key: str = "agent_context",
                              prior_spend: dict | None = None,
                              source_sha: str | None = None):
        """Save a single unit's result to its own checkpoint file.

        ``context_key`` selects which enhancement context to persist:
        ``agent_context`` for agentic mode, ``llm_context`` for single-shot.
        The key is recorded so resume knows where to restore.

        #609: ``prior_spend`` maps unit_id -> discarded-attempt spend (the
        retry-wipe moves + the resume seed). The usage block is the unit's
        CUMULATIVE spend across attempts and runs — metadata alone for a
        first-pass success, metadata + this unit's error-state attempt spend
        (read from the CURRENT context at save time: this runs inside the
        worker, before any main-thread fold) + prior discarded attempts for
        an errored/retried unit. The resume reader sums these blocks as the
        stage's restored usage, so a re-attempted unit's overwrite must
        carry the prior attempts or a later resume orphans them.
        """
        unit_id = unit.get("id", "unknown")
        ctx = unit.get(context_key, {})
        cp_data = {
            "id": unit_id,
            "context_key": context_key,
            context_key: ctx,
        }
        # Include code if it was modified by the agent
        if "code" in unit:
            cp_data["code"] = unit["code"]
        # #724: the content term — the unit's source body as THIS run
        # received it (before the agent assembled anything into it), so a
        # later resume can refuse the checkpoint when the body has changed.
        if source_sha is _NO_SOURCE_TERM:
            _source_sha = None
        else:
            _source_sha = source_sha or getattr(self, "_source_sha_by_id", {}).get(unit_id)
        if _source_sha:
            cp_data["source_sha256"] = _source_sha
        # Include per-unit usage: #609 merges the three spend sources —
        # metadata (a completed attempt), the error state (a failed
        # attempt), and the prior map (discarded/reseeded attempts).
        # int()/float() coercion mirrors the folds (a malformed legacy
        # payload must not TypeError inside the worker).
        meta = ctx.get("agent_metadata", {}) if isinstance(ctx, dict) else {}
        err = ctx.get("error") if isinstance(ctx, dict) else None
        state = ((err.get("agent_state") or {})
                 if isinstance(err, dict) else {})
        prior = (prior_spend or {}).get(unit_id, {})
        # #727: the single-shot producer's own per-call record
        # (``llm_context["usage"]``) — the fourth source, read only for the
        # single-shot key (the agentic context never carries it). Before
        # this the block summed the three agentic-shaped sources over a
        # context that has none of them, so a single-shot row persisted no
        # usage at all and a resume found nothing to fold.
        _single = (ctx.get("usage") if context_key == "llm_context" and isinstance(ctx, dict) else None)
        _single = _single if isinstance(_single, dict) else {}
        usage_in = (int(meta.get("input_tokens", 0) or 0)
                    + int(state.get("input_tokens", 0) or 0)
                    + int(prior.get("input_tokens", 0) or 0)
                    + int(_single.get("input_tokens", 0) or 0))
        usage_out = (int(meta.get("output_tokens", 0) or 0)
                     + int(state.get("output_tokens", 0) or 0)
                     + int(prior.get("output_tokens", 0) or 0)
                     + int(_single.get("output_tokens", 0) or 0))
        _merged_cost = (float(meta.get("cost_usd", 0.0) or 0.0)
                      + float(state.get("cost_usd", 0.0) or 0.0)
                      + float(prior.get("cost_usd", 0.0) or 0.0)
                      + float(_single.get("cost_usd", 0.0) or 0.0))
        _m_u, _m_c = unpriced_kinds_from(meta)
        _s_u, _s_c = unpriced_kinds_from(state)
        _p_u, _p_c = unpriced_kinds_from(prior)
        _n_u, _n_c = unpriced_kinds_from(_single)
        usage_unpriced = sorted(set(_m_u) | set(_s_u) | set(_p_u) | set(_n_u))
        # #626/PR#661 hunt F4: the cache kind merges across the SAME three
        # sources. Dropping it here made the resume reader — which forwards
        # the ids into the tracker — see nothing on a real enhance resume,
        # exactly as #598 described for the #216 kind.
        usage_unpriced_cache = sorted(set(_m_c) | set(_s_c) | set(_p_c) | set(_n_c))
        # #598 review: the unpriced term — a zero-token call whose only
        # trace is the unpriced id must still write the usage block, or
        # a resume loses the marker (#609 extends the gate to all three
        # sources).
        # F661-3: the ONE spend predicate, over the SAME three merged
        # sources the block below writes — a cache-only attempt costs real
        # dollars at zero tokens, and the resume reader sums these blocks.
        if turn_has_spend(input_tokens=usage_in, output_tokens=usage_out,
                          cost_usd=_merged_cost, unpriced=usage_unpriced,
                          unpriced_cache=usage_unpriced_cache):
            cp_data["usage"] = {
                "input_tokens": usage_in,
                "output_tokens": usage_out,
                "cost_usd": round(_merged_cost, 6),
                # #598: the per-unit unpriced ids — agent_metadata carries
                # them (the #216 set); dropping them here made the resume
                # reader (which forwards them into the tracker) read
                # nothing on a real enhance resume.
                "unpriced_models": usage_unpriced,
                # #626: the cache kind, present-only so a no-cache unit's
                # checkpoint record is byte-identical to the pre-#626 shape.
                **({"unpriced_cache_models": usage_unpriced_cache}
                   if usage_unpriced_cache else {}),
            }
        # #317: collision-safe AND under the save lock (this runs in a
        # ThreadPoolExecutor worker — the resolve+write pair must be
        # serialized against a case sibling in flight).
        from core.checkpoint import save_checkpoint_under_lock
        save_checkpoint_under_lock(checkpoint_dir, unit_id, cp_data)

    def _load_completed_units(self, checkpoint_dir: str, context_key: str = "agent_context") -> set:
        """Load the set of completed unit IDs from per-unit checkpoint files.

        A unit counts as completed if its persisted context (for the relevant
        ``context_key``) is present and carries no error. Older agentic-only
        checkpoints have no ``context_key`` field and are read as agent_context.
        """
        completed = set()
        if not os.path.isdir(checkpoint_dir):
            return completed
        for filename in os.listdir(checkpoint_dir):
            if not filename.endswith(".json"):
                continue
            filepath = os.path.join(checkpoint_dir, filename)
            try:
                cp_data = read_json(filepath)
                unit_id = cp_data.get("id")
                # #724: completion is MODE-keyed — a checkpoint written by the
                # other mode (agentic <-> single-shot share this dir) does
                # not complete THIS mode's unit; it is enhanced here. Older
                # agentic-only checkpoints carry no context_key and read as
                # agent_context (the documented legacy reading).
                key = cp_data.get("context_key", "agent_context")
                # #727 (C727-02): a key that is not a string is no key — it
                # reads under the CALLER's default, never under the legacy
                # one: the row is this mode's completion (no TypeError on an
                # unhashable key, and the mode gate below cannot re-pay a row
                # purely because its key was corrupt).
                if not isinstance(key, str):
                    key = context_key
                if key != context_key:
                    continue
                ctx = cp_data.get(key, {})
                if unit_id and ctx and not (isinstance(ctx, dict) and ctx.get("error")):
                    completed.add(unit_id)
            except (json.JSONDecodeError, OSError):
                continue
        return completed

    def _checkpoint_source_matches(self, cp_data: dict, unit: dict) -> bool:
        """#724: a checkpoint restores only the body it was written for.

        True when the checkpoint records no ``source_sha256`` (a pre-#724
        row: unverifiable, restored as before — it stays term-less until
        the unit is re-enhanced, since a restored row is never re-saved);
        otherwise the recorded digest must equal the fresh unit's
        (a fresh unit with nothing hashable is a change, not a match).
        """
        recorded = (cp_data or {}).get("source_sha256")
        if not recorded:
            return True
        current = getattr(self, "_source_sha_by_id", {}).get(unit.get("id"))
        if current is None:
            # r1-F3: the row was written for a body; a fresh unit with
            # nothing hashable is a change (a vanished body), not a match
            return False
        return recorded == current

    def _migrate_legacy_checkpoint(self, checkpoint_path: str, checkpoint_dir: str, units: list):
        """Migrate a legacy single-file checkpoint to per-unit checkpoint files."""
        try:
            checkpoint_data = read_json(checkpoint_path)
            from core.checkpoint import unit_source_sha
            # r4-N2: write-once — a record whose id already has a per-unit
            # row is not re-migrated (otherwise every resume would overwrite
            # the row this run's content term re-keyed, re-paying the unit
            # each time while the legacy file stays in place)
            _have = self._id_keyed_checkpoint_map(checkpoint_dir)
            for cp_unit in checkpoint_data.get("units", []):
                if cp_unit.get("id") in _have:
                    continue
                if cp_unit.get("agent_context") and not cp_unit["agent_context"].get("error"):
                    # #724 / r2-F1: a migrated row is keyed on the body IT
                    # carries (the legacy record's code), never on the fresh
                    # unit's — a later resume then compares bodies honestly
                    _legacy_sha = unit_source_sha(cp_unit)
                    self._save_unit_checkpoint(
                        cp_unit, checkpoint_dir,
                        # r3-F4: a legacy record without code gets NO term
                        # (never the fresh unit's hash) — restored as legacy
                        source_sha=_legacy_sha if _legacy_sha else _NO_SOURCE_TERM)
            self._log("info", f"Migrated legacy checkpoint to per-unit files in {checkpoint_dir}")
        except Exception as e:
            self._log("warning", f"Could not migrate legacy checkpoint: {e}")

    @staticmethod
    def _compute_agentic_stats(units: list) -> dict:
        """Compute agentic stats from all units."""
        stats = {
            "units_processed": 0,
            "units_with_context": 0,
            "total_iterations": 0,
            "functions_added": 0,
            "security_controls_found": 0,
            "exploitable_found": 0,
            "vulnerable_found": 0,
            "neutral_found": 0,
            # Degenerate-exit units (agent never completed a `finish` tool call).
            # Tracked distinctly so an unanalyzed unit is not bucketed as a
            # genuine "neutral" (no-security-relevance) verdict.
            "incomplete_found": 0,
            "errors": 0,
            "error_summary": {},
        }
        for unit in units:
            agent_ctx = unit.get("agent_context")
            if not agent_ctx:
                continue
            if agent_ctx.get("error"):
                stats["errors"] += 1
                # Tally errors by type
                err = agent_ctx["error"]
                if isinstance(err, dict):
                    err_type = err.get("type", "unknown")
                else:
                    # Legacy string errors (from older runs)
                    err_type = "legacy_string"
                stats["error_summary"][err_type] = stats["error_summary"].get(err_type, 0) + 1
                continue
            stats["units_processed"] += 1
            # #614: an assembly_error context is a COMPLETED analysis whose
            # code was not inlined — the include_functions were requested
            # but NOT delivered; counting them as units_with_context /
            # functions_added claims delivery that failed.
            _assembly_failed = bool(agent_ctx.get("assembly_error"))
            if agent_ctx.get("include_functions") and not _assembly_failed:
                # #730 (r2-F3): count what the consumer DELIVERED — the parts
                # the budget kept and the dedup did not skip — not the ids the
                # agent requested (the finish list's and the best-effort set's)
                # C730-04 (same guard as the stamp in agent.py, and as
                # analysis_core's own `isinstance(code_field, dict)` read): a
                # corrupt checkpoint row whose `code` or `primary_origin` is
                # not a dict must not raise here — this runs over EVERY
                # restored row at the end of enhance_dataset_agentic, so one
                # malformed row re-raised on every resume. A non-dict shape
                # carries no stamp, so it takes the request-count fallback.
                _code = unit.get("code")
                _origin = _code.get("primary_origin") if isinstance(_code, dict) else None
                _delivered = _origin.get("functions_inlined") if isinstance(_origin, dict) else None
                _count = (_delivered if isinstance(_delivered, int)
                           else len(agent_ctx["include_functions"]))
                # a unit whose every read was already present received no new
                # context (r3-F1): the delivered count, not the request, says so
                if _count > 0:
                    stats["units_with_context"] += 1
                stats["functions_added"] += _count
            classification = agent_ctx.get("security_classification", "neutral")
            if classification == "security_control":
                stats["security_controls_found"] += 1
            elif classification == "exploitable":
                stats["exploitable_found"] += 1
            elif classification == "vulnerable_internal":
                stats["vulnerable_found"] += 1
            elif classification == INCOMPLETE_CLASSIFICATION:
                stats["incomplete_found"] += 1
            else:
                stats["neutral_found"] += 1
            stats["total_iterations"] += agent_ctx.get("agent_metadata", {}).get("iterations", 0)
        return stats

    def get_token_stats(self) -> dict:
        """
        Get token usage statistics.

        Returns:
            Dict with total_calls, total_input_tokens, total_output_tokens, total_cost_usd
        """
        return self.tracker.get_totals()

    def get_last_call_stats(self) -> dict:
        """
        Get stats from the last LLM call.

        Returns the most recent call recorded against the tracker, or
        an empty dict if no calls have been recorded yet. (The legacy
        ``client.get_last_call()`` API is gone — call sites that want
        per-call diagnostics should walk the tracker's call list.)
        """
        summary = self.tracker.get_summary()
        calls = summary.get("calls") or []
        return calls[-1] if calls else {}

    def _get_default_context(self, error: dict | None = None) -> dict:
        """Return default context when LLM call fails.

        ``error`` carries a structured error dict so the failed context sets an
        ``error`` key — mirroring the agentic path's ``agent_context["error"]``.
        Without it, enhancer.py's ``if ctx.get("error")`` never counts single-shot
        failures and they pass through reported as if successfully enhanced.
        """
        ctx = {
            "missing_dependencies": [],
            "additional_callers": [],
            "data_flow": {
                "inputs": [],
                "outputs": [],
                "tainted_variables": [],
                "security_relevant_flows": []
            },
            "imports": [],
            "reasoning": "LLM analysis failed, using static analysis only",
            "confidence": 0.3,
            # #321 (wave r2): the error path too carries the one shape — an
            # explicit "unknown" (never a verification; the reader surfaces
            # unknown and the errored unit is never selected), so the CSV
            # and the [Enhance] counters see the same vocabulary as the
            # success path.
            "security_classification": "unknown",
        }
        if error is not None:
            ctx["error"] = error
        return ctx

    def _parse_json_response(self, response: str) -> Optional[dict]:
        """Parse JSON response from LLM, with LLM correction fallback."""
        response = response.strip()

        # Remove markdown code blocks if present
        if response.startswith("```json"):
            response = response[7:]
        elif response.startswith("```"):
            response = response[3:]

        if response.endswith("```"):
            response = response[:-3]

        response = response.strip()

        try:
            return json.loads(response)
        except json.JSONDecodeError:
            # #673: the shared depth-0 scanner, not a first-{/last-} slice.
            recovered = extract_json_object(response)
            if recovered is not None:
                return recovered

        # Fallback: use LLM to correct malformed JSON. Pass THIS phase's schema
        # so the corrector recovers enhancer shape (no verdict) instead of
        # rewriting it into the vuln verdict schema and dropping the context.
        if response.strip() and hasattr(self, 'binding') and self.binding:
            try:
                from utilities.json_corrector import JSONCorrector
                corrector = JSONCorrector(self.binding)
                corrected = corrector.attempt_correction(
                    response,
                    schema=_ENHANCE_JSON_SCHEMA,
                    required_keys=["missing_dependencies"],
                )
                if corrected.get("verdict") != "ERROR":
                    corrected["json_corrected"] = True
                    return corrected
            except Exception:
                pass
        return None


def main():
    """CLI interface for context enhancement."""
    parser = argparse.ArgumentParser(
        description="Enhance parser output with LLM-identified context"
    )
    parser.add_argument(
        "input",
        help="Input dataset JSON file from unit_generator.js"
    )
    parser.add_argument(
        "-o", "--output",
        help="Output file path (default: overwrites input)"
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=10,
        help="Progress reporting batch size (default: 10)"
    )
    parser.add_argument(
        "--agentic",
        action="store_true",
        help="Use agentic mode with iterative tool use (more accurate, more expensive)"
    )
    parser.add_argument(
        "--analyzer-output",
        help="Path to analyzer_output.json (required for agentic mode)"
    )
    parser.add_argument(
        "--repo-path",
        help="Repository root path (optional, enables file reading in agentic mode)"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print debug information (agentic mode only)"
    )
    parser.add_argument(
        "--checkpoint",
        help="Path to checkpoint file for save/resume (agentic mode only)"
    )

    args = parser.parse_args()

    # Load input
    input_path = Path(args.input)
    if not input_path.exists():
        logging.error(f"Error: Input file not found: {input_path}")
        return 1

    dataset = read_json(input_path)

    # Build a phase registry from the default llm-config (name=None) and
    # hand the enhancer the enhance-phase binding — mirrors core/enhancer.py.
    # The bare ContextEnhancer() form no longer works (binding required).
    from .llm import (
        build_phase_registry,
        load_config_file,
        probe_registry_or_raise,
        resolve_llm_config,
    )

    cf = load_config_file()
    registry = build_phase_registry(cf, resolve_llm_config(cf, None))
    probe_registry_or_raise(registry)

    # Enhance
    enhancer = ContextEnhancer(binding=registry.get("enhance"))

    if args.agentic:
        # Agentic mode - requires analyzer output
        if not args.analyzer_output:
            logging.error("Error: --analyzer-output is required for agentic mode")
            return 1

        analyzer_path = Path(args.analyzer_output)
        if not analyzer_path.exists():
            logging.error(f"Error: Analyzer output not found: {analyzer_path}")
            return 1

        enhanced = enhancer.enhance_dataset_agentic(
            dataset,
            analyzer_output_path=str(analyzer_path),
            repo_path=args.repo_path,
            batch_size=args.batch_size,
            verbose=args.verbose,
            checkpoint_path=args.checkpoint
        )
    else:
        # Single-shot mode (default)
        enhanced = enhancer.enhance_dataset(dataset, batch_size=args.batch_size)

    # Write output
    output_path = Path(args.output) if args.output else input_path
    write_json(output_path, enhanced)

    logging.info(f"Enhanced dataset written to: {output_path}")
    return 0


if __name__ == "__main__":
    exit(main())
