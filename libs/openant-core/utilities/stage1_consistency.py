"""Stage 1 consistency check for detection results.

This module provides consistency checking after Stage 1 detection to catch
cases where similar code patterns receive inconsistent verdicts.

Key difference from Stage 2 consistency check:
- Groups by function signature pattern ACROSS files (not just within same file)
- Catches cases like OpenAI vs Anthropic httpx clients that have identical
  vulnerability patterns but are in different provider directories
"""

import re
import json
from typing import Optional
from dataclasses import dataclass

from utilities.llm_client import TokenTracker
from utilities.llm import PhaseBinding, simple_text
from core.analysis_core import split_unit_id
from prompts._fence import Untrusted, collapse_inline
from core.verdict_taxonomy import (
    DISCLOSURE_DROPPED, FINDING_VERDICT_ORDER, SEVERITY_FINDING_VERDICTS,
)

# #425: the verdict vocabulary a Stage-1 consistency correction may write —
# DERIVED from the canonical taxonomy (wave r1 fable: a third hand-copied
# set is the drift this module rejected 250 lines earlier, and it already
# disagreed — INSUFFICIENT_CONTEXT is in neither DISCLOSURE_ELIGIBLE nor
# DISCLOSURE_DROPPED). INSUFFICIENT_CONTEXT is deliberately EXCLUDED (wave
# r1, fable+sonnet): the consistency prompt's enum is
# VULNERABLE | SAFE | INCONCLUSIVE — the pass is never asked for it — and
# admitting it whitelisted a no-evidence downgrade AROUND F-KB-1a (it is in
# neither block-set), leaving a split-brain row: verdict moved off
# VULNERABLE by pattern similarity while finding stayed vulnerable — a
# disclosed unit mislabeled in verdict-keyed surfaces. Rejection preserves
# the row unchanged.
_CORRECTABLE_STAGE1_VERDICTS = frozenset(
    v.upper() for v in FINDING_VERDICT_ORDER)

# Uppercase mirror of the canonical disclosure-dropped set (this module compares
# verdicts .upper()'d). Keyed off core.verdict_taxonomy so the guard's block-set
# cannot drift from the partition — the same canonical-reference fix #243 applied to
# the Stage-2 verifier, extended here to the Stage-1 consistency guard (#243 did not
# touch Stage-1, so its guard still blocked only ->{SAFE,PROTECTED}).
_DISCLOSURE_DROPPED_UPPER = frozenset(v.upper() for v in DISCLOSURE_DROPPED)


MAX_TOKENS = 4096


@dataclass
class Stage1ConsistencyResult:
    """Result of a Stage 1 consistency check."""
    pattern_identified: str
    consistent_verdict: str
    findings_updated: list
    explanation: str


def get_stage1_consistency_prompt(findings: list, code_samples: dict) -> str:
    """Generate prompt for Stage 1 consistency check."""
    findings_text = ""
    from prompts._fence import Untrusted, collapse_inline, fence_block
    for i, f in enumerate(findings, 1):
        route_key = f.get("route_key", "unknown")
        code_snippet = code_samples.get(route_key, "")[:800]
        # route_key (scanned file:function) is an inline header label; a newline in
        # it would forge a `### Finding`/instruction line. Collapse control chars so
        # it stays one inert line. reasoning is prior-stage LLM output (untrusted) and
        # was interpolated raw beside the (now-fenced) code — give it its own
        # length-adaptive fence so it can't inject prompt directives. verdict is
        # model-derived (a raw verdict string still passes through analysis_core's
        # normalization, so a newline survives) — collapse it too.
        rk_label = collapse_inline(Untrusted(route_key)) or "unknown"
        verdict_label = collapse_inline(Untrusted(f.get('verdict', 'unknown'))) or "unknown"
        reasoning = str(f.get("reasoning", "N/A"))[:300]
        # #709: the complete blocks from the single home — the untrusted
        # snippet and reasoning are never interpolated raw here
        reasoning_block = fence_block(Untrusted(reasoning))
        code_block = fence_block(Untrusted(code_snippet))
        findings_text += f"""
### Finding {i}: {rk_label}
- Current verdict: {verdict_label}
- Reasoning:
{reasoning_block}
- Code:
{code_block}
"""

    return f"""You are checking Stage 1 detection consistency across similar code patterns.

These functions have similar signatures/purposes but received DIFFERENT verdicts:

{findings_text}

Analyze whether these functions have the SAME vulnerability characteristics.
If they do, they should have the SAME verdict.

Consider:
1. Do they accept the same types of potentially dangerous inputs (URLs, paths, etc.)?
2. Do they perform the same operations with those inputs?
3. Are the security implications identical?

Important: Minor differences like additional parameters, caching decorators, or
different provider names (OpenAI vs Anthropic) do NOT change the fundamental
security characteristics if the core vulnerability pattern is the same.

Respond with JSON:
{{
    "are_equivalent": true | false,
    "pattern_identified": "brief description of the common vulnerability pattern",
    "consistent_verdict": "VULNERABLE" | "SAFE" | "INCONCLUSIVE",
    "explanation": "why these should or should not have the same verdict",
    "findings_to_update": [
        {{
            "route_key": "full route key",
            "original_verdict": "what it was",
            "should_be": "what it should be",
            "reason": "why"
        }}
    ]
}}"""


# a synthesized route id: ``<framework>(<METHOD>:<path>:<start line>:<index>)``
_SYNTHESIZED_ROUTE_ID_RE = re.compile(
    r"^(?P<framework>[A-Za-z_][A-Za-z_0-9]*)\((?P<method>[A-Z]+):(?P<path>.*):(?P<line>\d+):(?P<index>\d+)\)$"
)


def _extract_function_signature_pattern(route_key: str) -> str:
    """
    Extract a normalized function signature pattern from a route key.

    Examples:
    - "libs/partners/openai/.../foo.py:_build_async_httpx_client" -> "*_async_httpx_client"
    - "libs/partners/anthropic/.../bar.py:_get_default_async_httpx_client" -> "*_async_httpx_client"
    - "libs/core/documents/base.py:Blob.as_bytes" -> "*.as_bytes"
    """
    if ":" not in route_key:
        return route_key

    # #925: split on the FIRST colon (the unit_generator's contract, split_unit_id):
    # a JavaScript route id is ``express(GET:/items/:id:3:0)`` - the method, the
    # path, the handler's start line and the callback index joined by colons -
    # and the last-colon split read the file as ``a.js:express(GET:/items/:id:3``
    # and the function as ``0)``, grouping unrelated handlers that shared a
    # last path segment, a start line and an index.
    file_part, func_part = split_unit_id(route_key)
    route = _SYNTHESIZED_ROUTE_ID_RE.match(func_part)
    if route:
        # a path-less registration (``app.use(fn)``: the producer writes the path
        # as "", and a literal ``get('', fn)`` reaches the same shape on any verb)
        # has no route identity to group on - ``express(USE:)`` would name
        # neither a file, a line, an index nor a path and collapse every such
        # middleware in the repository into one group - so it keeps its full id
        if not route.group("path").strip():
            return route_key
        # group a route on its method and path alone - the start line and the
        # callback index are positional, and the file is dropped so the helper's
        # cross-file intent (the same route handled in two places) holds
        # the key reaches the model as a group's identity: the parser-produced
        # pieces pass through the choke point (#923's census) before the f-string
        framework = collapse_inline(Untrusted(route.group("framework")))
        method = collapse_inline(Untrusted(route.group("method")))
        path = collapse_inline(Untrusted(route.group("path")))
        return f"{framework}({method}:{path})"

    # Extract just the filename for grouping similar utilities across providers
    filename = file_part.rsplit("/", 1)[-1] if "/" in file_part else file_part

    # Normalize function names:
    # 1. Class methods like ClassName.method -> *.method
    if "." in func_part:
        _, method = func_part.rsplit(".", 1)
        normalized = f"*.{method}"
    else:
        # 2. Strip common prefixes iteratively to get the "core purpose"
        # e.g., "_get_default_async_httpx_client" -> "async_httpx_client"
        # e.g., "_build_async_httpx_client" -> "async_httpx_client"
        normalized = func_part

        # Remove leading underscores
        normalized = normalized.lstrip("_")

        # Iteratively strip common action/modifier prefixes
        # NOTE: Don't strip async_/sync_ as they're meaningful for grouping
        prefixes_to_strip = [
            "build_", "get_", "create_", "make_", "init_", "setup_",
            "default_", "cached_", "new_"
        ]

        changed = True
        while changed:
            changed = False
            for prefix in prefixes_to_strip:
                if normalized.startswith(prefix):
                    normalized = normalized[len(prefix):]
                    changed = True
                    break

        normalized = f"*_{normalized}"

    # Include filename in pattern to avoid grouping unrelated functions
    # e.g., "_client_utils.py:*_async_httpx_client"
    return f"{filename}:{normalized}"


def _group_by_signature_pattern(results: list) -> dict:
    """
    Group results by function signature pattern across all files.

    This catches similar functions in different provider libraries.
    """
    groups = {}

    for result in results:
        # `or ""` also coerces a present-but-None route_key (not just a
        # missing key) so None never reaches the str ops in the pattern helper.
        route_key = result.get("route_key") or ""
        pattern = _extract_function_signature_pattern(route_key)

        if pattern not in groups:
            groups[pattern] = []
        groups[pattern].append(result)

    return groups


def _group_verdicts(group: list) -> set:
    """The #680 testable grouping: the signature group's verdict set with
    the equivalence classes applied (VULNERABLE=BYPASSABLE, SAFE=PROTECTED,
    and — the #680 fix — the legacy INSUFFICIENT_CONTEXT folded to its
    canonical INCONCLUSIVE synonym, the #655 miss)."""
    verdicts = set()
    for r in group:
        # Type-guard: verdict may be present-but-non-string (None before a
        # verdict is assigned, or a stray int/list); treat any non-str as "".
        raw_verdict = r.get("verdict")
        v = raw_verdict.upper() if isinstance(raw_verdict, str) else ""
        # #680 + the T1's F1: the fold routes through the taxonomy's ONE
        # home (fold_legacy_finding) — the hand-inlined literal was the
        # drift shape the taxonomy's contract warns against (a NEW legacy
        # spelling would have re-#680'd this sink). The call is verdict-keyed
        # (a pre-existing design): the raw uppercase verdict lowercases to
        # the finding-side key the taxonomy maps.
        from core.verdict_taxonomy import fold_legacy_finding
        v = fold_legacy_finding(v.lower()).upper()
        # Treat VULNERABLE and BYPASSABLE as equivalent for grouping
        if v in ("VULNERABLE", "BYPASSABLE"):
            verdicts.add("VULNERABLE")
        elif v in ("SAFE", "PROTECTED"):
            verdicts.add("SAFE")
        else:
            verdicts.add(v)
    return verdicts


def run_stage1_consistency_check(
    results: list,
    code_by_route: dict,
    binding: PhaseBinding,
    tracker: TokenTracker,
    logger=None
) -> list:
    """
    Run consistency check on Stage 1 detection results.

    Groups findings by function signature pattern and ensures similar
    functions have consistent verdicts.

    Args:
        results: List of Stage 1 detection results
        code_by_route: Dict mapping route_key to code snippet
        tracker: TokenTracker for cost tracking
        logger: Optional logger for output

    Returns:
        Updated results list with consistency corrections applied
    """
    def log(level, msg, **extra):
        if logger:
            getattr(logger, level)(msg, extra=extra)

    # Group by signature pattern
    pattern_groups = _group_by_signature_pattern(results)

    # Find groups with inconsistent verdicts
    inconsistent_groups = []
    for pattern, group in pattern_groups.items():
        if len(group) < 2:
            continue

        # #680: the grouping extracted to the module-level helper (the
        # inline form was untestable without the heavy binding/tracker deps —
        # the #679 inline-reimplementation class)
        verdicts = _group_verdicts(group)

        if len(verdicts) > 1:
            inconsistent_groups.append((pattern, group))

    if not inconsistent_groups:
        log("info", "Stage 1 consistency check: All similar patterns have consistent verdicts",
            step="detect")
        return results

    log("info", f"Stage 1 consistency check: Found {len(inconsistent_groups)} inconsistent pattern(s)",
        step="detect")

    for pattern, group in inconsistent_groups:
        verdicts = [r.get("verdict", "UNKNOWN") for r in group]
        route_keys = [r.get("route_key", "") for r in group]

        log("warning", f"Inconsistency in pattern '{pattern}'",
            step="detect", details={"findings": route_keys, "verdicts": verdicts})

        # Call LLM to resolve
        try:
            consistency_result = _resolve_stage1_inconsistency(
                binding, group, code_by_route, tracker
            )

            if consistency_result and consistency_result.findings_updated:
                # Apply updates
                for update in consistency_result.findings_updated:
                    route_key = update.get("route_key")
                    raw_should_be = update.get("should_be")
                    # .strip() before .upper() so a whitespace-padded verdict cannot
                    # bypass the downgrade guard (and get written verbatim as an invalid
                    # verdict). new_verdict is unconstrained LLM `should_be` output.
                    new_verdict = raw_should_be.strip().upper() if isinstance(raw_should_be, str) else ""

                    if not new_verdict:
                        continue

                    # #425: VALIDITY gate — the F-KB-1a block below is a
                    # downgrade guard, not a validity gate, so anything
                    # outside _DISCLOSURE_DROPPED_UPPER ("MAYBE VULNERABLE",
                    # "probably fine") landed in result["verdict"] verbatim,
                    # after _normalize_result's gates had already run — the
                    # same escape #316/#324 closed at the OTHER producers.
                    # new_verdict is unconstrained LLM `should_be` output: a
                    # value outside the Stage-1 verdict vocabulary (the
                    # _normalize_result finding_to_verdict map, uppercased) is
                    # model noise. REJECT the proposal with an audit record —
                    # the row keeps its valid pre-consistency verdict, and
                    # overwriting it with garbage (or with ERROR) would
                    # destroy a valid verdict this pass did not earn the
                    # authority to replace.
                    if new_verdict not in _CORRECTABLE_STAGE1_VERDICTS:
                        for result in results:
                            if result.get("route_key") == route_key:
                                result["stage1_consistency_invalid_verdict_blocked"] = {
                                    "from": result.get("verdict", "UNKNOWN"),
                                    "proposed": new_verdict,
                                    "reason": update.get("reason"),
                                    "pattern": consistency_result.pattern_identified,
                                }
                                log("warning",
                                    f"Blocked Stage-1 consistency correction to "
                                    f"unrecognized verdict: {new_verdict!r}",
                                    step="detect", unit_id=route_key)
                        continue

                    for result in results:
                        if result.get("route_key") == route_key:
                            old_verdict = result.get("verdict", "UNKNOWN")
                            old_verdict_norm = old_verdict.strip().upper() if isinstance(old_verdict, str) else ""
                            # F-KB-1a: pattern-consistency must not silently downgrade a
                            # surfaced Stage-1 finding to safe. At Stage 1 there is no
                            # per-finding exploit evidence, only pattern similarity (the
                            # #425 note: REJECTED proposals now land at the validity
                            # gate FIRST (invalid_verdict_blocked — REJECTED is not in
                            # the correctable set), so this branch fires for the
                            # DROPPED values the set admits: INCONCLUSIVE, PROTECTED,
                            # SAFE.
                            # weakest signal); block the downgrade and record it for audit.
                            # F-KB-1a (extends #243's canonical-set fix to Stage-1):
                            # widen the BLOCK-set from the hardcoded {SAFE,PROTECTED} to the
                            # full DISCLOSURE_DROPPED. A pattern-consistency (no-evidence)
                            # downgrade of a surfaced VULNERABLE/BYPASSABLE finding to
                            # INCONCLUSIVE or REJECTED drops it from disclosure just as
                            # silently as ->SAFE — the identical false-negative #243 fixed
                            # in the Stage-2 verifier but which still lived here at Stage-1.
                            # Old-side kept at {VULNERABLE,BYPASSABLE} to match Stage-1's
                            # existing scope and #243's non-over-block stance.
                            if old_verdict_norm in ("VULNERABLE", "BYPASSABLE") and new_verdict in _DISCLOSURE_DROPPED_UPPER:
                                result["stage1_consistency_downgrade_blocked"] = {
                                    "from": old_verdict,
                                    "proposed": new_verdict,
                                    "reason": update.get("reason"),
                                    "pattern": consistency_result.pattern_identified,
                                }
                                log("warning", f"Blocked Stage-1 consistency downgrade: {old_verdict} -> {new_verdict}",
                                    step="detect", unit_id=route_key)
                                continue
                            if old_verdict_norm != new_verdict:
                                result["verdict"] = new_verdict
                                # #331: canonical downstream reads are
                                # finding-first (`str(r.get("finding") or
                                # r.get("verdict", "")).lower()`,
                                # core/verifier.py:118) and ingestion ALWAYS
                                # sets a lowercase finding (core/analyzer.py:
                                # 149-152), so writing only `verdict` leaves
                                # the correction shadowed by the stale finding
                                # — a safe->VULNERABLE correction was counted
                                # safe, filtered out of Stage 2, and absent
                                # from disclosure. GATE the write on the
                                # Stage-1 FINDING verdicts (wave r1, three
                                # axes): `new_verdict` is unvalidated model
                                # output (the :281 comment), and
                                # DISCLOSURE_ELIGIBLE admitted Stage-2
                                # vocabulary (unverified/confirmed/agreed/
                                # error) that every finding-first reader
                                # REJECTS — writing finding="unverified" on a
                                # VULNERABLE row dropped it from Stage-2
                                # input, confirmed_findings, and disclosure:
                                # the net's own failure mode reintroduced
                                # through the gate. The set that matches the
                                # readers is {vulnerable, bypassable} —
                                # SEVERITY_FINDING_VERDICTS. The :287
                                # block-list covers only DISCLOSURE_DROPPED,
                                # so an unrecognised downgrade
                                # (VULNERABLE -> INSUFFICIENT_CONTEXT) passes
                                # unblocked and the stale finding remains
                                # the ACCIDENTAL SAFETY NET keeping the row
                                # disclosed.
                                if str(new_verdict).lower() in SEVERITY_FINDING_VERDICTS:
                                    result["finding"] = str(new_verdict).lower()
                                    # wave r1 (fable): a promoted ERRORED row
                                    # carries a stale `error` key (the adapter
                                    # raise that errored it) — one row would
                                    # count as BOTH a confirmed finding and an
                                    # error. The correction asserts a finding;
                                    # the error key is cleared with it.
                                    result.pop("error", None)
                                result["stage1_consistency_update"] = {
                                    "from": old_verdict,
                                    "to": new_verdict,
                                    "reason": update.get("reason"),
                                    "pattern": consistency_result.pattern_identified
                                }
                                log("info", f"Stage 1 consistency update: {old_verdict} -> {new_verdict}",
                                    step="detect", unit_id=route_key)

        except Exception as e:
            log("error", f"Stage 1 consistency resolution failed: {e}", step="detect")

    return results


def _resolve_stage1_inconsistency(
    binding: PhaseBinding,
    group: list,
    code_by_route: dict,
    tracker: TokenTracker,
) -> Optional[Stage1ConsistencyResult]:
    """Use LLM to resolve inconsistent Stage 1 verdicts."""
    prompt = get_stage1_consistency_prompt(group, code_by_route)

    try:
        text = simple_text(
            binding,
            prompt,
            system="You are checking verdict consistency across similar code patterns in a security analysis.",
            max_tokens=MAX_TOKENS,
            tracker=tracker,
        )

        # Extract JSON from response
        json_match = re.search(r'\{[\s\S]*\}', text)
        if json_match:
            result = json.loads(json_match.group())

            if result.get("are_equivalent", False):
                return Stage1ConsistencyResult(
                    pattern_identified=result.get("pattern_identified", "unknown"),
                    consistent_verdict=result.get("consistent_verdict", "INCONCLUSIVE"),
                    findings_updated=result.get("findings_to_update", []),
                    explanation=result.get("explanation", "")
                )

    except json.JSONDecodeError:
        pass
    except Exception:
        pass

    return None
