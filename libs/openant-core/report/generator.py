"""
Report Generator - generates security reports and disclosure documents from pipeline output.

Returns (text, usage_dict) tuples from LLM functions so callers can track costs.
"""

import json
import os
import re
import sys
from pathlib import Path
from dotenv import load_dotenv

from core.verdict_taxonomy import coerce_cwe_id
from core.verdict_taxonomy import DISCLOSURE_ELIGIBLE
from .schema import validate_pipeline_output, ValidationError
from utilities.file_io import normalize_results, open_utf8, read_json
from utilities.llm import (
    DEFAULT_MAX_TOKENS,
    PhaseBinding,
    PhaseRegistry,
    build_phase_registry,
    load_config_file,
    lookup_pricing,
    resolve_llm_config,
)

load_dotenv()

PROMPTS_DIR = Path(__file__).parent / "prompts"


def _extract_usage(
    input_tokens: int,
    output_tokens: int,
    model: str,
    usage_details: dict | None = None,
    pricing: dict[str, float] | None = None,
) -> dict:
    """Build the usage dict from token counts.

    ``pricing`` is the adapter's rates for ``model`` (issue #65 §9 —
    pricing lives on the adapter). Every production call site passes
    ``lookup_pricing(binding)``; a lookup miss (None) is UNKNOWN
    pricing (#598: the legacy MODEL_PRICING substitution deleted) and
    the usage dict marks cost_incomplete — never a substituted rate.
    """
    # #626/F661-3: ONE cost formula. This path used to re-derive
    # input+output only, so it silently dropped every cache line item —
    # under-billing an anthropic priced-cache call by 45% and flipping
    # cost_incomplete True -> False on the openai/google implicit-cache
    # path (the #598 masquerade). It now calls the SAME pure
    # price_usage()/normalize_cache_usage() the tracker calls; there is no
    # second formula left to drift. Never re-add per-million arithmetic
    # here (pinned by test_price_usage_is_the_only_formula).
    # #950: the one builder both the success and the error paths use - clamp
    # here too, so a provider-reported negative on a SUCCESSFUL call can no more
    # go net-negative at the merge than one on a failed call (the constructor
    # clamp covers only the error class). PR#971 F1: the clamp runs BEFORE
    # price_usage, whose ``_billed_input < 0`` branch was the one thing that
    # made such a record read cost_incomplete at the base - so the clamp
    # itself must leave the mark (the #605 accounting-error kind, ticked on
    # the module counter by the helper and carried on this dict below), never
    # a complete-looking $0 record for a count the provider could not report.
    from utilities.llm_client import (clamp_reported_counts,
                                      normalize_cache_usage, price_usage)

    input_tokens, output_tokens, _clamped = clamp_reported_counts(
        input_tokens, output_tokens, source="report _extract_usage")

    cache_counts = normalize_cache_usage(usage_details)
    if pricing is None:
        # Same one-time warning record_call emits, so an unknown model's
        # $0 cost isn't silently inconsistent between the two paths.
        from utilities.llm_client import _warn_unknown_pricing

        _warn_unknown_pricing(model)
        priced = None
        total_cost = 0.0
    else:
        priced = price_usage(input_tokens, output_tokens, pricing,
                             cache_counts=cache_counts)
        total_cost = priced.cost_usd
    usage = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        "cost_usd": round(total_cost, 6),
    }
    if pricing is None:
        # #216: this fallback costs OUTSIDE the tracker — the usage dict
        # must not claim a complete cost it does not have. #598: carry the
        # model attribution so the CLI report's UsageInfo can surface the
        # unpriced ids (parity with the tracker path).
        usage["cost_incomplete"] = True
        usage["unpriced_models"] = [model]
    elif priced is not None:
        # #626: the cache line items, PRESENT-ONLY (a no-cache call keeps
        # exactly the four pre-#626 keys). The cache-unpriced kind is its
        # OWN key and is never folded into unpriced_models: this model IS
        # priced, only its cache multipliers are missing, which is a
        # different condition from having no pricing record at all.
        # PR#661 hunt F1: do NOT state a direction for the cache kind here —
        # it is opposite for the two field shapes (exclusive ⇒ the cached
        # tokens contribute $0, a LOWER bound; inclusive ⇒ they bill at the
        # full input rate, an UPPER bound). See
        # utilities.llm_client.PricedUsage.unpriced_cache.
        if priced.cache_read_tokens:
            usage["cache_read_tokens"] = priced.cache_read_tokens
        if priced.cache_write_tokens:
            usage["cache_write_tokens"] = priced.cache_write_tokens
        if priced.unpriced_cache:
            usage["cost_incomplete"] = True
            usage["unpriced_cache_models"] = [model]
    if _clamped:
        # #950/PR#971 F1: the third incompleteness kind (#605/#699), in the
        # ``incomplete_markers`` spelling - the flag reaches ReportResult.usage
        # and the stderr Cost: marker; the kind reaches the step report and the
        # scan aggregate through the counter the helper ticked. Present-only.
        usage["cost_incomplete"] = True
        usage["accounting_errors"] = 1
    if usage_details is not None:
        # #211 pass-through capture: verbatim, informational only.
        usage["usage_details"] = usage_details
    return usage


def _merge_usage(usages: list[dict]) -> dict:
    """Merge multiple usage dicts into one.

    #211 pass-through: per-completion ``usage_details`` (when any completion
    captured provider detail fields) are carried VERBATIM as a list — same
    shape the agentic loops record — never summed, never in cost.
    #624: the merged list DROPS no-detail completions (unlike the agentic
    lists' None entries), so ``len(usage_details)`` may be less than
    ``completions`` on this aggregate path — the ``completions`` count (the
    tracker record's turn figure) is the authoritative one.
    """
    merged = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "cost_usd": 0.0}
    _unpriced: list[str] = []
    # #626: the cache line items aggregate too (present-only below) and the
    # cache-unpriced ids union SEPARATELY from _unpriced — merging the two
    # kinds would assert that a priced model has no pricing record.
    _unpriced_cache: list[str] = []
    # #950/PR#971 F1: the accounting-error kind sums (a count, not ids).
    _accounting_errors = 0
    _cache_read = 0
    _cache_write = 0
    # #624: the completions the merged spend covers — the report phase
    # records ONE aggregate tracker record; this count is its turn figure.
    merged["completions"] = len(usages)
    for u in usages:
        if u.get("cost_incomplete"):
            merged["cost_incomplete"] = True
        # #598: the unpriced attribution unions across the merged usages
        # (parity with the tracker path — the CLI report surfaces the ids).
        for m in (u.get("unpriced_models") or []):
            if m not in _unpriced:
                _unpriced.append(m)
        for m in (u.get("unpriced_cache_models") or []):
            if m not in _unpriced_cache:
                _unpriced_cache.append(m)
        _cache_read += int(u.get("cache_read_tokens") or 0)
        _cache_write += int(u.get("cache_write_tokens") or 0)
        _accounting_errors += int(u.get("accounting_errors") or 0)
        merged["input_tokens"] += u["input_tokens"]
        merged["output_tokens"] += u["output_tokens"]
        merged["total_tokens"] += u["total_tokens"]
        merged["cost_usd"] = round(merged["cost_usd"] + u["cost_usd"], 6)
    if _unpriced:
        # #598: sorted for determinism (the sibling producers all sort —
        # the disclosure path merges in as_completed order). The flag
        # hardens with the ids: a source carrying ids without the flag
        # (unreachable today — both producers pair the keys) still
        # surfaces incomplete, never complete-with-ids.
        merged["unpriced_models"] = sorted(_unpriced)
        merged["cost_incomplete"] = True
    if _unpriced_cache:
        # the same determinism + flag-hardening rule, for the cache kind
        merged["unpriced_cache_models"] = sorted(_unpriced_cache)
        merged["cost_incomplete"] = True
    if _accounting_errors > 0:
        # the same flag-hardening rule, for the #605 kind (present-only)
        merged["accounting_errors"] = _accounting_errors
        merged["cost_incomplete"] = True
    # present-only: a merge of no-cache usages keeps the pre-#626 key set
    if _cache_read:
        merged["cache_read_tokens"] = _cache_read
    if _cache_write:
        merged["cache_write_tokens"] = _cache_write
    details = [u.get("usage_details") for u in usages if u.get("usage_details") is not None]
    if details:
        merged["usage_details"] = details
    return merged


def load_prompt(name: str) -> str:
    """Load a prompt template from the prompts directory."""
    with open_utf8(PROMPTS_DIR / f"{name}.txt") as f:
        return f.read()


def merge_dynamic_results(pipeline_data: dict, pipeline_path: str) -> dict:
    """Merge dynamic test results into pipeline findings if available.

    Looks for dynamic_test_results.json next to the pipeline_output.json file
    and adds a 'dynamic_testing' key to each matching finding.
    """
    dynamic_path = Path(pipeline_path).parent / "dynamic_test_results.json"
    if not dynamic_path.exists():
        return pipeline_data

    dynamic_data = read_json(dynamic_path)
    # fa17 TRUST BOUNDARY: dynamic_test_results.json `results` is model-supplied;
    # normalize to dicts-only once so the `result.get("finding_id")` loop below
    # never calls `.get()` on a bare string/number.
    normalize_results(dynamic_data)
    results_by_id = {}
    duplicate_ids = 0
    for result in dynamic_data.get("results", []):
        fid = result.get("finding_id")
        if fid:
            if fid in results_by_id:
                # verify-wave (sonnet, state-machine axis — F2): a duplicate
                # finding_id silently last-wins with zero visibility — the
                # exact anti-pattern this merge's own "what happened is
                # SURFACED, never silent" rule exists to stop. Counted and
                # warned below; the last-wins order is unchanged (documented
                # behavior, not silently chosen).
                duplicate_ids += 1
            results_by_id[fid] = result

    if not results_by_id:
        return pipeline_data

    from datetime import datetime
    date_str = datetime.fromtimestamp(dynamic_path.stat().st_mtime).strftime("%B %Y")

    # #314: the merge verifies the IDENTITY, not just the id alone.
    # (#706: the id is now DERIVED from that identity, so the two agree
    # by construction — but the verification stays: a stale results file
    # still carries an old id, and a stale
    # results file left in the scan directory merges one finding's
    # result into a DIFFERENT finding, stamped with the stale file's
    # mtime and nothing marking it. Three rules, each surfaced (never
    # silent):
    #   - positional match + identity_key AGREES -> merge (auditable)
    #   - positional match + identity_key DISAGREES -> REFUSE (the stale
    #     case: a different finding) — the mis-join is refused
    #   - results without identity_key (a legacy/pre-fix file) -> ABSTAIN
    #     (never silently fall back to the positional ID: that is the
    #     defect)
    merged_count = 0
    attempted_count = 0
    skipped_count = 0
    refused_count = 0
    abstained_count = 0
    for finding in pipeline_data.get("findings", []):
        fid = finding.get("id")
        if not fid or fid not in results_by_id:
            continue
        r = results_by_id[fid]
        r_key = r.get("identity_key")
        f_key = finding.get("identity_key")
        if not r_key or not f_key:
            abstained_count += 1
            continue
        if r_key != f_key:
            refused_count += 1
            continue
        # verify-wave (opus, consumers axis — F1, reproduced): a finding
        # can enter the merge carrying a PRE-EXISTING dynamic_testing block
        # (a stale one from an earlier run, or a forged one — pipeline_output
        # is model-supplied per fa18). The merge previously only ADDED, so a
        # forged CONFIRMED block coexisted with a fresh ERROR result and
        # every consumer's dynamic_testing-first preference rendered
        # "Verified via dynamic testing" — the exact false verification
        # this fix exists to remove, re-entering through the artifact
        # channel. The merge is the single authority for a finding's
        # dynamic-verification state: clear both block keys on every
        # matched finding BEFORE attaching, so the "cannot render a failed
        # test as a verification by omission" contract holds
        # unconditionally for every finding the merge touched.
        finding.pop("dynamic_testing", None)
        finding.pop("dynamic_testing_attempted", None)
        # fa17 hardening (wave r2 + the deep-refute): the results file is
        # model-supplied — ANY status outside the harness's own VALID set
        # (exact-case) normalises to UNKNOWN: a non-string, a lowercase
        # "confirmed" (which would self-contradict the banner), whitespace,
        # or a newline-bearing string must not leak into the
        # externally-facing banner. The allowlist is the harness's own.
        from utilities.dynamic_tester.models import VALID_STATUSES
        _raw_status = r.get("status")
        if (not isinstance(_raw_status, str)
                or _raw_status not in VALID_STATUSES):
            status = "UNKNOWN"
        else:
            status = _raw_status
        # #319 (wave r1): SKIPPED is "never executed" (models.py: "distinct
        # from ERROR (a test ran and failed)") — the harness had no Docker
        # template for the finding's language. Attaching an ATTEMPTED block
        # (an attempted date, a "test SKIPPED" failure stamp) would be the
        # mirror of the defect this issue fixes: asserting a container
        # action that never happened, inverted. SKIPPED attaches nothing;
        # it is surfaced in the merge's stderr line like the abstain count.
        if status == "SKIPPED":
            skipped_count += 1
            continue
        # #319: the verification block attaches ONLY for a CONFIRMED test —
        # an ERRORED or NOT_REPRODUCED test rendered as "Verified via
        # dynamic testing" in the disclosure (both consumers keyed on the
        # block's EXISTENCE), and the unconditional `tested` Docker string
        # asserted a container run that never happened. Every other status
        # attaches a separate ATTEMPTED block: the transparency (status,
        # details, evidence, the date-stamped ATTEMPT) without the
        # verification claim — a template cannot render a failed test as a
        # verification by omission.
        if status == "CONFIRMED":
            finding["dynamic_testing"] = {
                "status": status,
                "details": r.get("details"),
                "evidence": r.get("evidence", []),
                "tested": f"Docker container, {date_str}",
                # the join is auditable after the fact
                "identity_key": r_key,
            }
            merged_count += 1
        else:
            finding["dynamic_testing_attempted"] = {
                "status": status,
                "details": r.get("details"),
                "evidence": r.get("evidence", []),
                # NOT `tested`: the container claim is reserved for a test
                # that ran and confirmed. `attempted` carries the date.
                "attempted": date_str,
                "identity_key": r_key,
            }
            attempted_count += 1

    # #314 suggestion 3: what happened is SURFACED, never silent
    print(f"  Merged {merged_count} dynamic test results from {dynamic_path.name}", file=sys.stderr)
    if attempted_count:
        print(f"  [Info] {attempted_count} dynamic test result(s) NOT confirmed "
              f"(attached as dynamic_testing_attempted — never a verification)", file=sys.stderr)
    if skipped_count:
        print(f"  [Info] {skipped_count} dynamic test result(s) SKIPPED — never "
              f"executed (no harness for the language); nothing attached", file=sys.stderr)
    if refused_count:
        print(f"  [Warning] Refused {refused_count} dynamic test result(s) whose "
              f"identity_key disagrees with the finding — a stale results file "
              f"from a previous run; re-run the dynamic tests to regenerate",
              file=sys.stderr)
    if duplicate_ids:
        print(f"  [Warning] {duplicate_ids} duplicate finding_id(s) in {dynamic_path.name} "
              f"— the LAST entry for each id was used", file=sys.stderr)
    if abstained_count:
        print(f"  [Warning] Skipped {abstained_count} dynamic test result(s) with "
              f"no identity_key (a legacy results file); re-run the dynamic "
              f"tests to regenerate", file=sys.stderr)
    return pipeline_data


def _compact_for_summary(pipeline_data: dict) -> dict:
    """Create a compact copy of pipeline_data for the summary prompt.

    Strips large fields (vulnerable_code, steps_to_reproduce, description)
    from findings to avoid exceeding the context window.
    """
    compact = {k: v for k, v in pipeline_data.items() if k != "findings"}
    # #568: the render boundary never carries a raw remote — an old
    # pipeline_output.json (or a raw --repo-url) can hold a
    # credential-bearing or scp-form repository.url. Swap in a url-less
    # COPY unless it is a clean http(s) browse URL (the honest absence);
    # name/language stay, and the caller's dict is never mutated (the
    # shallow copy above aliases the nested objects).
    _repo = compact.get("repository")
    if not isinstance(_repo, dict):
        # a non-dict repository is hand-edited garbage — the honest absence
        compact["repository"] = {}
    elif "url" in _repo:
        _url = _repo.get("url")
        if not isinstance(_url, str):
            _url = ""  # a non-string url is garbage — treated as absent
        _scheme, _sep, _rest = _url.partition("://")
        _authority = _rest.partition("/")[0]
        if (
            not _sep
            or _scheme not in ("http", "https")
            or "@" in _authority
            or "?" in _url
            or "#" in _url
        ):
            compact["repository"] = {
                k: v for k, v in _repo.items() if k != "url"
            }
    compact["findings"] = []
    for f in pipeline_data.get("findings", []):
        compact["findings"].append({
            "id": f.get("id"),
            "name": f.get("name"),
            "short_name": f.get("short_name"),
            "location": f.get("location"),
            "cwe_id": f.get("cwe_id"),
            "cwe_name": f.get("cwe_name"),
            "stage1_verdict": f.get("stage1_verdict"),
            "stage2_verdict": f.get("stage2_verdict"),
            # #215: the stamped severity + its provenance reach the summary
            # LLM — without these the "Severity" column in the template is
            # model-guessed, not read from the scan.
            "severity": f.get("severity"),
            "severity_source": f.get("severity_source"),
            "dynamic_testing": f.get("dynamic_testing"),
            # #319 (the e2e-caught gap): the ATTEMPTED block must reach the
            # summary LLM too — without it a failed test rendered "static"
            # (safe, but the failure was invisible to the reader).
            "dynamic_testing_attempted": f.get("dynamic_testing_attempted"),
            "impact": f.get("impact"),
        })
    return compact


def _context_provenance_header(pipeline_data: dict) -> str:
    """R5: a deterministic banner when context came from a repo-controlled file.

    Rendered from ``pipeline_output.json`` fields WITHOUT the LLM, on purpose: a
    threat model is attacker-influenceable (it ships in the scanned repo), so the
    notice that the security model came from that file must not be something a
    hostile file can suppress by steering the report prompt. Returns "" for the
    built-in/generated path so the banner never fires on a trusted context.
    """
    source = pipeline_data.get("context_source")
    if source == "threat_model":
        lines = [
            "> **⚠ Security model supplied by a repo-controlled file.**",
            "> This scan's attacker model came from `OPENANT.THREATMODEL.md` inside "
            "the scanned repository, which is attacker-influenceable. Treat the "
            "findings' scope as only as trustworthy as that file.",
        ]
        sha = pipeline_data.get("threat_model_sha256")
        if sha:
            lines.append(f"> Threat-model sha256: `{sha}`")
        for warning in pipeline_data.get("threat_model_warnings") or []:
            lines.append(f"> - {warning}")
        return "\n".join(lines) + "\n\n"
    if source == "repo_manual":
        # #322: the manual-override branch (OPENANT.json / OPENANT.md
        # committed by the scanned repo) was recorded as "generated", so
        # this banner never fired for the path a hostile file actually
        # controls. Disclose it the same deterministic way.
        fname = pipeline_data.get("manual_override_filename") or ""
        named = ("`" + fname + "`") if fname else "a repo-committed override file"
        lines = [
            "> **⚠ Security override supplied by a repo-committed file.**",
            "> This scan honored " + named + " committed inside "
            "the scanned repository, which is attacker-influenceable — its "
            "`not_a_vulnerability` entries suppress findings. Treat the "
            "findings' scope as only as trustworthy as that file.",
        ]
        n = pipeline_data.get("manual_exclusions")
        if isinstance(n, int):
            lines.append(
                f"> Active repo-supplied exclusions: {n} "
                "(the findings they suppress are not reported)")
        for warning in pipeline_data.get("manual_override_warnings") or []:
            lines.append(f"> - {warning}")
        return "\n".join(lines) + "\n\n"
    return ""


def _reachability_header(pipeline_data: dict) -> str:
    """#323: a deterministic banner when the reachability filter warned.

    The blackout advisory ("entry-point seeding found no seeds; the filter was
    blacked out and ALL units were kept") previously reached only
    ``pipeline_stats.reachability_warnings`` (an artifact field CI must parse)
    and a prompt INSTRUCTION (model-discretionary — a hostile prompt could
    suppress it). Same class of disclosure as
    ``_context_provenance_header`` ("the scan may have covered nothing"),
    so it gets the same deterministic treatment: rendered from
    ``pipeline_output.json`` fields without the LLM, prepended to the
    summary so steering the report prompt cannot suppress it. Returns "" for
    a clean run (no warnings).
    """
    stats = pipeline_data.get("pipeline_stats")
    if not isinstance(stats, dict):
        return ""
    warnings = stats.get("reachability_warnings")
    if not warnings:
        return ""
    lines = ["> **⚠ Reachability advisory.**"]
    reachable = stats.get("reachable_units")
    original = stats.get("original_units")
    if isinstance(reachable, int) and isinstance(original, int):
        # "in scope" (the filter's kept/original counts), NOT "analyzed"
        # (wave r1 fable): the analyzed count is total_units — a --limit
        # run would otherwise print "120 of 120 analyzed" directly above a
        # warning saying only a subset was analyzed.
        lines.append(f"> Units in scope: {reachable} of {original} ({stats.get('reachability_reduction_percentage', 0)}% reduction)")
    for w in warnings:
        if isinstance(w, str) and w.strip():
            lines.append(f"> - {w.strip()}")
    lines.append(
        "> Treat the scan's coverage as only as trustworthy as this advisory.")
    return "\n".join(lines) + "\n\n"




# ---------------------------------------------------------------------------
# #535: server-rendered numeric/eligibility surfaces for SUMMARY_REPORT.md
# ---------------------------------------------------------------------------

_SUMMARY_SERVER_SECTIONS = (
    "Pipeline Statistics", "Per-Step Durations", "Per-Step Costs",
    "Results", "Confirmed Vulnerabilities", "Not Confirmed",
    # #621: the methodology (incl. the attacker-model line) is a
    # security-model fact — deterministic from pipeline_output.json, never
    # LLM-transcribed (the R5/#535 doctrines; the old hardcoded template
    # line claimed a browser attacker for every app type, even when Stage 2
    # never ran).
    "Methodology",
)




def _summary_methodology_block(pipeline_data: dict) -> str:
    """#621: the deterministic Methodology section for SUMMARY_REPORT.md.

    The attacker-model line used to be hardcoded template text ("Remote
    attacker with browser access...") rendered for every application type —
    even when Stage 2 never ran, and even when the actual persona was a
    threat model's declared profiles or (#621) an attacker who supplies the
    untrusted input. Same doctrine as _context_provenance_header (R5) and
    #535: a security-model fact is rendered from ``pipeline_output.json``
    WITHOUT the LLM, so a hostile repo file cannot steer it and the model
    cannot mis-transcribe it. The descriptor is stamped at verify time by the
    same selector the prompts consume; the summary NEVER re-derives it.

    Honest-absence rules, three branches: verify in ``skipped_steps`` with
    reason ``no_candidates``/``not_requested`` → "Stage 2 did not run";
    reason ``failed`` (run_verification raised, possibly mid-run) → "Stage 2
    failed to complete"; a verify that ran but carries no descriptor → "not
    recorded". Accepted residuals, owned: (a) pre-#6xx artifacts always wrote
    ``skipped_steps=[]``, and (b) the standalone build-output/report lanes
    (openant/cli.py) do not forward ``skipped_steps`` at all — on both, the
    skip branches are unreachable and a skipped/failed verify renders "not
    recorded". Honest absence either way, never a guess; also "not recorded"
    is the steady state for a zero-candidate standalone verify (the early
    return precedes the descriptor stamp).
    """
    stats = (pipeline_data.get("pipeline_stats")
             if isinstance(pipeline_data, dict) else None)
    stats = stats if isinstance(stats, dict) else {}
    skipped = stats.get("skipped_steps")
    verify_skipped = any(
        isinstance(entry, dict) and entry.get("step") == "verify"
        for entry in (skipped or [])
    )
    am = (pipeline_data.get("attacker_model")
          if isinstance(pipeline_data, dict) else None)
    attacker = am.get("attacker") if isinstance(am, dict) else None

    lines = [
        "## Methodology",
        "",
        "Two-stage analysis:",
        "1. Stage 1: LLM-based vulnerability detection on filtered code units",
        "2. Stage 2: Attacker simulation to verify exploitability",
        "",
    ]
    if verify_skipped:
        # "failed" means run_verification raised (possibly mid-run, some
        # checkpoints written) — "did not run" would understate it.
        reason = next(
            (entry.get("reason") for entry in (skipped or [])
             if isinstance(entry, dict) and entry.get("step") == "verify"),
            None)
        if reason == "failed":
            lines.append(
                "Stage 2 failed to complete; no attacker model was applied "
                "to this scan's findings.")
        else:
            lines.append(
                "Stage 2 did not run on this scan; no attacker model was "
                "applied.")
    elif isinstance(attacker, str) and attacker.strip():
        # The descriptor embeds boundary names that can be repo-authored on
        # the manual path — cap the rendered line so a hostile OPENANT.json
        # cannot balloon the deliverable's deterministic section.
        text = attacker.strip()
        if len(text) > 300:
            text = text[:297] + "..."
        lines.append(f"Attacker model: {text}")
    else:
        lines.append("Attacker model: not recorded by this scan.")
    return "\n".join(lines) + "\n\n"




def _fmt_duration(seconds: float) -> str:
    """A duration string that can't mis-render 10.22s as '10m 13s'."""
    if seconds >= 3600:
        return f"{seconds / 3600:.1f}h"
    if seconds >= 60:
        return f"{seconds / 60:.1f}m"
    return f"{seconds:.1f}s"


def _strip_server_sections(text: str) -> str:
    """Remove any model-emitted duplicate of a server-owned section.

    The prompt is advisory; the model may still transcribe a '## Pipeline
    Statistics' block from the JSON dump. Every heading in
    _SUMMARY_SERVER_SECTIONS is server-owned — strip from its heading to the
    next heading (or end) so the deliverable carries exactly one copy (the
    same pattern as _splice_code_section's duplicate-block strip). The
    heading is ANCHORED (a '## Results Overview' narrative section survives)
    and matched case-insensitively with an optional numbering prefix.
    """
    import re as _re
    for heading in _SUMMARY_SERVER_SECTIONS:
        text = _re.sub(
            r"^##\s+(?:\d+[.)]\s*)?" + _re.escape(heading)
            + r"\s*:(?:\n(?!## ).*)*\n?",
            "", text, flags=_re.M | _re.I)
        text = _re.sub(
            r"^##\s+(?:\d+[.)]\s*)?" + _re.escape(heading)
            + r"\s*$(?:\n(?!## ).*)*\n?",
            "", text, flags=_re.M | _re.I)
    return text




def _verified_tier(f: dict) -> str:
    """The 4-tier Verified cell, the same dynamic-then-stage2 priority the
    disclosure header encodes (#319; the summary and disclosure tables must
    agree for the same finding)."""
    dt = f.get("dynamic_testing")
    dta = f.get("dynamic_testing_attempted")
    if isinstance(dt, dict) and dt.get("status") == "CONFIRMED":
        return "dynamic"
    if isinstance(dta, dict) and dta.get("status"):
        return f"dynamic test failed ({dta.get('status')})"
    v = str(f.get("stage2_verdict", "")).lower()
    if v in _STAGE2_CONFIRMED:
        return "verified"
    return "static"


def _summary_statistics_block(pipeline_data: dict) -> str:
    """The server-rendered numeric facts (the #535 core).

    Every line present-only — an old artifact without the new keys renders
    with omitted lines, never fabricated zeros. Numbers come from
    pipeline_stats only (the reporter folded the step reports in; the
    generator never saw them).
    """
    stats = pipeline_data.get("pipeline_stats") or {}
    lines: list[str] = []
    parsed = stats.get("parsed_units")
    if isinstance(parsed, int) and not isinstance(parsed, bool):
        lines.append(f"- Parsed: {parsed} units")
    if stats.get("reachability_filter_applied"):
        orig = stats.get("original_units")
        reach = stats.get("reachable_units")
        if isinstance(orig, int) and isinstance(reach, int) and orig > 0:
            pct = stats.get("reachability_reduction_percentage")
            pct_str = f"{pct}" if isinstance(pct, (int, float)) else (
                f"{round(100 * (orig - reach) / orig, 1)}")
            lines.append(f"- In scope after reachability filter: {reach} of "
                         f"{orig} units ({pct_str}% pruned)")
    analyzed = stats.get("units_analyzed")
    total = stats.get("total_units")
    if isinstance(analyzed, int) and not isinstance(analyzed, bool):
        extra = ""
        s1err = stats.get("stage1_errors")
        if isinstance(s1err, int) and s1err:
            extra = f" ({s1err} errored)"
        base = f"- Analyzed in Stage 1: {analyzed} units"
        if isinstance(total, int) and total != analyzed:
            base += f" of {total}"
        lines.append(base + extra)
    # #718 (the r1-F8 catch): the not-analyzed census renders its reason
    # line in the deterministic block (the per-reason counts — a scan
    # that skipped units must never read identical to one that analyzed
    # everything in the human-facing summary). Present-only, validated
    # by the reader (a hostile stats block never fabricates a count).
    from core.scan_census import census_from_step_summary
    _census = census_from_step_summary(stats)
    if _census:
        _parts = []
        for _k, _v in _census.items():
            if _k == "exploitable_filter" and isinstance(_v, dict):
                _d = f"exploitable filter {_v.get('count', 0)}"
                _u = _v.get("unclassified")
                if isinstance(_u, int) and _u > 0:
                    _d += f" ({_u} unclassified)"
                _parts.append(_d)
            elif _k == "errors" and isinstance(_v, dict):
                _errs = ", ".join(f"{_kk}: {_vv}" for _kk, _vv in _v.items())
                _parts.append(f"errored ({_errs})")
            elif isinstance(_v, int):
                _label = {"diff_filter": "diff filter",
                          "limit": "limit truncation",
                          "incomplete": "no verdict"}.get(_k, _k)
                _parts.append(f"{_label}: {_v}")
        if _parts:
            lines.append("- Not analyzed: " + "; ".join(_parts))
    vi = stats.get("findings_input")
    va = stats.get("units_analyzed_total")
    if isinstance(vi, int) and isinstance(va, int):
        adj = f"- Adjudicated in Stage 2: {vi} of {va} analyzed units"
        down, up = stats.get("downgraded"), stats.get("upgraded")
        if isinstance(down, int) or isinstance(up, int):
            adj += f" ({down or 0} downgraded, {up or 0} upgraded)"
        lines.append(adj)
    if stats.get("same_model_verification"):
        lines.append(
            "- Stage 2 ran on the same model as Stage 1 and is not an "
            "independent instrument")
    if not lines:
        return ""
    return "## Pipeline Statistics\n\n" + "\n".join(lines) + "\n\n"


def _summary_tables_block(pipeline_data: dict) -> str:
    """The server-rendered Results / durations / costs / Confirmed tables."""
    stats = pipeline_data.get("pipeline_stats") or {}
    parts: list[str] = []

    results = pipeline_data.get("results") or {}
    if results:
        rows = []
        for label, key in (("Vulnerable", "vulnerable"), ("Safe", "safe"),
                           ("Protected", "protected"),
                           ("Inconclusive", "inconclusive"),
                           ("Needs review", "needs_review"),
                           ("Errored", "errors"),
                           ("Deduplicated away", "deduplicated")):
            v = results.get(key)
            if isinstance(v, int) and not isinstance(v, bool):
                rows.append(f"| {label} | {v} |")
        if rows:
            parts.append("## Results\n\n| Outcome | Units |\n|---|---|\n"
                         + "\n".join(rows) + "\n")
            # #744 (the r1-F4 catch): the identity block renders BESIDE the
            # count — the issue's own symptom was 'the summary reports
            # "Inconclusive | 3" with no identity to review'; the reviewer
            # is HERE, so the review path is here: each inconclusive row's
            # file:function + the claim (the CWE / the attack vector), one
            # line per row, present-only.
            _inc = results.get("inconclusive_findings")
            if isinstance(_inc, list) and _inc:
                _lines = []
                for _f in _inc:
                    if not isinstance(_f, dict):
                        continue
                    _where = f"{_f.get('file', '?')}:{_f.get('function', '?')}"
                    _claim = []
                    _cwe = coerce_cwe_id(_f.get("cwe_id"))
                    if _cwe:
                        _claim.append(f"CWE-{_cwe}")
                    _vec = _f.get("attack_vector")
                    if isinstance(_vec, str) and _vec.strip():
                        _claim.append(_vec.strip()[:120])
                    _lines.append(f"- {_where}"
                                  + (f" — {'; '.join(_claim)}" if _claim else "")
                                  + " (manual review recommended)")
                if _lines:
                    parts.append(
                        "### Inconclusive rows (manual review recommended)\n\n"
                        + "\n".join(_lines) + "\n")

    durations = stats.get("durations") or {}
    if durations:
        rows = [f"| {step} | {_fmt_duration(float(sec))} |"
                for step, sec in durations.items()
                if isinstance(sec, (int, float))]
        total = sum(float(v) for v in durations.values()
                    if isinstance(v, (int, float)))
        rows.append(f"| **Total** | **{_fmt_duration(total)}** |")
        parts.append("## Per-Step Durations\n\n| Step | Duration |\n"
                     "|---|---|\n" + "\n".join(rows) + "\n")

    costs = stats.get("costs") or {}
    if costs:
        rows = [f"| {step} | ${float((c or {}).get('actual') or 0):.2f} |"
                for step, c in costs.items()]
        total = sum(float((c or {}).get("actual") or 0) for c in costs.values())
        rows.append(f"| **Total** | **${total:.2f}** |")
        parts.append("## Per-Step Costs\n\n| Step | Actual |\n|---|---|\n"
                     + "\n".join(rows) + "\n")

    findings = pipeline_data.get("findings") or []
    if findings:
        confirmed = [f for f in findings
                     if str(f.get("stage2_verdict", "")).lower()
                     in _STAGE2_CONFIRMED]
        not_confirmed = [f for f in findings if f not in confirmed]
        if confirmed:
            rows = []
            for i, f in enumerate(confirmed, 1):
                sev = f.get("severity")
                rows.append(f"| {i} | {f.get('name', '?')} | "
                            f"{(f.get('location') or {}).get('file', '?')}:"
                            f"{(f.get('location') or {}).get('function', '?')} | "
                            f"CWE-{f.get('cwe_id', '')} | {sev if sev else ''} | "
                            f"{_verified_tier(f)} |")
            parts.append(
                "## Confirmed Vulnerabilities\n\n"
                "| # | Vulnerability | Location | CWE | Severity | Verified |\n"
                "|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n")
        else:
            parts.append("## Confirmed Vulnerabilities\n\n"
                         "No vulnerabilities were confirmed by Stage 2.\n")
        if not_confirmed:
            rows = []
            for i, f in enumerate(not_confirmed, 1):
                rows.append(f"| {i} | {f.get('name', '?')} | "
                            f"{str(f.get('stage2_verdict', '')).lower()} |")
            parts.append(
                "## Not Confirmed\n\n"
                "The following findings were not confirmed by Stage 2 "
                "(unverified, incomplete, reclassified, or not re-examined):\n\n"
                "| # | Finding | Stage 2 |\n|---|---|---|\n"
                + "\n".join(rows) + "\n")
    elif not parts:
        parts.append("No findings to report.\n")

    return ("\n\n".join(parts) + "\n\n") if parts else ""


def _strip_summary_placeholders(text: str) -> str:
    """The empty-case placeholder tables must never render literally."""
    import re as _re
    text = _re.sub(r"^\| \{step\} \| \{reason\} \|\n?", "", text, flags=_re.M)
    text = _re.sub(
        r"^\| \{name\} \| \{verdict\} \| \{verdict\} \| "
        r"\{one_sentence_reason\} \|\n?", "", text, flags=_re.M)
    return text


def generate_summary_report(
    pipeline_data: dict,
    binding: PhaseBinding,
) -> tuple[str, dict]:
    """Generate a summary report from pipeline data.

    Args:
        pipeline_data: Decoded pipeline_output.json content.
        binding: Phase binding for the report phase.

    Returns:
        (report_text, usage_dict) where usage_dict has input_tokens,
        output_tokens, total_tokens, cost_usd — plus a verbatim
        ``usage_details`` key when the provider supplied usage detail
        fields (#211 pass-through; never summed, never in cost).
    """
    from utilities.llm import Message, TextBlock

    summary_data = _compact_for_summary(pipeline_data)
    system_prompt = load_prompt("system")
    user_prompt = load_prompt("summary").replace(
        "{pipeline_data}", json.dumps(summary_data, indent=2)
    )

    result = binding.adapter.complete(
        model=binding.model,
        max_tokens=DEFAULT_MAX_TOKENS,
        system=system_prompt,
        messages=[Message(role="user", content=[TextBlock(user_prompt)])],
    )

    text = "\n".join(b.text for b in result.content if isinstance(b, TextBlock))
    # #209: refuse to bless an empty summary. An empty/whitespace completion
    # (e.g. the Claude-5 thinking/empty-completion path) otherwise produces a
    # summary-free SUMMARY_REPORT.md — an empty deliverable is wrong regardless
    # of what status it is recorded under. (Historically this also left the
    # report step's status="success" with summary_path in its outputs; that
    # half is now fixed by core/step_report.py's #209 errors->status
    # derivation, so the report step correctly reports "error" when this guard
    # fires.) Guard the raw LLM output HERE, before the deterministic
    # provenance banner is prepended: on a threat-model scan the banner is
    # non-empty, so a guard on the banner+text combination would miss exactly
    # this case. Raising here also covers the standalone `python -m report
    # summary` path, which calls this producer directly.
    if not text.strip():
        raise RuntimeError(
            "summary report generation returned empty output; refusing to write "
            "a summary-free SUMMARY_REPORT.md"
            + (" (stop_reason=max_tokens: the whole budget went to hidden "
               "reasoning, not the answer)" if result.stop_reason == "max_tokens" else "")
        )
    # #512: a TRUNCATED (but non-empty) summary must say so in the
    # deliverable itself — the banner joins the deterministic provenance/
    # reachability headers (stderr alone is lost in CI and quiet runs).
    if result.stop_reason == "max_tokens":
        text = (
            "> [!WARNING]\n"
            "> This summary was TRUNCATED at the model's output budget "
            "(stop_reason=max_tokens) — the reply was cut mid-generation "
            "and the sections below may be incomplete.\n\n" + text
        )
    # #535: the numeric/eligibility surfaces are SERVER-rendered. The model
    # keeps the narrative; the server owns the numbers (the receipt: the
    # model transcribed 10.22s as "10m 13s" and put unverified rows in the
    # Confirmed table). Strip any model-emitted duplicate of a server-owned
    # section, strip literal placeholder tables, then splice the server
    # blocks after the deterministic headers.
    text = _strip_server_sections(text)
    text = _strip_summary_placeholders(text)
    server_blocks = (_summary_methodology_block(pipeline_data)
                     + _summary_statistics_block(pipeline_data)
                     + _summary_tables_block(pipeline_data))
    # Splice the server blocks AFTER the model's H1/metadata block (the
    # banners may precede the title; whole H2 sections may not — the #535
    # review round: prepending put four tables above the document title).
    # The gate fold (fable+astra, the m.start()>0 inversion): the
    # H1-at-offset-0 canonical reply took the prepend branch — the tables
    # rendered ABOVE the title. The boundary is normalized instead: find
    # the first heading; skip its line and any following non-heading
    # metadata lines; insert before the NEXT heading (or the end when the
    # metadata block runs to the end). EVERY shape — H1 at 0, banners
    # before the H1, metadata after, metadata-only-to-the-end — inserts
    # AFTER the metadata block, never above the title.
    import re as _re
    m = _re.search(r"^#{1,2} ", text, flags=_re.M)
    if m:
        line_end = text.index("\n", m.start()) if "\n" in text[m.start():] else len(text)
        m2 = _re.search(r"^#{1,2} ", text[line_end:], flags=_re.M)
        insert_at = line_end + (m2.start() if m2 else len(text) - line_end)
        text = text[:insert_at] + server_blocks + text[insert_at:]
    else:
        # No heading at all: the fallback document gets a canonical title
        # (the banners + tables, then the model prose) — the banners
        # prepend EXACTLY ONCE here (the old path prepended them twice:
        # once in this branch and once in the unconditional prepend below).
        text = (server_blocks + text)
    # The banners prepend exactly once, unconditionally, at the very top.
    text = (_context_provenance_header(pipeline_data)
            + _reachability_header(pipeline_data) + text)
    return text, _extract_usage(
        result.input_tokens,
        result.output_tokens,
        binding.model,
        pricing=lookup_pricing(binding),
        usage_details=result.usage_details,
    )


# #210: the only verdicts Stage-2 attacker simulation positively adjudicated.
# Every OTHER DISCLOSURE_ELIGIBLE verdict — unverified (Stage-2 attempted but
# incomplete), and vulnerable / bypassable / error (per the taxonomy these
# arise ONLY on the no-Stage-2 path, core/verdict_taxonomy.py + reporter.py's
# verdict reducer) — is NOT Stage-2-confirmed. `bypassable` especially must not
# read as confirmed: it is a bare Stage-1 finding verdict, so stamping it
# "CONFIRMED by Stage-2" would be the exact false-confirmation this banner
# exists to remove. Such findings are still disclosed (over-seed safety),
# labeled UNVERIFIED.
_STAGE2_CONFIRMED = frozenset({"confirmed", "agreed"})


def _disclosure_verdict_header(vulnerability_data: dict) -> str:
    """Deterministic, server-stamped verification banner for a disclosure.

    Lets a reader distinguish an attacker-simulation-confirmed finding from a
    not-yet-confirmed one without trusting the LLM to render the "Verified via
    ..." line (dropped in most documents), and stamps the real file/function
    location the "{affected_versions}" prompt field never carries. Placement
    is deterministic; the explanation line's CONTENT is Stage-2 model text
    (repo-influenced) — deterministically placed, not server-authored.
    """
    verdict = str(vulnerability_data.get("stage2_verdict") or "").lower()
    stage1 = str(vulnerability_data.get("stage1_verdict") or "").lower()
    # #319: the dynamic dimension stamps FIRST — a CONFIRMED Docker test is
    # the strongest verification; an attempted-but-failed one must say NOT
    # confirmed (never "Verified via dynamic testing" for an ERROR/
    # NOT_REPRODUCED test).
    dt = vulnerability_data.get("dynamic_testing")
    dta = vulnerability_data.get("dynamic_testing_attempted")
    # #319 (wave r1): the dimensions COMPOSE — the dynamic line ADDS as a
    # second line, never REPLACES the Stage-2 stamp (the wave's regression:
    # a Stage-2 CONFIRMED finding whose harness ERRORED read "NOT confirmed
    # by dynamic testing" with the Stage-2 confirmation DROPPED — the
    # reader could not distinguish it from a Stage-1-only finding; #283's
    # ADJUDICATED wording likewise became unreachable).
    dt_line = ""
    if isinstance(dt, dict) and dt.get("status") == "CONFIRMED":
        dt_line = "CONFIRMED by dynamic testing (Docker container)"
    elif isinstance(dta, dict) and dta.get("status"):
        dt_line = f"NOT confirmed by dynamic testing (test {dta.get('status')})"
    if verdict in _STAGE2_CONFIRMED:
        status = f"CONFIRMED by Stage-2 attacker simulation ({verdict})"
    elif (verdict in ("vulnerable", "bypassable")
          and stage1 and stage1 != verdict):
        # #283: stage1 != stage2 on a still-real verdict is the Stage-2
        # RECLASSIFICATION signal (e.g. vulnerable -> bypassable, adjudicated
        # by attacker simulation). "UNVERIFIED — not confirmed by Stage-2"
        # would be FALSE here: Stage 2 DID adjudicate. When stage1 == stage2
        # (or stage1 is absent) the finding may not have been through Stage 2
        # at all — the conservative UNVERIFIED wording stays.
        status = (
            f"ADJUDICATED by Stage-2 attacker simulation — reclassified "
            f"{stage1} -> {verdict}, still a real finding"
        )
    else:  # unverified / error / same-verdict vulnerable/bypassable
        status = (
            "UNVERIFIED — not confirmed by Stage-2 attacker simulation "
            f"({verdict or 'unknown'})"
        )
    lines = [f"> **Verification:** {status}"]
    if dt_line:
        lines.append(f"> **Dynamic testing:** {dt_line}")
    loc = vulnerability_data.get("location")
    if isinstance(loc, dict) and (loc.get("file") or loc.get("function")):
        where = ":".join(str(x) for x in (loc.get("file"), loc.get("function")) if x)
        lines.append(f"> **Location:** {where}")
    # #534: the Stage-2 QUALIFICATION line, stated verbatim — the one piece
    # of Stage 2's reasoning a reader must not lose to the model's prose. The
    # banner is deterministic and server-stamped, so the qualification cannot
    # be dropped the way the in-body "Verification:" line was (the receipt:
    # a disclosure asserted the exact path Stage 2's explanation said was
    # gated).
    qual = str(vulnerability_data.get("verification_explanation") or "").strip()
    if qual:
        # #534: blockquote-safe — a multi-paragraph explanation must stay
        # inside the banner block (a bare \n\n would dump the rest as
        # top-level prose above the model's H1). The gate fold adds newline
        # normalization first: CommonMark treats \r\n and bare \r as line
        # endings, so an unnormalized \r would escape the > prefix (fable's
        # finding — a Windows/legacy-model output shape would break out).
        _norm = qual.replace("\r\n", "\n").replace("\r", "\n")
        _had_update = isinstance(vulnerability_data.get("consistency_update"), dict)
        _label = ("Stage-2 explanation (pre-dating the consistency update — "
                  "the verdict shown above was changed after this reasoning):"
                  if _had_update else "Stage-2 explanation:")
        # The banner length is DELIBERATELY UNBOUNDED (the fable+astra gate
        # decision, recorded here): the explanation's gate clause ("the path
        # is gated by...") is the entire point of #534 — a cap risks cutting
        # it when it appears late in a multi-paragraph analysis. Both
        # sibling consumers cap at 300 for their own surfaces (the CLI
        # summary; the HTML justification line); this surface — the
        # reporter-facing disclosure body — preserves the full reasoning by
        # design. The docstring records the decision; the multi-paragraph
        # test pins the containment.
        lines.append(f"> **{_label}** " + _norm.replace("\n", "\n> "))
        # The gate fold: attribute the verdict transition when it happened.
        cu = vulnerability_data.get("consistency_update")
        if _had_update:
            _from = str(cu.get("from") or "?").strip()
            _to = str(cu.get("to") or "?").strip()
            _reason = str(cu.get("reason") or "").strip()
            _reason_part = f" — {_reason}" if _reason else ""
            lines.append(f"> **Consistency update:** {_from} → {_to}{_reason_part}")

    return "\n".join(lines) + "\n\n"


def _splice_code_section(llm_output: str, code_section: str) -> str:
    """Insert the verbatim code block into the LLM-generated disclosure.

    The LLM generates everything except the Vulnerable Code section. This
    function inserts the server-built code block at the right position.

    As a safety net, if the LLM ignored the instruction and still generated
    its own ``## Vulnerable Code`` block, that block is stripped first.
    """
    if not code_section:
        return llm_output

    # Safety net: strip any LLM-generated Vulnerable Code section.
    # Matches from "## Vulnerable Code" up to the next ## heading or end of string.
    output = re.sub(
        r'## Vulnerable Code.*?(?=\n## |\Z)',
        '',
        llm_output,
        flags=re.DOTALL,
    )

    # Insert the real code section before "## Steps to Reproduce".
    insertion_point = '## Steps to Reproduce'
    if insertion_point in output:
        output = output.replace(
            insertion_point,
            f"{code_section}\n\n{insertion_point}",
            1,
        )
    else:
        # Fallback: insert before "## Impact" if Steps is missing.
        fallback = '## Impact'
        if fallback in output:
            output = output.replace(fallback, f"{code_section}\n\n{fallback}", 1)
        else:
            output += f"\n\n{code_section}"

    return output


def generate_disclosure(
    vulnerability_data: dict,
    product_name: str,
    binding: PhaseBinding,
) -> tuple[str, dict]:
    """Generate a disclosure document for a single vulnerability.

    Args:
        vulnerability_data: Finding to disclose.
        product_name: Repository / product name.
        binding: Phase binding for the report phase.

    Returns:
        (disclosure_text, usage_dict)
    """
    from utilities.llm import Message, TextBlock

    system_prompt = load_prompt("system")

    # The vulnerable-code markdown block is spliced into the LLM output
    # AFTER generation — the LLM never sees or produces it. This prevents
    # the LLM from hallucinating the snippet.
    code_section = vulnerability_data.get("vulnerable_code_section") or ""
    payload = {
        k: v for k, v in vulnerability_data.items()
        if k not in ("vulnerable_code_section", "vulnerable_code")
    }
    payload["product_name"] = product_name

    user_prompt = (
        load_prompt("disclosure")
        .replace("{vulnerability_data}", json.dumps(payload, indent=2), 1)
    )

    result = binding.adapter.complete(
        model=binding.model,
        max_tokens=DEFAULT_MAX_TOKENS,
        system=system_prompt,
        messages=[Message(role="user", content=[TextBlock(user_prompt)])],
    )

    llm_output = "\n".join(
        b.text for b in result.content if isinstance(b, TextBlock)
    )
    final_output = _splice_code_section(llm_output, code_section)
    # #512: a TRUNCATED disclosure must say so in the deliverable itself
    # (stderr alone is lost in CI and quiet runs).
    if result.stop_reason == "max_tokens":
        final_output = (
            "> [!WARNING]\n"
            "> This disclosure was TRUNCATED at the model's output budget "
            "(stop_reason=max_tokens) — the reply was cut mid-generation "
            "and the sections below may be incomplete.\n\n" + final_output
        )
    # #210: stamp the verification status + location deterministically from the
    # server-truth stage2_verdict, the same way the vulnerable code is spliced
    # in above. The prompt otherwise asks the LLM to render "Verified via ..."
    # (dropped in most documents) and an "{affected_versions}" field that is
    # never populated — so an unadjudicated Stage-1 candidate reads identically
    # to an attacker-simulation-confirmed finding.
    final_output = _disclosure_verdict_header(vulnerability_data) + final_output

    return final_output, _extract_usage(
        result.input_tokens,
        result.output_tokens,
        binding.model,
        pricing=lookup_pricing(binding),
        usage_details=result.usage_details,
    )


def generate_all(
    pipeline_path: str,
    output_dir: str,
    registry: PhaseRegistry | None = None,
    llm_config_name: str | None = None,
) -> None:
    """Generate all reports from a pipeline output file."""
    pipeline_data = read_json(pipeline_path)
    # fa18 TRUST BOUNDARY: normalize model `findings` to dicts-only once at load
    # so the summary compaction and the disclosure enumerate below iterate
    # dicts-only. Presence-guarded so an absent `findings` still fails
    # validate_pipeline_output's "missing required field" check.
    if "findings" in pipeline_data:
        normalize_results(pipeline_data, "findings")

    try:
        validate_pipeline_output(pipeline_data)
    except ValidationError as e:
        print(f"Validation error: {e}", file=sys.stderr)
        sys.exit(1)

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # Resolve the report-phase binding once and reuse for every call.
    if registry is None:
        cf = load_config_file()
        registry = build_phase_registry(cf, resolve_llm_config(cf, llm_config_name))
    report_binding = registry.get("report")

    # Generate summary report
    print("Generating summary report...")
    summary, _usage = generate_summary_report(pipeline_data, report_binding)
    with open_utf8(output_path / "SUMMARY_REPORT.md", "w") as f:
        f.write(summary)
    print(f"  -> {output_path / 'SUMMARY_REPORT.md'}")

    # Generate disclosure for each confirmed vulnerability
    disclosures_dir = output_path / "disclosures"
    disclosures_dir.mkdir(exist_ok=True)

    product_name = pipeline_data["repository"]["name"]

    for i, finding in enumerate(pipeline_data["findings"], 1):
        # Disclosure eligibility is defined once in
        # core.verdict_taxonomy.DISCLOSURE_ELIGIBLE, shared with
        # core/reporter.generate_disclosure_docs and report/__main__, so a
        # degenerate verify never silently drops a Stage-1 potential vuln.
        if finding.get("stage2_verdict") not in DISCLOSURE_ELIGIBLE:
            continue

        print(f"Generating disclosure for {finding['short_name']}...")
        disclosure, _usage = generate_disclosure(finding, product_name, report_binding)

        # short_name passes validation on presence only, so it may be null/empty,
        # a non-str (JSON), or contain a "/" — fall back to id, coerce to str, and
        # basename it so a null/typed/traversal short_name can't crash disclosure
        # generation (AttributeError / FileNotFoundError writing into a missing dir).
        safe_name = (os.path.basename(str(finding.get("short_name") or finding.get("id") or "finding"))
                     or "finding").replace(" ", "_").upper()
        filename = f"DISCLOSURE_{i:02d}_{safe_name}.md"
        with open_utf8(disclosures_dir / filename, "w") as f:
            f.write(disclosure)
        print(f"  -> {disclosures_dir / filename}")


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python generator.py <pipeline_output.json> <output_dir>")
        sys.exit(1)

    generate_all(sys.argv[1], sys.argv[2])
    print("Done.")
