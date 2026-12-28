"""
Verification wrapper (Stage 2 attacker simulation).

Wraps FindingVerifier to run Stage 2 verification on Stage 1 results.
Only verifies findings classified as vulnerable or bypassable.

Checkpoints are always enabled. Per-finding results are saved to
``{output_dir}/verify_checkpoints/`` so interrupted runs can resume.
On successful completion the checkpoint dir is removed.
"""

import os
import sys
from pathlib import Path

from core.schemas import VerifyResult
from core.verdict_taxonomy import (FINDING_VERDICT_ORDER, coerce_cwe_id,
                                   fold_legacy_finding)
from core import tracking
from core.checkpoint import StepCheckpoint
from core.progress import ProgressReporter

from utilities.llm_client import get_global_tracker
from utilities.llm import (
    PhaseRegistry,
    build_phase_registry,
    load_config_file,
    resolve_llm_config,
)
from utilities.file_io import normalize_results, read_json, write_json
from utilities.finding_verifier import (
    FindingVerifier,
    MAX_TOKENS_PER_RESPONSE,
    MAX_PROMPT_CHARS,
    MAX_TOOL_RESULT_CHARS,
)
from utilities.agentic_enhancer.repository_index import load_index_from_file

# Import application context (optional)
try:
    # ApplicationContext is the availability probe's residue — load_context
    # alone proves the module imports (the try/except stays honest)
    from context.application_context import load_context
    HAS_APP_CONTEXT = True
except ImportError:
    HAS_APP_CONTEXT = False
    load_context = None


def _verify_template_texts():
    """#621: verify's checkpoint template identity — the renderers whose
    digests form ``templates_sha``.

    Master folded ONLY the static SYSTEM prompt; the user template's builtin
    personas (and the CLI local-access rule) were never hashed, so a resumed
    scan adopted verdicts rendered under a superseded persona — the exact
    blind spot of #621's fix. The two DIRECT renders render with
    ``app_context=None`` (backend_identity doctrine: per-scan LLM output
    never enters the key); the remaining members are the module constants and
    frozen-fixture renders the None render cannot reach — the two non-None
    user-prompt personas, the three system-prompt context arms, and the
    context-block and full-prompt renders over four frozen fixtures (the
    fixture prompts also carry the ROUTING: a discriminator edit that
    re-routes a fixture re-pays verify, closing the "the persona existed but
    was never selected" half of #621 for future edits).
    """
    from prompts.verification_prompts import (
        get_verification_system_prompt,
        get_verification_prompt,
        PERSONA_REMOTE_ONLY,
        PERSONA_UNTRUSTED_INPUT,
        SYSTEM_ARM_THREAT_MODEL,
        SYSTEM_ARM_REMOTE_ONLY,
        SYSTEM_ARM_UNTRUSTED_INPUT,
        _builtin_context_digest_renders,
        _builtin_persona_digest_renders,
    )
    return [
        lambda: get_verification_system_prompt(None),
        lambda: get_verification_prompt(
            code="", finding="", attack_vector="", reasoning="",
            app_context=None),
        lambda: PERSONA_REMOTE_ONLY,
        lambda: PERSONA_UNTRUSTED_INPUT,
        lambda: SYSTEM_ARM_THREAT_MODEL,
        lambda: SYSTEM_ARM_REMOTE_ONLY,
        lambda: SYSTEM_ARM_UNTRUSTED_INPUT,
        lambda: "\x00".join(_builtin_context_digest_renders()),
        lambda: "\x00".join(_builtin_persona_digest_renders()),
    ]


# #743: the enhance classifications that DISAGREE with a Stage-1 SAFE —
# the enum's "the unit is exploitable / vulnerable-internal" values
# (context_enhancer's classification vocabulary: exploitable |
# vulnerable_internal | security_control | neutral | unknown).
_SAFE_DISAGREEMENT_CLASSIFICATIONS = frozenset({
    "exploitable", "vulnerable_internal"})


def stage2_candidates(all_results: list) -> list:
    """#744: the Stage-2 admission filter.

    Admits every vulnerable/bypassable row, plus an INCONCLUSIVE row that
    CARRIES a concrete claim — ``cwe_id`` (a non-zero int) or
    ``attack_vector`` (a non-empty string). A bare inconclusive (no claim
    artifacts) stays out: the campaign's shape ("a claim made, proof
    incomplete" vs "no claim") is exactly the distinction the issue names,
    and the producer-side definition (#744's prompt block) now instructs
    the model to fill the claim artifacts when it has a concrete suspect.

    #743: the classification-disagreement arm. A SAFE row whose result
    carries an enhance classification of ``exploitable`` or
    ``vulnerable_internal`` is the enhancer's own DISAGREEMENT with
    Stage 1 — two stages looked at the same unit and one said "safe"
    while the other said "exploitable". The issue's ruling: those rows
    enter Stage 2 (a SAFE rationale resting on a factually false claim
    about the code is otherwise never re-examined — Stage 2 read only
    vulnerable/bypassable rows, and the consistency pass fired only on
    mixed-verdict groups; the corpus: 36 SAFE rows carried
    exploitable(20)/vulnerable_internal(16)). ``security_control`` and
    ``neutral`` AGREE with safe; ``unknown`` carries no claim — the arm
    admits exactly the two disagreement values. The stamp is
    agentic-mode today (analysis_core writes it on the result row; the
    single-shot path carries none), so the arm's scope is the agentic
    corpus.
    """
    out = []
    for r in all_results:
        verdict = fold_legacy_finding(
            str(r.get("finding") or r.get("verdict", "")).lower())
        if verdict in ("vulnerable", "bypassable"):
            out.append(r)
            continue
        if verdict == "safe":
            # #743: the classification-disagreement arm (see the
            # docstring above) — the two enhance values that mean "the
            # enhancer says this unit is NOT safe".
            cls = r.get("security_classification")
            if (isinstance(cls, str)
                    and cls.strip() in _SAFE_DISAGREEMENT_CLASSIFICATIONS):
                out.append(r)
            continue
        if verdict == "inconclusive":
            # #744 (the r1-F2 catch): cwe_id is MODEL-SUPPLIED and stored
            # verbatim — a string "918" (or "CWE-918") is exactly the
            # fa15/fa16 trust-boundary class; coerce like the reporter's
            # own finding_identity_key does, never trust the type.
            has_cwe = coerce_cwe_id(r.get("cwe_id")) != 0
            vector = r.get("attack_vector")
            has_vector = isinstance(vector, str) and vector.strip() != ""
            if has_cwe or has_vector:
                out.append(r)
    return out


# #743 (the T1-r3 catch): the scanner's Stage-2 GATE predicate — the
# admission filter's authority, not the raw vulnerable/bypassable count.
# A scan where Stage 1 marked every unit SAFE (the #743 headline shape:
# the all-SAFE corpus where the enhancer's classification disagreement is
# the ONLY second look) has a zero vulnerable/bypassable count while the
# stage2_candidates set is non-empty (the classification-disagreement
# rows — and #830's claim-carrying inconclusive rows, the same hole on
# the same rails); gating Stage 2 on the raw count alone skipped it.
def stage2_gate_open(metrics, rows: list) -> bool:
    """#743: True when Stage 2 has anything to examine — a Stage-1
    positive (vulnerable/bypassable) OR a non-empty admission set."""
    if (getattr(metrics, "vulnerable", 0) > 0
            or getattr(metrics, "bypassable", 0) > 0):
        return True
    return bool(stage2_candidates(rows))


def run_verification(
    results_path: str,
    output_dir: str,
    analyzer_output_path: str,
    app_context_path: str | None = None,
    repo_path: str | None = None,
    workers: int = 8,
    checkpoint_path: str | None = None,
    backoff_seconds: int = 30,
    registry: PhaseRegistry | None = None,
    llm_config_name: str | None = None,
) -> VerifyResult:
    """Run Stage 2 attacker-simulation verification on Stage 1 results.

    Stage-2 candidates are verified: every ``vulnerable``/``bypassable`` finding, plus — #744 — an ``inconclusive`` row carrying a concrete claim,
    plus — #743 — a ``safe`` row whose enhance classification
    (``exploitable``/``vulnerable_internal``) disagrees with the Stage-1 verdict.
    Results are written to ``results_verified.json`` in *output_dir*.

    Checkpoints are always enabled. Per-finding verification results are
    saved to ``{output_dir}/verify_checkpoints/`` so interrupted runs
    resume automatically.

    Args:
        results_path: Path to ``results.json`` from the analyze step.
        output_dir: Directory to write ``results_verified.json``.
        analyzer_output_path: Path to ``analyzer_output.json`` (required for
            repository index / tool use).
        app_context_path: Optional path to ``application_context.json``.
        repo_path: Optional path to the repository root (passed to index).
        checkpoint_path: Path to checkpoint directory. If None, auto-derived
            from output_dir.
        workers: Number of parallel workers (default: 8).
        backoff_seconds: Seconds to wait on rate limit before retry (default: 30).

    Returns:
        VerifyResult with paths, counts, and usage info.
    """
    # #214: snapshot cumulative usage at phase start so the "Stage 2" summary
    # below reports this phase's delta, not every prior phase's total.
    # #281: MUTABLE holder — verify_batch's checkpoint-restore injects the
    # prior session's usage into the tracker AFTER this snapshot; the
    # injection site refreshes the holder so the delta below counts only
    # the CURRENT session's calls (calls exclude restored units, so
    # tokens/cost must too — the internally-consistent line #214 promised).
    _phase_baseline = {"usage": tracking.get_usage()}
    os.makedirs(output_dir, exist_ok=True)

    # Configure global rate limiter
    from utilities.rate_limiter import configure_rate_limiter
    configure_rate_limiter(backoff_seconds=float(backoff_seconds))

    # Set up checkpoint
    if checkpoint_path is None:
        checkpoint_path = os.path.join(output_dir, "verify_checkpoints")
    checkpoint = StepCheckpoint("Verify", output_dir)
    checkpoint.dir = checkpoint_path

    # Load Stage 1 results
    print(f"[Verify] Loading results: {results_path}", file=sys.stderr)
    experiment = read_json(results_path)
    # fa17 TRUST BOUNDARY: `results` is model-supplied; drop non-dict elements
    # once here so the vulnerable_results filter below (and every downstream
    # r.get()) is safe. Verify runs BEFORE report, so this is the first place a
    # poisoned result would crash — normalizing per-loop missed it (fa15/fa16).
    normalize_results(experiment)
    all_results = experiment.get("results", [])
    code_by_route = experiment.get("code_by_route", {})

    # Filter to vulnerable/bypassable, plus the #744 escalation: an
    # INCONCLUSIVE row that CARRIES a concrete claim (cwe_id or
    # attack_vector present) is a vulnerable-candidate — "claim I could
    # not finish" is not "no claim", and the campaign's three such rows
    # each asserted a concrete sink the filter could not tell apart.
    vulnerable_results = stage2_candidates(all_results)

    # #744: stamp the ESCALATED rows' origin — the verifier's disagreement
    # branch (and the consistency pass) overwrite ``finding`` with the Stage-2
    # outcome, so the origin must be its own key before the batch runs; the
    # envelope's retirement (the r1-F1 fix) reads it after the batch.
    # #743: the stamp generalizes to the SAFE-disagreement origin — the
    # same retirement rails read it (the safe-origin arm).
    for _r in vulnerable_results:
        _v = fold_legacy_finding(
            str(_r.get("finding") or _r.get("verdict", "")).lower())
        if _v in ("inconclusive", "safe"):
            _r["stage1_finding"] = _v

    findings_input = len(vulnerable_results)
    print(f"[Verify] {findings_input} Stage-2 candidate findings to verify "
          f"(out of {len(all_results)} total)", file=sys.stderr)

    if findings_input == 0:
        # Nothing to verify — write empty verified results
        verified_path = os.path.join(output_dir, "results_verified.json")
        _write_verified_results(verified_path, experiment, all_results, [])
        return VerifyResult(
            verified_results_path=verified_path,
            findings_input=0,
            findings_verified=0,
            agreed=0,
            disagreed=0,
            disagreed_inconclusive=0,
            disagreed_protected=0,
            confirmed_vulnerabilities=0,
            # #302: the denominator survives the zero-findings early return —
            # a clean scan's scope statement is "adjudicated 0 of N", never
            # "0 of 0" beside total_units=N in the same artifact.
            units_analyzed_total=len(all_results),
            downgraded=0,
            upgraded=0,
            usage=tracking.get_usage(),
        )

    # Build repository index
    if not analyzer_output_path or not os.path.exists(analyzer_output_path):
        raise FileNotFoundError(
            f"analyzer_output.json is required for Stage 2 verification: "
            f"{analyzer_output_path}"
        )

    print(f"[Verify] Loading repository index...", file=sys.stderr)
    index = load_index_from_file(analyzer_output_path, repo_path)
    print(f"  Index loaded: {len(index.functions)} functions", file=sys.stderr)

    # Load application context if provided
    app_context = None
    if app_context_path and HAS_APP_CONTEXT and os.path.exists(app_context_path):
        app_context = load_context(Path(app_context_path))
        print(f"[Verify] App context: {app_context.application_type}", file=sys.stderr)
    # #621: the attacker-model descriptor stamped on the verify result at
    # verify time — the summary's server-rendered Methodology reads it
    # verbatim (single producer: the same selector the prompts consume).
    # Always stamped: a verify with NO context renders the unknown-target
    # persona (#720), and the "no_context" descriptor is the honest record of it.
    from prompts.verification_prompts import attacker_model_descriptor
    attacker_model = attacker_model_descriptor(app_context)

    # If no code_by_route in experiment file, build from results
    if not code_by_route:
        code_by_route = _build_code_by_route(all_results)

    # Resolve the verify-phase binding from the registry.
    # Standalone-invocation path validates upfront; scanner-driven
    # calls trust the scanner's probe.
    if registry is None:
        from utilities.llm import probe_registry_or_raise

        cf = load_config_file()
        registry = build_phase_registry(cf, resolve_llm_config(cf, llm_config_name))
        probe_registry_or_raise(registry)
    verify_binding = registry.get("verify")
    print(f"[Verify] Provider: {verify_binding.provider_name}, Model: {verify_binding.model}", file=sys.stderr)

    # I2 adopt gate. Runs AFTER the checkpoint.dir override above (line ~88 sets
    # ``verify_checkpoints``, not the StepCheckpoint default) and BEFORE
    # verify_batch's checkpoint.load(), so a backend swap archives the stale
    # verify checkpoints aside instead of adopting them. The verify templates
    # are rendered with app_context=None (backend_identity doctrine; #621
    # folded the user template's None render + the persona constants in via
    # _verify_template_texts — a template change now re-pays verify, the
    # documented policy for template changes). The producing analyze
    # run's fingerprint is folded into verify's KEY: a verify checkpoint written
    # against analyze run A is NOT adopted once results.json carries analyze run
    # B (a model swap). This closes the finding where verify adopts a stale
    # checkpoint and ``finding_verifier.py`` ``r["finding"] = cp_data["finding"]``
    # overwrites the fresh Stage-1 verdict.
    from core.backend_identity import fingerprint_for_binding, render_template_texts
    _verify_texts = render_template_texts(_verify_template_texts())
    checkpoint.sync_identity(fingerprint_for_binding(
        verify_binding, _verify_texts,
        extra_key={
            "analyze_fingerprint": experiment.get("analyze_fingerprint"),
            # #546: the context's deterministic-derivation identity — a
            # standalone verify can be given a different --app-context than
            # analyze used; the fold keeps the family's keys consistent.
            **({"ctx_sources_sha256":
                    getattr(app_context, "source_sha256", None)}
               if getattr(app_context, "source_sha256", None) else {}),
            # #287: the verify phase's generation budget is part of its
            # checkpoint identity — a budget change invalidates verify
            # checkpoints specifically (no scheme bump; the extra_key
            # mechanism is the pre-existing plumbing).
            "gen_params": {"max_tokens": MAX_TOKENS_PER_RESPONSE},
            # Union-diff checkpoint (20 submitted, 2026-08-29): #291's input
            # caps are part of the verify conversation's identity exactly
            # like the output budget — a resumed run must not adopt
            # checkpoints produced under uncapped-input semantics (the same
            # silent-staleness class #285/#286/#287 closed for errors and
            # generation params).
            "input_caps": {
                "max_prompt_chars": MAX_PROMPT_CHARS,
                "max_tool_result_chars": MAX_TOOL_RESULT_CHARS,
            },
        }))

    # Run Stage 2 verification via verify_batch
    tracker = get_global_tracker()
    verifier = FindingVerifier(
        index=index,
        binding=verify_binding,
        tracker=tracker,
        verbose=False,
        app_context=app_context,
    )

    print(f"[Verify] Running Stage 2 attacker simulation on {findings_input} findings...",
          file=sys.stderr)

    # Set up progress reporter
    # #685: as in enhancer.py — the step-scoped cost lines read the same
    # mutable phase holder, so they inherit the #281 post-injection refresh.
    progress = ProgressReporter("Verify", findings_input, tracker=tracker,
                                cost_baseline=_phase_baseline)

    def _on_finding_done(unit_id: str, detail: str, unit_elapsed: float):
        progress.report(
            unit_label=unit_id,
            detail=detail,
            unit_elapsed=unit_elapsed,
        )

    def _on_restored(count: int):
        # #218: rebase BOTH the counter and the session baseline, else the
        # restored units dilute the per-unit rate (Enhance/Verify learn the
        # restored count here, not via the `completed=` constructor arg).
        progress.mark_restored(count)

    try:
        verified_results = verifier.verify_batch(
            vulnerable_results, code_by_route,
            progress_callback=_on_finding_done,
            workers=workers,
            checkpoint=checkpoint,
            restored_callback=_on_restored,
            phase_baseline=_phase_baseline,
        )
    except Exception as e:
        print(f"[Verify] ERROR during batch verification: {e}", file=sys.stderr)
        raise

    progress.finish()

    # Count outcomes (see _count_verification_outcomes for the bucketing rules).
    _counts = _count_verification_outcomes(verified_results)
    agreed = _counts["agreed"]
    disagreed = _counts["disagreed"]
    confirmed_vulnerabilities = _counts["confirmed_vulnerabilities"]
    needs_review = _counts["needs_review"]
    error_count = _counts["error_count"]

    print(f"\n[Verify] Results: {agreed} agreed, {disagreed} disagreed to safe "
          f"({_counts['disagreed_inconclusive']} to inconclusive, "
          f"{_counts['disagreed_protected']} to protected), "
          f"{needs_review} need manual review, "
          f"{confirmed_vulnerabilities} confirmed vulnerabilities", file=sys.stderr)
    if error_count:
        print(f"[Verify] Errors: {error_count}", file=sys.stderr)
    # #212: adjudication COVERAGE headline — the denominator was invisible
    # without reading results_verified.json (a reporter measured 41/223
    # adjudicated and nothing human-facing said so). Deterministic; the
    # refused count is DERIVED at print time (see helper docstring).
    coverage_line = _adjudication_coverage_line(
        counts=_counts, verified_results=verified_results,
        candidates_total=len(vulnerable_results))
    print(f"[Verify] Coverage: {coverage_line}", file=sys.stderr)

    # Checkpoints are preserved as a permanent artifact alongside results
    # (final summary with phase="done" is written inside verify_batch).

    tracking.log_usage("Stage 2", _phase_baseline["usage"])

    # Merge verified results back into the full result set
    merged_results = []
    verified_lookup = {
        (r.get("unit_id") or r.get("route_key")): r for r in verified_results
    }

    for r in all_results:
        key = r.get("unit_id") or r.get("route_key")
        if key in verified_lookup:
            merged_results.append(verified_lookup[key])
        else:
            merged_results.append(r)

    # Write results_verified.json
    verified_path = os.path.join(output_dir, "results_verified.json")
    _write_verified_results(verified_path, experiment, merged_results, verified_results)

    print(f"[Verify] Verified results written to {verified_path}", file=sys.stderr)

    return VerifyResult(
        verified_results_path=verified_path,
        findings_input=findings_input,
        findings_verified=len(verified_results),
        agreed=agreed,
        disagreed=disagreed,
        disagreed_inconclusive=_counts["disagreed_inconclusive"],
        # #622: the protected-correction sibling — threaded to
        # metrics.protected, never folded into safe.
        disagreed_protected=_counts["disagreed_protected"],
        # #681: the consistency-rewrite destinations — threaded to the
        # scanner envelope's folds (the sum-to-total property).
        consistency_protected=_counts["consistency_protected"],
        consistency_safe=_counts["consistency_safe"],
        consistency_inconclusive=_counts["consistency_inconclusive"],
        # #744 (the r1-F1 fix): the escalated rows Stage 2 moved out of
        # inconclusive — the envelope retires their Stage-1 count.
        escalated_inconclusive_moved=_counts.get(
            "escalated_inconclusive_moved", 0),
        # #743: the SAFE-disagreement rows Stage 2 moved out of safe —
        # the same retirement for the safe origin (the envelope's safe
        # line subtracts it; the sum-to-total partition).
        escalated_safe_moved=_counts.get("escalated_safe_moved", 0),
        confirmed_vulnerabilities=confirmed_vulnerabilities,
        needs_review=needs_review,
        error_count=error_count,
        # #302: the scope — M is every analyzed unit; only N
        # (findings_input, the Stage-1 positives) entered adjudication.
        units_analyzed_total=len(all_results),
        downgraded=_counts.get("downgraded", 0),
        upgraded=_counts.get("upgraded", 0),
        usage=tracking.get_usage(),
        # #621: the descriptor the summary renders verbatim (None when no
        # context existed — the honest absence, rendered "not recorded").
        attacker_model=attacker_model,
    )


_REFUSAL_MARKER = "refused the request"


def _adjudication_coverage_line(*, counts: dict, verified_results: list,
                                candidates_total: int) -> str:
    """#212: one deterministic human-facing adjudication-coverage line.

    ``Adjudicated X/Y (Z%)`` where X = completed adjudications = every
    verified result minus needs_review minus errors (NOT merely agreed +
    disagreed: a disagreement whose corrected finding is STILL vulnerable/
    bypassable is bucketed ``confirmed_vulnerabilities`` only by
    ``_count_verification_outcomes``, and dropping it would understate the
    exact metric #212 was filed over), Y = Stage-2 candidates in.
    ``refused`` is DERIVED AT PRINT TIME by matching the typed refusal
    marker ("refused the request" — aligned across the adapter families:
    anthropic, openai chat/responses/nested-part, google, openrouter-403)
    in the stored per-result error strings, and is a SUBSET of ``errored``
    (printed as such — the buckets are not additive). Deliberately NOT a
    persisted bucket (a new VerifyResult/schema field would be #284's
    territory and a schema surface).
    Reconciliation: the completed-adjudication buckets — agreed + disagreed +
    confirmed-still-vulnerable + reclassified-inconclusive (#509) +
    reclassified-protected (#622) — sum EXACTLY to the headline numerator
    ``adjudicated``; ``errored`` and ``needs_review`` are the EXCLUDED
    remainder (subtracted from the verified pool to form the numerator X;
    they remain in the denominator Y, the Stage-2 candidates in).
    """
    adjudicated = len(verified_results) - counts["needs_review"] - counts["error_count"]
    refused = sum(
        1 for r in verified_results
        if r.get("error") and _REFUSAL_MARKER in str(r["error"]).lower()
    )
    # A disagreement whose corrected finding is STILL vulnerable lands in
    # ``confirmed_vulnerabilities`` only — count it here so the listed
    # buckets sum EXACTLY to the headline numerator (reconciliation).
    confirmed_only = sum(
        1 for r in verified_results
        if not r.get("error")
        and (verification := r.get("verification", {}))
        and not verification.get("incomplete")
        and not verification.get("agree", False)
        and str(r.get("finding") or r.get("verdict", "")).lower()
        in ("vulnerable", "bypassable")
    )
    pct = (100 * adjudicated / candidates_total) if candidates_total else 0
    # Human form: integer when exact ("40%"), one decimal when not ("18.4%").
    pct_str = f"{pct:.1f}".rstrip("0").rstrip(".") or "0"
    return (
        f"Adjudicated {adjudicated}/{candidates_total} ({pct_str}%): "
        f"agreed {counts['agreed']}, disagreed {counts['disagreed']}, "
        f"confirmed-still-vulnerable {confirmed_only}, "
        f"reclassified-inconclusive {counts['disagreed_inconclusive']}, "
        f"reclassified-protected {counts['disagreed_protected']}, "
        f"errored {counts['error_count']} (incl. refused {refused}), "
        f"needs_review {counts['needs_review']}"
    )


def _count_verification_outcomes(verified_results: list) -> dict:
    """Bucket verified results into agreed / disagreed / needs_review / error.

    PR #69 F5/L4 — the buckets are mutually exclusive and, crucially,
    keep "incomplete" and "errored" findings OUT of the path that the scanner
    later folds into ``safe`` (``safe += disagreed``):

      * ``error``        — ``result["error"]`` is set (adapter raised; L4). The
                           verification could not run; never read as safe.
      * ``needs_review`` — verification ran but could NOT COMPLETE
                           (``verification.incomplete``). A preserved Stage-1
                           potential vuln awaiting manual triage.
      * ``agreed``       — Stage 2 completed and agreed; if the final finding is
                           vulnerable/bypassable it is a confirmed vulnerability.
      * ``disagreed``    — Stage 2 completed and actively disagreed with a
                           corrected verdict of ``safe`` (the residual arm).
                           ONLY this bucket is safe to fold into ``safe``
                           downstream. #679: an unrecognised verdict string
                           NO LONGER lands here — it reaches ``error_count``
                           before the agreement arms (a garbage corrected
                           verdict is a visible error, never a safe fold).
      * ``disagreed_inconclusive`` — #509/#510: the corrected finding is
                           ``inconclusive`` — threaded to metrics.inconclusive,
                           never folded into safe.
      * ``disagreed_protected`` — #622: the corrected finding is ``protected``
                           (protected-by-controls — materially different from
                           inherently-safe code). Threaded to
                           metrics.protected, never folded into safe.
    """
    counts = {
        "agreed": 0,
        "disagreed": 0,
        # #509: disagreements whose corrected finding is ``inconclusive`` —
        # threaded to metrics.inconclusive, never folded into safe.
        "disagreed_inconclusive": 0,
        # #622: disagreements whose corrected finding is ``protected`` —
        # threaded to metrics.protected, never folded into safe.
        "disagreed_protected": 0,
        # #681: the consistency-rewrite buckets (by destination) — the
        # agreed rows the post-batch consistency pass rewrote reach their
        # own buckets so the scanner envelope can fold them (previously
        # the row counted `agreed` only and NO envelope column received
        # its destination: the envelope said protected=0 while the
        # recount said protected=1 — two numbers, three surfaces).
        "consistency_protected": 0,
        "consistency_safe": 0,
        "consistency_inconclusive": 0,
        "needs_review": 0,
        "confirmed_vulnerabilities": 0,
        "error_count": 0,
        # #302: the direction of Stage-2 changes — the artifacts must show
        # it rather than leave it inferable from raw records. (#744
        # superseded the 'only Stage-1 positives enter' half: the
        # claim-carrying inconclusive rows now join the candidates; the
        # direction REPORTING — downgraded/upgraded — is unchanged.)
        "downgraded": 0,
        "upgraded": 0,
        # #744 (the r1-F1 catch): the escalated-inconclusive ORIGIN count
        # whose Stage-2 adjudication MOVED it out of inconclusive — the
        # envelope must retire the Stage-1 count for these rows (they are
        # re-bucketed by Stage 2's outcome: confirmed/disagreed/consistency
        # already count them); without the subtraction the sum-to-total
        # partition over-sums by exactly the moved count (the #681 class).
        "escalated_inconclusive_moved": 0,
        # #743: the escalated-SAFE ORIGIN count whose Stage-2 adjudication
        # MOVED it out of safe — the same retirement for the #743 origin
        # (the envelope's safe line retires the Stage-1 count; the
        # destination buckets — confirmed/disagreed_*/error_count —
        # already count the row; without the subtraction the
        # sum-to-total partition over-sums by exactly the moved count).
        "escalated_safe_moved": 0,
    }
    for r in verified_results:
        # #744 (the r2-1 catch): the origin check runs BEFORE the error arm —
        # an escalated row whose Stage-2 adapter RAISED is re-bucketed as an
        # error, and the envelope must still retire its Stage-1 inconclusive
        # count (the error continue fired first and the retirement never
        # happened: sum=4/total=3 on the error outcome).
        _origin_early = fold_legacy_finding(
            str(r.get("stage1_finding")
                or (r.get("verification", {}) or {}).get("stage1_verdict")
                or "").lower())
        _finding_early = fold_legacy_finding(
            str(r.get("finding") or r.get("verdict", "")).lower())
        # the T1-r1 F1 catch (FAM-REPORT-2, EXECUTED through the real
        # finding_verifier): a finish that AGREES but truncates mid-answer
        # is flipped by the parse (finding_verifier's FAM-REPORT-2 block)
        # to agree=False + correct_finding=<the more-severe verdict> +
        # incomplete=True, and the result assembly propagates
        # finding=correct_finding — an INCOMPLETE-UPGRADE. The row lands in
        # needs_review (a SIDE metric, not an envelope column), so an
        # origin-retirement that fires on the moved ``finding`` alone
        # under-sums the #681 partition by exactly one. The gate below:
        # the retirement fires on ERROR unconditionally (the r3-1/r4-1
        # precedence — the except arm surfaces error=… AND the minimal
        # incomplete dict, and the error re-buckets the row into
        # error_count, an envelope column), and on a REAL move only when
        # the row is NOT incomplete.
        _incomplete_early = bool(
            (r.get("verification") or {}).get("incomplete"))
        # #744 (the r3-1 catch): an escalated row that ERRORED retires its
        # Stage-1 inconclusive count UNCONDITIONALLY — the except arm never
        # touches ``finding`` (the row keeps finding=='inconclusive'), so
        # the finding!=inconclusive clause skipped it and the error outcome
        # still over-summed (sum=4/total=3 through the real _verify_one).
        if _origin_early == "inconclusive" and (
                bool(r.get("error")) or (
                    not _incomplete_early
                    and _finding_early != "inconclusive"
                    and _finding_early != "")):
            # #744 (the r4-1 catch): an OFF-ENUM rewrite ('Probably Fine' —
            # the #679 class, written verbatim by the disagree branch) also
            # retires: the #679 arm re-buckets it to error_count, so the
            # in-FINDING_VERDICT_ORDER clause skipped it and the sum
            # over-ran (sum=4/total=3). Retirement = origin inconclusive +
            # (errored OR re-bucketed anywhere — on-enum or off).
            counts["escalated_inconclusive_moved"] += 1
        # #743: the SAFE-origin sibling — a Stage-2 candidate admitted by
        # the classification-disagreement arm retires its Stage-1 safe
        # count when Stage 2 MOVES it out of safe: errored (the error
        # re-buckets it, r3-1's lesson carries over verbatim), rewritten
        # to any other verdict (on-enum or off — r4-1's lesson), but NOT
        # when it lands back on safe (agree, or a self-contradictory
        # disagree-to-safe drift row): the envelope's base term then
        # already holds it and the destination buckets add nothing. The
        # T1-r1 F1 gate (see _incomplete_early above) applies verbatim:
        # the FAM-REPORT-2 incomplete-upgrade must NOT retire (needs_review
        # is a side metric — retiring under-sums the partition).
        if _origin_early == "safe" and (
                bool(r.get("error")) or (
                    not _incomplete_early
                    and _finding_early != "safe"
                    and _finding_early != "")):
            counts["escalated_safe_moved"] += 1
        if r.get("error"):
            counts["error_count"] += 1
            continue
        verification = r.get("verification", {})
        if verification.get("incomplete"):
            # Could not complete — needs manual review, NOT a disagreement.
            counts["needs_review"] += 1
            continue
        # #302: the canonical final finding — `finding` may have been
        # overwritten either by the verifier's disagreement branch OR by the
        # post-batch consistency pass (which mutates `finding` without
        # touching `verification.agree`), so the direction computation below
        # runs for BOTH branches: a consistency-driven change is as much a
        # Stage-2 change as a disagreement.
        finding = fold_legacy_finding(
            str(r.get("finding") or r.get("verdict", "")).lower())
        # #679: an off-enum corrected verdict ("Probably Fine", a typo, or a
        # model-drift spelling) is a VISIBLE ERROR, never a plain
        # disagreement — the scanner folds plain ``disagreed`` into ``safe``
        # (the false-clean: every surface would read the unit as safe while
        # the recount says error). The check precedes the agreement arms:
        # agreed-or-not, an unparseable finding cannot be classified.
        if finding not in FINDING_VERDICT_ORDER and finding != "":
            counts["error_count"] += 1
            continue
        if verification.get("agree", False):
            counts["agreed"] += 1
            if finding in ("vulnerable", "bypassable"):
                counts["confirmed_vulnerabilities"] += 1
            # #681: an agreed row the consistency pass REWROTE reaches its
            # destination bucket — the apply loop records the rewrite in
            # `consistency_update` (finding_verifier.py:1337) with agree
            # untouched (True), so the rewrite was invisible to every
            # envelope column (the analysis metrics counted the Stage-1
            # verdict; disagreed_* counts only agree=False rows). The
            # rewrite-to-vulnerable case is already counted as a confirmed
            # vulnerability above.
            _cu = r.get("consistency_update")
            if isinstance(_cu, dict) and _cu.get("to"):
                if finding == "protected":
                    counts["consistency_protected"] += 1
                elif finding == "safe":
                    counts["consistency_safe"] += 1
                elif finding == "inconclusive":
                    counts["consistency_inconclusive"] += 1
        else:
            # Stage 2 disagreed. finding_verifier has already written the
            # corrected verdict onto ``r["finding"]`` (= correct_finding). A
            # disagreement only folds into ``safe`` (``safe += disagreed``) when
            # that corrected verdict is itself non-vulnerable. If the verifier
            # disagreed but the finding is STILL vulnerable/bypassable (e.g.
            # vulnerable -> bypassable), it is a confirmed vulnerability, NOT
            # safe — counting it as ``disagreed`` would under-report the vuln.
            if finding in ("vulnerable", "bypassable"):
                counts["confirmed_vulnerabilities"] += 1
            elif finding == "inconclusive":
                # #509: the verifier disagreed AND could not confirm — the
                # corrected finding is ``inconclusive``. NOT a safe verdict
                # and NOT a generic disagreement: the scanner folds plain
                # ``disagreed`` into ``safe`` (safe += disagreed), which
                # would reclassify an explicitly-unconfirmable finding as
                # safe in the aggregate metrics. Its own bucket.
                # #744 (the r3-2 catch): an ESCALATED row landing here does
                # NOT increment — its Stage-1 inconclusive count is still
                # in the envelope's base term (the row's finding is
                # 'inconclusive' again, so the retirement correctly did NOT
                # fire), and the #509 add-on was designed for
                # vulnerable-origin rows (whose Stage-1 count the
                # confirmed_vulnerabilities replacement already dropped);
                # for an inconclusive origin it would double-count.
                # #743: a SAFE origin does NOT skip — its base term is the
                # safe line, not inconclusive, so landing here is a MOVE
                # safe→inconclusive: the retirement fired above (finding
                # != safe) and this arm is the row's destination (the
                # mirror of the vulnerable-origin replacement drop).
                if _origin_early != "inconclusive":
                    counts["disagreed_inconclusive"] += 1
            elif finding == "protected":
                # #622: the verifier disagreed and corrected the verdict to
                # ``protected`` — the unit is protected-by-controls,
                # materially different from inherently-safe code. Falling
                # through to the residual ``disagreed`` arm would (a) fold
                # it into ``safe`` at the scanner and (b) render it "false
                # positives eliminated" Go-side — losing the destination
                # category from every summary (#509 recorded the open
                # question; #510 fixed only the inconclusive sibling). Its
                # own bucket, threaded to metrics.protected.
                counts["disagreed_protected"] += 1
            else:
                # #743: a SAFE-origin row landing back on safe (the drift
                # shape agree=False + correct_finding=safe —
                # self-contradictory for an escalated safe row, but the
                # #679/#744 lessons say off-shape arrivals happen; an
                # actual agreement never reaches this arm, it is caught at
                # the agree branch above) keeps its Stage-1 count in the
                # envelope's base term; the plain disagreed add-on (whose
                # Stage-1 half is the vulnerable-origin replacement drop)
                # would double-count.
                if _origin_early != "safe":
                    counts["disagreed"] += 1
        # #302: direction. `verdict` is the UN-overwritten Stage-1 original;
        # FINDING_VERDICT_ORDER ranks severity (vulnerable first). A missing
        # original abstains — never guessed. Runs for agreed records too: the
        # consistency pass can change an agreed unit's finding (wave catch —
        # otherwise those changes silently escape the counters).
        original = str(r.get("verdict") or "").lower()
        if original in FINDING_VERDICT_ORDER and finding in FINDING_VERDICT_ORDER:
            oi = FINDING_VERDICT_ORDER.index(original)
            ci = FINDING_VERDICT_ORDER.index(finding)
            if ci > oi:
                counts["downgraded"] += 1
            elif ci < oi:
                counts["upgraded"] += 1
    return counts


def _write_verified_results(
    path: str,
    experiment: dict,
    merged_results: list,
    verified_only: list,
) -> None:
    """Write the verified results file."""
    output = {
        "dataset": experiment.get("dataset", ""),
        "model": experiment.get("model", ""),
        "timestamp": experiment.get("timestamp", ""),
        "verify": True,
        "metrics": experiment.get("metrics", {}),
        "results": merged_results,
        # Filter on the FINAL verdict (already updated by Stage 2 when it
        # disagrees), not the `agree` flag. Stage 2 may disagree on the
        # reason/CWE but still confirm the finding is vulnerable — those
        # must not be dropped.
        "confirmed_findings": [
            r for r in verified_only
            # Canonical read (matches :99 input filter): fall back to `verdict`.
            # NOTE (#284 wave review — deliberately UNCHANGED): this list is
            # the DISCLOSURE PIPELINE input, not a metrics bucket. Incomplete
            # and errored verifications are disclosure-ELIGIBLE (verdict
            # "unverified"/"error" both in DISCLOSURE_ELIGIBLE — the #69
            # F4/F5 fail-safe + the #210 chain), so they MUST stay here even
            # though the metrics recount below classifies them into
            # needs_review/errors. The two consumers disagree BY DESIGN.
            if str(r.get("finding") or r.get("verdict", "")).lower()
            in ("vulnerable", "bypassable")
        ],
    }

    # Recount metrics after verification.
    # #284: classify on the SAME signals _count_verification_outcomes uses
    # — ``r.get("error")`` FIRST, then ``verification.incomplete`` — before
    # falling through to the verdict string. The old verdict-string recount
    # had no reachable errors path on real data (errored records keep their
    # Stage-1 ``finding: "vulnerable"`` — a value the verify error path
    # never overwrites), so 48 errored + 134 incomplete units on the
    # reporter's run landed in ``vulnerable``: "183 confirmed, 0 errors"
    # for a scan that confirmed 1 and could not finish 182. An errored or
    # incomplete unit must NEVER be counted as a confirmed vulnerability.
    counts = {
        "vulnerable": 0, "bypassable": 0, "inconclusive": 0,
        "protected": 0, "safe": 0, "errors": 0, "needs_review": 0,
    }
    for r in merged_results:
        if r.get("error"):
            counts["errors"] += 1
            continue
        verification = r.get("verification", {})
        if isinstance(verification, dict) and verification.get("incomplete"):
            counts["needs_review"] += 1
            continue
        # Canonical read: lowercase a PRESENT finding too (not only the
        # verdict/default), so a verdict-only result is classified correctly.
        # #623: the legacy INSUFFICIENT_CONTEXT value folds to inconclusive
        # here too (its analyze-side synonym — the same four-consumer
        # agreement; previously this ladder SILENTLY DROPPED the row: no
        # bucket matched and the elif caught only ERROR, so the #284
        # partition leaked it). The row's own values are never rewritten.
        finding = fold_legacy_finding(
            str(r.get("finding") or r.get("verdict") or "error").lower())
        if finding in counts:
            counts[finding] += 1
        elif r.get("verdict") == "ERROR" or finding == "error":
            # Retained (#284's correction): legacy/foreign records carrying
            # the uppercase ERROR verdict still bucket to errors. #623: the
            # half-stamped ``finding == "error"`` WITHOUT verdict == "ERROR"
            # joins them — _count_verdicts has handled exactly this twin
            # (analyzer.py) since #316/#324; leaving it dropped here was the
            # same silent-drop class this fix closes. NOTE: this elif also
            # flips the both-keys shape {verdict: ERROR, finding:
            # insufficient_context} from errors to inconclusive (the fold
            # runs first, finding-first like the analyzer's counter) —
            # resume still retries it (analyze_result_is_error is
            # verdict-first, ERROR wins), the documented transient class.
            counts["errors"] += 1
        else:
            # #623: the terminal else mirrors _count_verdicts' #427
            # catch-all — an unrecognized non-empty finding is a malformed
            # row, an ERROR in the metrics (never a silent drop); the #284
            # partition closes for every shape now.
            counts["errors"] += 1

    output["metrics"] = {"total": len(merged_results), **counts}

    write_json(path, output, ensure_ascii=False)
def _build_code_by_route(results: list) -> dict:
    """Build code_by_route from result entries (fallback)."""
    code_by_route = {}
    for r in results:
        route_key = r.get("route_key") or r.get("unit_id", "")
        code = r.get("code", "")
        if isinstance(code, dict):
            code = code.get("primary_code", "")
        if route_key and code:
            code_by_route[route_key] = code
    return code_by_route
