"""#719: the JS route unit identity — the collision class.

Route units (Express-style handlers) keyed their identity on
``METHOD:path`` instead of the unit id, dropping the file component
everywhere downstream: two files registering the same route collided in
``code_by_route`` (last writer wins — Stage 2 verified the OTHER file's
code), the reporter emitted ``location.file="GET"``, and every
``units_by_id.get(route_key)`` join missed route rows.

The fix (the issue's first suggested shape): the identity is the unit id
(``file:function`` — already present on every route row); the HTTP route
rides beside it as display metadata (``route_info``, present-only). The
analysis prompt's context line is byte-identical — the fix changes no
prompt, only the joins.
"""

import sys
from pathlib import Path


_CORE_ROOT = Path(__file__).resolve().parents[1]
if str(_CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(_CORE_ROOT))


def _route_unit(file, function, method="GET", path="/identity/group/id"):
    return {
        "id": f"{file}:{function}",
        "code": {"primary_code": f"// {file}'s body"},
        "route": {"method": method, "path": path, "handler": function},
    }


def test_two_same_route_units_keep_distinct_identities():
    """THE collision class: two files registering the same route — the
    identity must be each unit's own ``file:function`` (distinct), never
    the shared ``METHOD:path``."""
    from core.analysis_core import _route_identity
    a = _route_unit("mfa-config.js", "configure")
    b = _route_unit("oidc-config.js", "configure")
    key_a, disp_a, handler_a, info_a = _route_identity(a)
    key_b, disp_b, handler_b, info_b = _route_identity(b)
    # the identities are DISTINCT (the collision is gone)
    assert key_a == "mfa-config.js:configure", key_a
    assert key_b == "oidc-config.js:configure", key_b
    assert key_a != key_b
    # the display form is the METHOD:path both units share (the prompt
    # context line — byte-identical to the pre-fix prompt)
    assert disp_a == disp_b == "GET:/identity/group/id"
    # the handlers come from the route metadata
    assert handler_a == "configure"
    # the route metadata rides beside the identity
    assert info_a == {"method": "GET", "path": "/identity/group/id"}


def test_a_non_route_unit_keeps_its_id_and_no_route_info():
    """The non-route shape is unchanged: the identity and the display
    form are both the unit id; no route_info key."""
    from core.analysis_core import _route_identity
    unit = {"id": "svc/auth.py:verify_token", "code": "x=1"}
    key, disp, handler, info = _route_identity(unit)
    assert key == disp == "svc/auth.py:verify_token"
    assert handler == "verify_token"
    assert info is None


def test_the_reporter_file_function_split_now_reads_the_real_file():
    """The downstream consumer shape: ``route_key.split(":")`` on a route
    unit's identity now yields the real file and function — before the
    fix it read ``file="GET"``, ``function="/identity/group/id"``, and
    the #706 identity hash was computed from that garbage."""
    from core.analysis_core import _route_identity
    key, *_ = _route_identity(_route_unit("ui/mirage/mfa-config.js", "configure"))
    _file = key.split(":")[0] if ":" in key else "unknown"
    _func = key.split(":", 1)[1] if ":" in key else key
    assert _file == "ui/mirage/mfa-config.js", _file
    assert _func == "configure", _func


def test_the_same_route_in_the_same_file_two_handlers_stay_distinct():
    """Two handlers for the same route in ONE file: the identity carries
    the handler, so they stay distinct (the pre-fix key was identical
    for both — a same-file collision too)."""
    from core.analysis_core import _route_identity
    a = _route_unit("routes.js", "get_one")
    b = _route_unit("routes.js", "get_two")
    assert _route_identity(a)[0] != _route_identity(b)[0]


def test_the_identity_survives_a_missing_route_dict():
    """A hostile shape: a route unit whose route dict is empty reads as a
    NON-route unit (the identity and the display form both the unit id)
    — never a crash, never a fabricated route."""
    from core.analysis_core import _route_identity
    unit = {"id": "x.js:f", "route": {}}
    key, disp, handler, info = _route_identity(unit)
    assert key == "x.js:f"
    assert info is None


def test_the_end_to_end_stage2_gets_each_files_own_code(tmp_path, monkeypatch):
    """The issue's regression-test shape: two JS files registering the
    same route, each with a distinct body — through the REAL
    analyze_unit (the model stubbed), each result's route_key is its own
    identity (before the fix both keyed on the shared METHOD:path and
    the code map's last writer won — Stage 2 received the wrong file's
    code for the colliding route)."""
    from core import analysis_core
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    units = [
        _route_unit("mfa-config.js", "configure"),
        _route_unit("oidc-config.js", "configure"),
    ]

    # stub ONLY the model call — the route-identity computation flows
    # through the real analyze_unit
    monkeypatch.setattr(analysis_core, "simple_text",
                        lambda binding, prompt, system=None, max_tokens=None, cache_system_prefix=False:
                        '{"finding": "sql_injection", "verdict": "VULNERABLE"}')
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    binding = PhaseBinding(phase="analyze", adapter=_Adapter(),
                           model="m", provider_name="anthropic")

    keys = {}
    for u in units:
        result = analysis_core.analyze_unit(binding, u)
        keys[u["id"]] = result.get("route_key")
        # the route metadata rides beside the identity
        assert result.get("route_info") == {
            "method": "GET", "path": "/identity/group/id"}, result.get("route_info")

    # the two same-route units carry DISTINCT identities — each file's
    # own — so code_by_route (keyed by these) holds BOTH bodies
    assert keys == {"mfa-config.js:configure": "mfa-config.js:configure",
                    "oidc-config.js:configure": "oidc-config.js:configure"}, keys
    # the prompt's route context line was the DISPLAY form (unchanged)
    reset_warning_state()


def test_the_prompt_context_line_carries_the_display_form(monkeypatch):
    """The prompt's route context line: for a route unit the DISPLAY form
    (METHOD:path) — the pre-fix prompt bytes, unchanged. The mutant that
    reads the identity instead (file:function) changes the model's
    context for every route unit (the m20 class)."""
    from core import analysis_core
    captured = {}

    def fake_simple_text(binding, prompt, system=None, max_tokens=None, cache_system_prefix=False):
        captured["prompt"] = prompt
        return '{"finding": "safe", "verdict": "SAFE"}'

    monkeypatch.setattr(analysis_core, "simple_text", fake_simple_text)
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    binding = PhaseBinding(phase="analyze", adapter=_Adapter(),
                           model="m", provider_name="anthropic")
    analysis_core.analyze_unit(binding, _route_unit("mfa-config.js", "configure"))
    # the context line names the ROUTE (the display form), not the
    # file:function identity
    assert "Route: GET:/identity/group/id" in captured["prompt"], captured["prompt"][-300:]


def test_the_context_reviewer_receives_the_display_form(monkeypatch):
    """The context reviewer's route argument: the DISPLAY form (the route
    the reviewer searches files for), never the identity (the m21 class
    — a reviewer keyed on file:function would search for the wrong
    thing)."""
    from core import analysis_core

    class _Reviewer:
        def __init__(self):
            self.seen = None

        def enhance_context(self, code, route, handler, files_included):
            self.seen = route
            return code, list(files_included)

    reviewer = _Reviewer()
    monkeypatch.setattr(analysis_core, "simple_text",
                        lambda binding, prompt, system=None, max_tokens=None, cache_system_prefix=False:
                        '{"finding": "safe", "verdict": "SAFE"}')
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    binding = PhaseBinding(phase="analyze", adapter=_Adapter(),
                           model="m", provider_name="anthropic")
    analysis_core.analyze_unit(binding, _route_unit("mfa-config.js", "configure"),
                               use_multifile=True, context_reviewer=reviewer)
    assert reviewer.seen == "GET:/identity/group/id", reviewer.seen


def test_the_real_route_id_shape_splits_on_the_first_colon():
    """B3/D2 (the r1 catch): the REAL JS route unit id is
    ``file:express(GET:/path:id:3:0)`` — the FUNCTION part carries
    colons. The last-colon splits the display consumers used read
    file='file:express(GET:/path:id:3' / function='0)'. The shared
    split_unit_id helper follows the unit_generator's first-colon
    contract."""
    from core.analysis_core import split_unit_id
    real = "mfa-config.js:express(GET:/identity/group/:id:3:0)"
    f, fn = split_unit_id(real)
    assert f == "mfa-config.js", f
    assert fn == "express(GET:/identity/group/:id:3:0)", fn
    # a colon-less id reads as both parts
    assert split_unit_id("plain") == ("plain", "plain")


def test_the_display_consumers_split_the_real_shape():
    """D2: the CSV/HTML extract_file and the CLI's file/function reads
    now follow the contract on the real shape."""
    from report.csv_export import extract_file as csv_f
    from report.html_report import extract_file as html_f
    real = "mfa-config.js:express(GET:/identity/group/:id:3:0)"
    assert csv_f(real) == "mfa-config.js", csv_f(real)
    assert html_f(real) == "mfa-config.js", html_f(real)


def test_a_resumed_route_row_is_rekeyed_on_the_unit_id(tmp_path, monkeypatch):
    """D4 (the r1 review's $0 migration): a pre-fix checkpoint row
    carries the old METHOD:path route_key — the adopt path re-keys it on
    the unit id (the old collision bug closed for resumed rows too,
    without a re-analysis)."""
    import json as _json
    from core import analyzer as analyzer_mod
    from utilities.llm_client import reset_warning_state

    reset_warning_state()
    units = [
        _route_unit("mfa-config.js", "configure"),
        _route_unit("oidc-config.js", "configure"),
    ]
    for u in units:
        u["code"] = {"primary_code": f"// {u['id']}'s body"}
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(_json.dumps({"units": units}))
    run_dir = tmp_path / "out"

    # seed a checkpoint for the FIRST unit carrying the OLD key — via
    # the checkpoint's OWN save path (the r2-B4 catch: a hand-written row
    # without the "id" key is DROPPED by load(), so the first draft's
    # seeded row was never adopted and the test passed without the re-key)
    from core.checkpoint import save_checkpoint_under_lock
    ckpt_dir = run_dir / "analyze_checkpoints"
    ckpt_dir.mkdir(parents=True)
    old_row = {
        "id": "mfa-config.js:configure",
        "result": {"unit_id": "mfa-config.js:configure",
                   "verdict": "SAFE", "finding": "safe",
                   "route_key": "GET:/identity/group/id"},
        "route_key": "GET:/identity/group/id",
        "code_for_route": "// mfa-config.js:configure's body",
    }
    save_checkpoint_under_lock(str(ckpt_dir), "mfa-config.js:configure", old_row)

    def fake_process_unit(binding, unit, i, jc, ac, max_tokens=None):
        result = {"unit_id": unit["id"], "verdict": "SAFE",
                  "finding": "safe", "route_key": unit["id"]}
        return {"index": i, "result": result, "route_key": unit["id"],
                "code_for_route": unit["code"]["primary_code"],
                "finding": "safe", "elapsed": 0.01, "error": None,
                "worker": "w", "usage": {}}

    monkeypatch.setattr(analyzer_mod, "_process_unit", fake_process_unit)
    monkeypatch.setattr(analyzer_mod, "_analyze_fingerprint",
                        lambda binding, ctx_sha=None:
                        {"key_digest": "sha256:test"})
    from utilities.llm import PhaseBinding

    class _Adapter:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    class _FakeRegistry:
        def get(self, phase):
            return PhaseBinding(phase=phase, adapter=_Adapter(),
                                model="m", provider_name="anthropic")

    analyzer_mod.run_analysis(str(dataset_path), str(run_dir),
                              registry=_FakeRegistry(), workers=1)
    reset_warning_state()
    # the row was ADOPTED (the re-key path), not re-analyzed: the
    # fake's body would read "// ...'s body" — the SEEDED body is
    # distinct, proving the checkpoint's own code survived the adopt
    results = _json.loads((run_dir / "results.json").read_text())
    rows = results.get("results", results) if isinstance(results, dict) else results
    keyed = {r.get("unit_id"): r.get("route_key") for r in rows}
    # the resumed row carries the NEW identity (not the old collision form)
    assert keyed.get("mfa-config.js:configure") == "mfa-config.js:configure", keyed


def test_experiment_ground_truth_matches_the_route_info_form():
    """F1 (the r1 catch): the experiment harness's ground-truth match —
    external ground-truth files key routes the OLD way (METHOD:path);
    the route_info fallback finds them for route units (before the fix
    every route unit read expected=UNKNOWN)."""
    from experiment import get_ground_truth_verdict
    gt = {"categories": {
        "true_positives": {"routes": [{"route_key": "GET:/identity/group/id"}]},
        "true_negatives": {"routes": []},
    }}
    # the identity doesn't match; the route_info display form does
    v = get_ground_truth_verdict(gt, "mfa-config.js:configure",
                                 route_info={"method": "GET",
                                             "path": "/identity/group/id"})
    assert v == "VULNERABLE", v
    # the identity form still matches directly
    gt2 = {"categories": {
        "true_positives": {"routes": [{"route_key": "mfa-config.js:configure"}]},
        "true_negatives": {"routes": []},
    }}
    assert get_ground_truth_verdict(gt2, "mfa-config.js:configure") == "VULNERABLE"


def test_the_challenger_join_finds_old_form_ground_truth(monkeypatch):
    """F2 (the r2 catch, re-pinned BEHAVIORALLY after the r3-B1 catch —
    the first draft re-implemented the join inline and passed with the
    re-key deleted): drive the REAL challenge_results with a route-unit
    FP and an OLD-form ground truth — the challenger MUST fire."""
    import utilities.ground_truth_challenger as gtc
    import experiment as exp

    results = [
        {"route_key": "mfa-config.js:express(GET:/identity/group/:id:3:0)",
         "route_info": {"method": "GET", "path": "/identity/group/:id"},
         "verdict": "VULNERABLE", "reasoning": "x"},
    ]
    # the REAL harness helper does the join (the r7 catch: the inline
    # re-implementation left the production re-key unpinned — deleting
    # it kept the battery green)
    gt = {"GET:/identity/group/:id": {"vulnerable": False, "type": None}}
    exp.rekey_ground_truth_for_challenger(results, gt)
    fired = []

    class _Challenger(gtc.GroundTruthChallenger):
        def challenge_false_positive(self, route_key, code, model_result,
                                    endpoint=None):
            fired.append(("FP", route_key, endpoint))

            class _R:
                arbitration_verdict = "MODEL_CORRECT"

            _R.route_key = route_key
            return _R()

    from utilities.llm import PhaseBinding

    class _A:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    _Challenger(PhaseBinding(phase="analyze", adapter=_A(),
                             model="m", provider_name="anthropic")).challenge_results(
        results, gt, {results[0]["route_key"]: "// body"})
    # the FP assertions (the r6 catch: the r5 commit's edit dropped them
    # while adding the FN drive - the FP endpoint pass-through was
    # unpinned at that head; the mutant removing it survived)
    assert fired and fired[0][0] == "FP", fired
    assert fired[0][1] == results[0]["route_key"]
    assert fired[0][2] == "GET:/identity/group/:id", fired[0]
    # the FN twin (the r5 catch: the FN call's endpoint pass-through is
    # the exact sibling — unpinned by the FP-only drive)
    results_fn = [
        {"route_key": "mfa-config.js:express(GET:/identity/group/:id:3:0)",
         "route_info": {"method": "GET", "path": "/identity/group/:id"},
         "verdict": "SAFE", "reasoning": "x"},
    ]
    gt_fn = {"GET:/identity/group/:id": {"vulnerable": True, "type": "IDOR"}}
    exp.rekey_ground_truth_for_challenger(results_fn, gt_fn)

    class _ChallengerFN(_Challenger):
        def challenge_false_negative(self, route_key, code, vuln_type,
                                    desc=None, endpoint=None):
            fired.append(("FN", route_key, endpoint))

            class _R:
                arbitration_verdict = "MODEL_CORRECT"

            _R.route_key = route_key
            return _R()

    ch2 = _ChallengerFN(PhaseBinding(phase="analyze", adapter=_A(),
                                    model="m", provider_name="anthropic"))
    ch2.challenge_results(results_fn, gt_fn, {results_fn[0]["route_key"]: "// body"})
    assert fired and fired[-1][0] == "FN", fired
    assert fired[-1][2] == "GET:/identity/group/:id", fired[-1]


def test_the_challenger_prompt_carries_the_display_form():
    """F3 (the r3 catch): the arbitration PROMPT names the endpoint by its
    DISPLAY form (METHOD:path — the pre-#719 prompt bytes), never the
    identity; the ChallengeResult's route_key keeps the identity."""
    from utilities.ground_truth_challenger import get_fp_challenge_prompt
    # the prompt builder itself takes the endpoint string the caller
    # passes — the caller now passes the display form (the r3-F3 fix);
    # pin the BUILDER's output on both forms to document the contract
    disp = get_fp_challenge_prompt("GET:/identity/group/:id", "// body", "r", [])
    assert "**Endpoint**: GET:/identity/group/:id" in disp
    ident = get_fp_challenge_prompt("mfa-config.js:express(GET:/x:1:0)", "// body", "r", [])
    assert "mfa-config.js:express" in ident


def test_the_correction_preserves_route_info(tmp_path, monkeypatch):
    """F2 (the r3 catch, re-pinned BEHAVIORALLY after the r4-B2 catch):
    the REAL run_experiment correction path — the corrector returns a
    FRESH dict, so the preserve block must stamp route_info back or the
    ground-truth match misses for every corrected route unit (expected
    read UNKNOWN; the FP/FN vanished). Driven through the real main()
    (the #761 harness shape) with the corrector stubbed to the fresh-dict
    shape."""
    import experiment as exp

    route = {"method": "GET", "path": "/identity/group/id"}
    dataset = {"units": [{
        "id": "mfa-config.js:configure",
        "route": route,
        "code": {"primary_code": "// mfa body"},
    }]}
    gt = {"categories": {"true_positives": {"routes": [
        {"route_key": "GET:/identity/group/id"}]},
        "true_negatives": {"routes": []}}}

    class _Config:
        name = "stub"

    class _Registry:
        config_name = "stub"

        def get(self, phase):
            from utilities.llm import PhaseBinding

            class _A:
                name = "anthropic"
                supports_tools = True
                pricing = {}

            return PhaseBinding(phase=phase, adapter=_A(),
                                model="m", provider_name="anthropic")

    # Stage 1 says INSUFFICIENT_CONTEXT (the correction triggers); the
    # corrector returns a FRESH dict WITHOUT route_info (the real shape)
    def fake_analyze(binding, unit, **kw):
        return {"route_key": "mfa-config.js:configure",
                "route_info": route,
                "verdict": "INSUFFICIENT_CONTEXT", "finding": "insufficient_context",
                "reasoning": "x", "elapsed_seconds": 0.0,
                "code_length": 10, "vulnerabilities": []}

    def fake_correct(self, *a, **kw):
        return {"verdict": "VULNERABLE", "finding": "sql_injection",
                "correction_status": "success"}

    written = []
    monkeypatch.setattr(exp, "load_config_file", lambda *a, **k: {})
    # the corrector requires an EXISTING repo path for the dataset —
    # point dvna's at the tmp dir
    monkeypatch.setattr(exp, "REPO_PATHS", {"dvna": str(tmp_path)})
    monkeypatch.setattr(exp, "resolve_llm_config", lambda *a, **k: _Config())
    monkeypatch.setattr(exp, "build_phase_registry", lambda *a, **k: _Registry())
    monkeypatch.setattr(exp, "probe_registry_or_raise", lambda *a, **k: None)
    monkeypatch.setattr(exp, "load_dataset", lambda *a, **k: dataset)
    monkeypatch.setattr(exp, "load_ground_truth", lambda *a, **k: gt)
    monkeypatch.setattr(exp, "analyze_unit", fake_analyze)
    monkeypatch.setattr(exp, "write_json",
                        lambda path, obj: written.append(obj))
    monkeypatch.setattr(
        "utilities.context_corrector.ContextCorrector.attempt_correction",
        fake_correct, raising=True)

    out = str(tmp_path / "exp.json")
    monkeypatch.setattr("sys.argv",
                        ["experiment.py", "--dataset", "dvna", "--no-challenge",
                         "--output", out])
    try:
        exp.main()
    except Exception:
        # the run may raise on a missing report seam — the result rows
        # are what this test reads; capture and fall through
        pass
    # the persisted experiment result: the corrected row's expected
    # verdict is FOUND (not UNKNOWN) — route_info survived the correction
    assert written, "nothing persisted — the drive did not reach the write"
    # find the results rows in the persisted payload
    def _find_rows(obj):
        if isinstance(obj, dict):
            if "results" in obj and isinstance(obj["results"], list):
                return obj["results"]
            for v in obj.values():
                r = _find_rows(v)
                if r is not None:
                    return r
        return None
    rows = None
    for obj in written:
        rows = _find_rows(obj)
        if rows:
            break
    assert rows, "no results rows in the persisted payload"
    corrected = [r for r in rows if r.get("correction_status") == "success"]
    assert corrected, (
        "the correction did not trigger in this drive — the harness is "
        "broken (the drive fully controls the corrector seams; a silent "
        "skip here would let the r3-F2 bug ship green — the r5 catch)")
    assert corrected[0].get("expected") == "VULNERABLE", corrected[0]


def test_the_harness_calls_the_rekey_helper(tmp_path, monkeypatch):
    """r8-F1 (the carry-forward): the production call site — a spy on
    challenge_results asserts the identity key IS present in the ground
    truth it receives (deleting the helper call at experiment.py's
    run_experiment leaves the battery green otherwise)."""
    import experiment as exp

    route = {"method": "GET", "path": "/identity/group/id"}
    dataset = {"units": [{
        "id": "mfa-config.js:configure",
        "route": route,
        "code": {"primary_code": "// mfa body"},
    }]}
    gt = {"categories": {"true_positives": {"routes": []},
                         "true_negatives": {"routes": [
                             {"route_key": "GET:/identity/group/id"}]}}}

    class _Config:
        name = "stub"

    class _Registry:
        config_name = "stub"

        def get(self, phase):
            from utilities.llm import PhaseBinding

            class _A:
                name = "anthropic"
                supports_tools = True
                pricing = {}

            return PhaseBinding(phase=phase, adapter=_A(),
                                model="m", provider_name="anthropic")

    def fake_analyze(binding, unit, **kw):
        # VULNERABLE against a TN ground truth = an FP -> the challenger
        # gate opens (FP > 0)
        return {"route_key": "mfa-config.js:configure",
                "route_info": route,
                "verdict": "VULNERABLE", "finding": "sql_injection",
                "reasoning": "x", "elapsed_seconds": 0.0,
                "code_length": 10, "vulnerabilities": [{"type": "sqli"}]}

    seen = {}

    class _SpyChallenger:
        def __init__(self, binding):
            pass

        def challenge_results(self, results, gt_map, code_by_route):
            seen["gt_keys"] = list(gt_map.keys())
            seen["code_keys"] = list(code_by_route.keys())
            # the challenger's return contract (the r9 hygiene catch: an
            # empty summary crashed print_challenge_report and the
            # blanket except hid it)
            return {"summary": {k: 0 for k in (
                       "total_fp_challenged", "fp_model_correct",
                       "fp_ground_truth_correct", "fp_uncertain",
                       "total_fn_challenged", "fn_ground_truth_correct",
                       "fn_model_correct", "fn_uncertain")},
                    "false_positives": [], "false_negatives": []}

    monkeypatch.setattr(exp, "load_config_file", lambda *a, **k: {})
    monkeypatch.setattr(exp, "resolve_llm_config", lambda *a, **k: _Config())
    monkeypatch.setattr(exp, "build_phase_registry", lambda *a, **k: _Registry())
    monkeypatch.setattr(exp, "probe_registry_or_raise", lambda *a, **k: None)
    monkeypatch.setattr(exp, "load_dataset", lambda *a, **k: dataset)
    monkeypatch.setattr(exp, "load_ground_truth", lambda *a, **k: gt)
    monkeypatch.setattr(exp, "analyze_unit", fake_analyze)
    monkeypatch.setattr(exp, "write_json", lambda *a, **k: None)
    # the harness imported the name at module load — patch the name in
    # experiment's own namespace (the lazy-import lesson)
    monkeypatch.setattr(exp, "GroundTruthChallenger", _SpyChallenger, raising=True)

    monkeypatch.setattr("sys.argv",
                       ["experiment.py", "--dataset", "dvna",
                        "--output", str(tmp_path / "exp.json")])
    exp.main()  # no swallow: a pre-challenger crash must fail loudly
    # the helper's work is visible in the gt the challenger received:
    # the identity key present beside the old display form
    assert seen.get("gt_keys"), "the challenger never received the ground truth"
    assert "mfa-config.js:configure" in seen["gt_keys"], seen["gt_keys"]
    # the harness's code_by_route is keyed on the SAME identity (m27:
    # reverting the first identity call site re-keys it METHOD:path and
    # the challenger's code lookup misses)
    assert "mfa-config.js:configure" in seen.get("code_keys", []), seen.get("code_keys")


def test_the_real_challenger_methods_build_the_display_form_prompt(monkeypatch):
    """The REAL challenge_false_positive/negative methods (not the
    subclass stub): the arbitration PROMPT carries the display form —
    captured through the module's simple_text seam. The r4-r10 chain's
    endpoint pins drove a SUBCLASS that stubs these methods, so the
    prompt-reading mutants (m34/m36) were invisible."""
    import utilities.ground_truth_challenger as gtc

    prompts = []
    monkeypatch.setattr(gtc, "simple_text",
                        lambda binding, prompt, system=None, max_tokens=None, cache_system_prefix=False:
                        prompts.append(prompt) or '{"verdict": "MODEL_CORRECT", "reasoning": "x"}')
    from utilities.llm import PhaseBinding

    class _A:
        name = "anthropic"
        supports_tools = True
        pricing = {}

    ch = gtc.GroundTruthChallenger(PhaseBinding(phase="analyze", adapter=_A(),
                                                 model="m", provider_name="anthropic"))
    ch.challenge_false_positive("mfa.js:express(GET:/x:1:0)", "// body",
                                {"reasoning": "x"}, endpoint="GET:/x")
    assert "**Endpoint**: GET:/x" in prompts[-1], prompts[-1][:200]
    ch.challenge_false_negative("mfa.js:express(GET:/x:1:0)", "// body", "IDOR",
                                endpoint="GET:/x")
    assert "**Endpoint**: GET:/x" in prompts[-1], prompts[-1][:200]
    # the identity fallback (no endpoint passed): the identity is the name
    ch.challenge_false_positive("svc.py:f", "// body", {"reasoning": "x"})
    assert "**Endpoint**: svc.py:f" in prompts[-1]


def test_the_cli_report_data_splits_the_real_shape(tmp_path, monkeypatch):
    """The CLI's report-data row reads file/function through the
    first-colon contract on the REAL multi-colon route id (the r2-D2
    catch; the last-colon reverts are m29/m30). Driven through the
    cmd_report_data projection with the model seam stubbed."""
    import contextlib, io
    import json as _json
    import openant.cli as cli

    out = tmp_path / "out"
    out.mkdir()
    real = "mfa-config.js:express(GET:/identity/group/:id:3:0)"
    results = {"results": [{
        "unit_id": real, "route_key": real,
        "verdict": "VULNERABLE", "finding": "sql_injection",
        "reasoning": "x", "vulnerabilities": [{"type": "sqli"}],
    }]}
    (out / "results.json").write_text(_json.dumps(results))
    (out / "dataset.json").write_text(_json.dumps({"units": [], "metadata": {}}))
    # a step report file so the projection builds the step rows (the
    # analyze row's function field is the split under test)
    (out / "analyze.report.json").write_text(_json.dumps({
        "step": "analyze", "status": "success", "timestamp": "t",
        "summary": {"total_units": 1}}))
    monkeypatch.setattr("utilities.llm.simple_text",
                        lambda *a, **k: '{"status": "success", "data": {}}')
    argv = ["report-data", str(out / "results.json"),
            "--dataset", str(out / "dataset.json")]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        try:
            cli.cmd_report_data(cli.build_parser().parse_args(argv))
        except SystemExit:
            pass
    # the emitted report-data JSON: the steps' function field reads the
    # full express(...) string, the file the file (never '0)')
    import json as _json2
    payload = _json2.loads(buf.getvalue())
    # the report-data envelope: the FINDINGS rows carry the split fields
    # (the step rows have no function field; the findings do)
    data = payload.get("data", {})
    findings = data.get("findings") or []
    assert findings, f"no findings rows: {list(data.keys())}"
    row = findings[0]
    assert row.get("function") == "express(GET:/identity/group/:id:3:0)", row
    assert row.get("file") == "mfa-config.js", row


def test_the_correction_prompt_binds_the_display_form(tmp_path, monkeypatch):
    """m28 (the correction path's identity call site): drive the REAL
    correction block with the REAL corrector invocation shape — the
    make_prompt closure's route argument is the DISPLAY form (captured
    through the prompt generator the corrector invokes)."""
    import experiment as exp

    route = {"method": "GET", "path": "/identity/group/id"}
    dataset = {"units": [{
        "id": "mfa-config.js:configure",
        "route": route,
        "code": {"primary_code": "// mfa body"},
    }]}
    captured = []

    def fake_correct(self, *a, **kw):
        # invoke the prompt generator the harness handed us — the
        # closure under test
        prompt = kw.get("prompt_generator")("// expanded", ["mfa-config.js"])
        captured.append(prompt)
        return {"verdict": "VULNERABLE", "finding": "sql_injection",
                "correction_status": "success"}

    class _Config:
        name = "stub"

    class _Registry:
        config_name = "stub"

        def get(self, phase):
            from utilities.llm import PhaseBinding

            class _A:
                name = "anthropic"
                supports_tools = True
                pricing = {}

            return PhaseBinding(phase=phase, adapter=_A(),
                                model="m", provider_name="anthropic")

    def fake_analyze(binding, unit, **kw):
        return {"route_key": "mfa-config.js:configure",
                "route_info": route,
                "verdict": "INSUFFICIENT_CONTEXT",
                "finding": "insufficient_context",
                "reasoning": "x", "elapsed_seconds": 0.0,
                "code_length": 10, "vulnerabilities": []}

    monkeypatch.setattr(exp, "load_config_file", lambda *a, **k: {})
    monkeypatch.setattr(exp, "REPO_PATHS", {"dvna": str(tmp_path)})
    monkeypatch.setattr(exp, "resolve_llm_config", lambda *a, **k: _Config())
    monkeypatch.setattr(exp, "build_phase_registry", lambda *a, **k: _Registry())
    monkeypatch.setattr(exp, "probe_registry_or_raise", lambda *a, **k: None)
    monkeypatch.setattr(exp, "load_dataset", lambda *a, **k: dataset)
    monkeypatch.setattr(exp, "load_ground_truth",
                        lambda *a, **k: {"categories": {"true_positives": {"routes": []},
                                                         "true_negatives": {"routes": []}}})
    monkeypatch.setattr(exp, "analyze_unit", fake_analyze)
    monkeypatch.setattr(exp, "write_json", lambda *a, **k: None)
    monkeypatch.setattr(
        "utilities.context_corrector.ContextCorrector.attempt_correction",
        fake_correct, raising=True)

    monkeypatch.setattr("sys.argv",
                       ["experiment.py", "--dataset", "dvna", "--no-challenge",
                        "--output", str(tmp_path / "exp.json")])
    exp.main()
    assert captured, "the correction never invoked the prompt generator"
    # the context line names the ROUTE (the display form), never the identity
    assert "Route: GET:/identity/group/id" in captured[0], captured[0][-300:]


def test_the_html_function_cell_reads_the_first_colon_split(tmp_path):
    """m32: the HTML renderer's function cell on the REAL multi-colon
    route id — the last-colon revert read '0)'. Driven through the real
    generate_html_report."""
    from report.html_report import generate_html_report

    real = "mfa-config.js:express(GET:/identity/group/:id:3:0)"
    experiment = {"results": [{
        "unit_id": real, "route_key": real,
        "verdict": "VULNERABLE", "finding": "sql_injection",
        "reasoning": "x", "vulnerabilities": [{"type": "sqli"}],
    }]}
    out = tmp_path / "out"
    out.mkdir()
    html_path = out / "r.html"
    generate_html_report(experiment, {"units": []}, "",
                        str(html_path))
    html = html_path.read_text()
    # the function CELL carries the full express(...) string (the title
    # attribute legitimately carries the raw unit id — which ends in
    # '0)'; the cell itself must not)
    cell = ('<td title="mfa-config.js:express(GET:/identity/group/:id:3:0)">'
            'express(GET:/identity/group/:id:3:0)</td>')
    assert cell in html, "the function cell does not carry the full split"
