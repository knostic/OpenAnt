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
                        lambda binding, prompt, system=None, max_tokens=None:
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

    def fake_simple_text(binding, prompt, system=None, max_tokens=None):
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
                        lambda binding, prompt, system=None, max_tokens=None:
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
