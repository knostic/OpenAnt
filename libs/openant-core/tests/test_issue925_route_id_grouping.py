"""#925: the stage-1 consistency check grouped route ids on the last colon.

Before: ``_extract_function_signature_pattern`` split a route key on its LAST
colon, and a JavaScript route id carries the handler's start line and callback
index (``express(GET:/items/:id:3:0)``): the file read ``a.js:express(GET:/items/:id:3``
and the function ``0)``, so two unrelated handlers sharing a last path segment, a
start line and an index landed in one group, and one line inserted above a handler
re-keyed its finding. The split now follows the unit-id contract (the first colon)
and a route id groups on its method and path alone.
"""
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import utilities.stage1_consistency as s1  # noqa: E402
from utilities.finding_verifier import _pattern_key_for_route_key  # noqa: E402

ADMIN = "srv/admin.js:express(DELETE:/users:3:0)"
USERS = "srv/users.js:express(GET:/users:3:0)"
A = "src/a.js:express(GET:/items/:id:3:0)"
B = "src/b.js:express(GET:/items/:id:5:0)"
MW = "src/a.js:express(GET:/items/:id:3:1)"  # the inline middleware beside the handler


def _run(results):
    """Drive the check with a recording resolver (no model): the groups that
    reach the resolver are the groups the model would have been asked about."""
    seen = []
    def resolver(binding, group, code_by_route, tracker):
        seen.append(sorted(r["route_key"] for r in group))
        return s1.Stage1ConsistencyResult("p", group[0]["verdict"], [], "x")
    orig = s1._resolve_stage1_inconsistency
    s1._resolve_stage1_inconsistency = resolver
    try:
        return s1.run_stage1_consistency_check([dict(r) for r in results], {}, binding=object(), tracker=None), seen
    finally:
        s1._resolve_stage1_inconsistency = orig


def _res(route_key, verdict):
    return {"route_key": route_key, "verdict": verdict, "confidence": 0.9, "file": route_key.split(":", 1)[0]}


def test_the_route_id_groups_on_method_and_path_without_file_line_or_index():
    assert s1._extract_function_signature_pattern(A) == "express(GET:/items/:id)"
    assert s1._extract_function_signature_pattern(B) == "express(GET:/items/:id)"
    assert s1._extract_function_signature_pattern(MW) == "express(GET:/items/:id)"
    assert s1._extract_function_signature_pattern(ADMIN) == "express(DELETE:/users)"
    assert s1._extract_function_signature_pattern(USERS) == "express(GET:/users)"


def test_fewer_unrelated_handlers_no_longer_share_a_group():
    """The fewer half, executed: a SAFE row on the DELETE /users handler beside a
    VULNERABLE GET /users handler in another file is not a spurious group any
    more, so it never faces a no-evidence rewrite from the model."""
    _, seen = _run([_res(ADMIN, "SAFE"), _res(USERS, "VULNERABLE")])
    assert seen == [], seen


def test_more_same_route_handlers_in_two_files_share_a_group():
    """The more half, executed: the same route handled in two files that start on
    different lines is one group, so a disagreement between them reaches the
    model."""
    _, seen = _run([_res(A, "VULNERABLE"), _res(B, "SAFE")])
    assert seen == [sorted([A, B])], seen


def test_more_a_registrations_middleware_and_handler_share_a_group():
    """The more half, executed: the parser emits one unit per callback; the
    inline middleware (:3:1) beside its handler (:3:0) now shares the group."""
    _, seen = _run([_res(A, "VULNERABLE"), _res(MW, "SAFE")])
    assert seen == [sorted([A, MW])], seen


def test_ordinary_ids_keep_their_keys():
    """The controls: a plain function id has one colon, so the first-colon split
    is the old split; the normalization is untouched."""
    assert s1._extract_function_signature_pattern("lib/x.py:_get_default_async_httpx_client") == "x.py:*_async_httpx_client"
    assert s1._extract_function_signature_pattern("pkg/l.py:Blob.as_bytes") == "l.py:*.as_bytes"
    assert s1._extract_function_signature_pattern("nocolon") == "nocolon"


def test_the_verifiers_pattern_key_for_a_route_id_is_unchanged():
    """finding_verifier rebuilt the full id into its key; with the contract split
    the key is the same string."""
    assert _pattern_key_for_route_key(A) == A
    assert _pattern_key_for_route_key("pkg/logger/console.go:errorMsg.json") == "pkg/logger/console.go:*Msg.json"
