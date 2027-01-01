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


# The path-less shapes the real parser emits (parsers/javascript/test_pipeline.py on
# a three-file fixture): ``app.use(fn)`` has no path, so the producer writes the
# path as "" (typescript_analyzer.js: ``pathLabel = httpPath !== null ? httpPath : ""``);
# a literal ``router.get('', fn)`` or ``router.get(' ', fn)`` reaches the same shape
# on any verb.
ERR = "mw/err.js:express(USE::3:0)"          # app.use((err, req, res, next) => res.status(500).send(err.stack))
LOG = "mw/log.js:express(USE::3:0)"          # app.use((req, res, next) => next())
GUARD = "auth/guard.js:express(USE::12:0)"   # app.use(function (req, res, next) { ... })
LOG_API = "mw/log.js:express(USE:/api:4:0)"  # app.use('/api', (req, res, next) => next())
EMPTY_GET = "srv/empty.js:express(GET::3:0)"  # router.get('', fn)
BLANK_GET = "srv/empty.js:express(GET: :4:0)"  # router.get(' ', fn)


def test_a_blank_path_route_id_keeps_its_full_id_and_forms_no_group():
    """A route id whose path is empty or whitespace has no route identity
    (``express(USE:)`` named neither a file, a line, an index nor a path), so
    the key is the full unit id, on any verb; a path-bearing ``use`` in the same
    file still groups on its method and path."""
    for route_key in (ERR, LOG, GUARD, EMPTY_GET, BLANK_GET):
        assert s1._extract_function_signature_pattern(route_key) == route_key, route_key
    assert s1._extract_function_signature_pattern(LOG_API) == "express(USE:/api)"


def test_path_less_middleware_in_three_files_is_not_one_group():
    """Executed through the check: an error handler that leaks a stack
    (VULNERABLE) and two pass-through middleware (SAFE) in three files disagree
    but share nothing, so no group reaches the model and the SAFE rows never
    face a no-evidence rewrite."""
    _, seen = _run([_res(ERR, "VULNERABLE"), _res(LOG, "SAFE"), _res(GUARD, "SAFE")])
    assert seen == [], seen


def test_two_path_less_registrations_in_one_file_are_not_one_group():
    """The one-file control: two path-less ``use`` callbacks on different lines
    of one file are two units with no shared route, not a group."""
    first = "srv/app.js:express(USE::3:0)"
    second = "srv/app.js:express(USE::9:0)"
    _, seen = _run([_res(first, "VULNERABLE"), _res(second, "SAFE")])
    assert seen == [], seen
