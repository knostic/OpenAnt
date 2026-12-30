"""#730: an iteration-limited (or otherwise early-ended) enhance exit carries
the context the agent gathered instead of discarding it.

Before #730 every degenerate exit of the agent loop — the iteration limit,
an end-turn without ``finish``, a truncated finish, a turn with no tool
calls — returned ``include_functions=[]``: every turn of gathered context
(the functions the agent READ through ``read_function``) was discarded and
the unit reached analysis with no agent-gathered context. The fix carries a
best-effort include set — the function ids the agent actually read before
the exit — on all four exits, with the exit kind, the incomplete
classification and the low confidence unchanged.

The witnesses drive the REAL agent loop over a scripted adapter and the REAL
``read_function`` tool, and the REAL consumer (``enhance_unit_with_agent``)
assembles the carried context.
"""
import pathlib
import sys


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from tests.test_agent_degenerate_exit import _FakeAdapter, _FakeBinding, _FakeTracker, _finish_block  # noqa: E402
from utilities.agentic_enhancer.agent import ContextAgent  # noqa: E402
from utilities.agentic_enhancer.tools import ToolExecutor  # noqa: E402
from utilities.llm.adapter import CompletionResult, TextBlock, ToolUseBlock  # noqa: E402


class _Index:
    """An index that knows one function the agent reads."""

    def __init__(self, known=None):
        self.known = known or {"lib.py:helper": {"name": "helper", "code": "def helper():\n    return 42\n",
                                                   "startLine": 1, "endLine": 2, "unitType": "function", "className": None}}

    def get_function(self, fid):
        return self.known.get(fid)

    def search_usages(self, *a, **k):
        return []

    def search_definitions(self, *a, **k):
        return []

    def list_functions_in_file(self, *a, **k):
        return []


def _agent(results, index=None):
    return ContextAgent(index=index or _Index(), binding=_FakeBinding(_FakeAdapter(results)), tracker=_FakeTracker())


def _run(agent, unit_id="test:fn"):
    return agent.analyze_unit(unit_id=unit_id, unit_type="function", primary_code="def fn():\n    return 1\n",
                             static_deps=[], static_callers=[])


def _read(fid="lib.py:helper"):
    return ToolUseBlock(id="t1", name="read_function", input={"function_id": fid})


def _end_turn():
    return CompletionResult(content=[TextBlock("I think I'm done.")], input_tokens=1, output_tokens=1, stop_reason="end_turn")


def _result(blocks, stop):
    return CompletionResult(content=blocks, input_tokens=1, output_tokens=1, stop_reason=stop)


# --- the four exits carry what the agent read ---------------------------------

def test_a_read_function_survives_the_end_turn_without_finish_exit():
    """The REAL loop and the REAL read_function tool: the agent reads one
    function, then ends the turn without finish — the exit carries it."""
    from utilities.agentic_enhancer.agent import ContextAgent
    agent = _agent([_result([_read()], "tool_use"), _end_turn()])
    assert isinstance(agent, ContextAgent)
    result = _run(agent)
    assert result.exit_kind == "end_turn_without_finish"
    assert result.security_classification == "incomplete"
    assert [f["id"] for f in result.include_functions] == ["lib.py:helper"], result.include_functions
    assert "best-effort" in result.usage_context, result.usage_context
    d = result.to_dict()
    assert [f["id"] for f in d["include_functions"]] == ["lib.py:helper"]


def test_a_read_function_survives_the_truncated_finish_exit():
    result = _run(_agent([_result([_read()], "tool_use"),
                         _result([_finish_block("neutral")], "max_tokens")]))
    assert result.exit_kind == "finish_truncated"
    assert [f["id"] for f in result.include_functions] == ["lib.py:helper"], result.include_functions


def test_a_read_function_survives_the_no_tool_calls_exit():
    result = _run(_agent([_result([_read()], "tool_use"),
                         _result([TextBlock("hmm")], "tool_use")]))
    assert result.exit_kind == "no_tool_calls"
    assert [f["id"] for f in result.include_functions] == ["lib.py:helper"], result.include_functions


def test_read_functions_survive_the_max_iterations_exit():
    """Every iteration reads a function (never finish) — the iteration limit
    carries the reads, capped, in the order read."""
    from utilities.agentic_enhancer.agent import ContextAgent
    loop = _result([_read("lib.py:a"), _read("lib.py:b")], "tool_use")
    agent = _agent([loop], index=_Index({"lib.py:a": {"code": "a"}, "lib.py:b": {"code": "b"}}))
    assert isinstance(agent, ContextAgent)
    result = _run(agent)
    assert result.exit_kind == "max_iterations"
    assert [f["id"] for f in result.include_functions] == ["lib.py:a", "lib.py:b"], result.include_functions


def test_the_best_effort_include_set_deduplicates_the_reads():
    """The agent carries every distinct read, once per id, in order (the
    NEW-body cap is the consumer's — see the carried-past-ten test)."""
    known = {f"lib.py:f{i}": {"code": str(i)} for i in range(20)}
    reads = [_read(f"lib.py:f{i}") for i in range(12)] + [_read("lib.py:f0")]
    agent = _agent([_result(reads, "tool_use"), _end_turn()], index=_Index(known))
    result = _run(agent)
    ids = [f["id"] for f in result.include_functions]
    assert ids == [f"lib.py:f{i}" for i in range(12)], ids


def test_the_reads_are_reset_per_unit():
    """A second unit's analysis does not carry the first unit's reads."""
    agent = _agent([_result([_read()], "tool_use"), _end_turn(), _end_turn()])
    first = _run(agent, unit_id="test:one")
    second = _run(agent, unit_id="test:two")
    assert [f["id"] for f in first.include_functions] == ["lib.py:helper"]
    assert second.include_functions == [], second.include_functions


def test_a_completed_analysis_is_unchanged_by_the_best_effort_path():
    """A finish that completes carries the agent's OWN include list, never
    the best-effort set (the two sources never mix)."""
    result = _run(_agent([_result([_read(), _finish_block("neutral")], "tool_use")]))
    assert result.exit_kind == ""
    assert [f["id"] for f in result.include_functions] == ["f"], result.include_functions


# --- the consumer assembles the carried context -------------------------------

def test_the_consumer_assembles_the_carried_context(tmp_path):
    """The REAL enhance_unit_with_agent: a unit whose analysis ended early
    reaches analysis with the read function's code inlined."""
    unit = {"id": "test:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": "def fn():\n    return 1\n", "primary_origin": {"file_path": "t.py"}},
            "metadata": {"direct_calls": [], "direct_callers": []}}
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent as _consumer
    enhanced = _consumer(unit, _Index(), _FakeBinding(_FakeAdapter(
        [_result([_read()], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    assert "def helper():" in enhanced["code"]["primary_code"], enhanced["code"]["primary_code"]
    assert enhanced["code"]["primary_origin"]["deps_inlined"] is True
    assert enhanced["agent_context"]["exit_kind"] == "end_turn_without_finish"
    assert enhanced["agent_context"]["security_classification"] == "incomplete"


def test_the_carried_context_is_budgeted_and_deduplicated(tmp_path):
    """r1-F1/F2: the consumer assembles through the #721 budget — a body
    already present in the unit's code (the unit's own, a static dependency the
    parser inlined) is not added again, and a best-effort list that would
    exceed the budget is cut with the truncation marker instead of reaching
    analysis as a context overflow."""
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS
    primary = "def fn():\n    return helper()\n"
    big = {"lib.py:own": {"code": primary},
           "lib.py:inlined": {"code": "def helper():\n    return 42\n"},
           "lib.py:big": {"code": "x = 1\n" * (DEFAULT_MAX_ENHANCED_CODE_CHARS // 4)}}
    reads = [_read("lib.py:own"), _read("lib.py:inlined"), _read("lib.py:big"), _read("lib.py:after")]
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary + "# def helper():\n    return 42\n", "primary_origin": {"file_path": "t.py"}},
            "metadata": {"direct_calls": ["helper"], "direct_callers": []}}
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    enhanced = enhance_unit_with_agent(unit, _Index(big), _FakeBinding(_FakeAdapter(
        [_result(reads, "tool_use"), _end_turn()])), tracker=_FakeTracker())
    assembled = enhanced["code"]["primary_code"]
    assert assembled.count("def helper():") == 1, assembled[:200]
    assert "def fn():" in assembled and assembled.count("def fn():") == 1
    assert len(assembled) <= DEFAULT_MAX_ENHANCED_CODE_CHARS, len(assembled)
    assert enhanced["code"]["primary_origin"].get("enhanced_truncated") is True
    assert "#721" in assembled or "truncated" in assembled.lower(), assembled[-200:]


def test_the_reads_are_carried_past_ten_already_present_ones(tmp_path):
    """r2-F1: the agent carries EVERY read; the consumer skips the bodies
    already present and caps the NEW ones — ten inlined static deps read
    first do not spend the slots on duplicates."""
    primary = "def fn():\n    return 1\n" + "".join(f"\n\n# ========== File Boundary ==========\n\n\ndef dep{i}():\n    return {i}\n" for i in range(10))
    known = {f"lib.py:dep{i}": {"code": f"def dep{i}():\n    return {i}\n"} for i in range(10)}
    known["lib.py:helper"] = {"code": "def helper():\n    return 42\n"}
    reads = [_read(f"lib.py:dep{i}") for i in range(10)] + [_read("lib.py:helper")]
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary, "primary_origin": {"file_path": "t.py"}},
            "metadata": {"direct_calls": [], "direct_callers": []}}
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    enhanced = enhance_unit_with_agent(unit, _Index(known), _FakeBinding(_FakeAdapter(
        [_result(reads, "tool_use"), _end_turn()])), tracker=_FakeTracker())
    assert "def helper():" in enhanced["code"]["primary_code"]
    assert enhanced["code"]["primary_code"].count("def dep0():") == 1
    assert enhanced["code"]["primary_origin"]["functions_inlined"] == 1
    assert len(enhanced["agent_context"]["include_functions"]) == 11


def test_the_new_bodies_are_capped_at_ten_in_read_order(tmp_path):
    """m5: the consumer inlines at most ten NEW bodies, the first ten reads;
        the later reads are carried in the include list but not inlined."""
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    known = {f"lib.py:f{i}": {"code": f"def f{i}():\n    return {i}\n"} for i in range(12)}
    reads = [_read(f"lib.py:f{i}") for i in range(12)]
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": "def fn():\n    return 1\n", "primary_origin": {"file_path": "t.py"}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(known), _FakeBinding(_FakeAdapter(
        [_result(reads, "tool_use"), _end_turn()])), tracker=_FakeTracker())
    primary = enhanced["code"]["primary_code"]
    assert all(f"def f{i}():" in primary for i in range(10))
    assert not any(f"def f{i}():" in primary for i in range(10, 12)), primary[-200:]
    assert enhanced["code"]["primary_origin"]["functions_inlined"] == 10
    assert len(enhanced["agent_context"]["include_functions"]) == 12


def test_a_marker_only_assembly_does_not_claim_inlined_dependencies(tmp_path):
    """r2-F2: when the budget keeps no dependency part, deps_inlined is False
    (the #721 rule: it describes the assembled code) and the truncation is
    still recorded."""
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS as CAP
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    # a primary that fits the budget on its own with no room for the part:
    # the pass-2 marker-only branch (the primary-truncation branch is the
    # provenance-reset test's)
    primary = "x = 1\n" * ((CAP - 1000) // 6)
    body = "y = 2\n" * 300
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary, "primary_origin": {"file_path": "t.py"}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index({"lib.py:helper": {"code": body}}), _FakeBinding(_FakeAdapter(
        [_result([_read("lib.py:helper")], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    origin = enhanced["code"]["primary_origin"]
    assert enhanced["code"]["primary_code"].startswith(primary) and "y = 2" not in enhanced["code"]["primary_code"]
    assert origin["deps_inlined"] is False and origin.get("enhanced_truncated") is True, origin
    assert "files_included" not in origin or origin["files_included"] == []


def test_the_superstring_body_is_skipped_too(tmp_path):
    """r2-F4: a best-effort body that CONTAINS the unit's own code (an
    enclosing class) is not re-inlined."""
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    # the enclosing class body re-indents the function, so the unit's own
    # code is not a literal substring — use a wrapper whose body contains it
    primary = "def fn():\n    return 1\n"
    known = {"lib.py:outer": {"code": primary + "\n\ndef wrapper():\n    return fn()\n"}}
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary, "primary_origin": {"file_path": "t.py"}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(known), _FakeBinding(_FakeAdapter(
        [_result([_read("lib.py:outer")], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    assert enhanced["code"]["primary_code"].count("def fn():") == 1, enhanced["code"]["primary_code"]
    assert enhanced["code"]["primary_origin"].get("functions_inlined", 0) == 0


def test_the_stats_count_the_delivered_parts_not_the_requested_ids(tmp_path):
    """r3-F1/F2: the common early-exit shape — every read already present —
    delivers nothing; the stats say so (0 delivered, 0 units with context,
    despite a non-empty include list); a delivered part counts once; and a
    pre-#730 dataset without the delivered count keeps the requested count."""
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    from utilities.context_enhancer import ContextEnhancer
    primary = "def fn():\n    return 1\n" + "".join(f"\n\n# ========== File Boundary ==========\n\n\ndef dep{i}():\n    return {i}\n" for i in range(3))
    known = {f"lib.py:dep{i}": {"code": f"def dep{i}():\n    return {i}\n"} for i in range(3)}
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary, "primary_origin": {"file_path": "t.py"}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(known), _FakeBinding(_FakeAdapter(
        [_result([_read(f"lib.py:dep{i}") for i in range(3)], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    assert enhanced["agent_context"]["include_functions"]
    assert enhanced["code"]["primary_origin"]["functions_inlined"] == 0
    stats = ContextEnhancer._compute_agentic_stats([enhanced])
    assert stats["functions_added"] == 0 and stats["units_with_context"] == 0, stats
    # a delivered part counts once
    delivered = dict(enhanced, code={"primary_code": "x", "primary_origin": {"functions_inlined": 1}})
    assert ContextEnhancer._compute_agentic_stats([delivered])["functions_added"] == 1
    # the pre-#730 shape (no delivered count on the origin) keeps the requested count
    legacy = {"agent_context": {"include_functions": [{"id": "a"}, {"id": "b"}], "security_classification": "neutral"},
              "code": {"primary_code": "x", "primary_origin": {}}}
    assert ContextEnhancer._compute_agentic_stats([legacy])["functions_added"] == 2


def test_a_code_less_unit_keeps_its_paid_classification(tmp_path):
    """r5-F1/r6-F1: the delivery stamp never runs outside the #614 preserve
    wrap on a unit without a code dict — the classification and the include
    list survive, no raise (zero real producers; the guard is pinned)."""
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python", "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(), _FakeBinding(_FakeAdapter(
        [_result([_read()], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    ctx = enhanced["agent_context"]
    assert ctx["exit_kind"] == "end_turn_without_finish" and ctx["security_classification"] == "incomplete"
    assert [f["id"] for f in ctx["include_functions"]] == ["lib.py:helper"]
    assert ctx.get("assembly_error") and ctx["assembly_error"]["exception_class"] == "KeyError", ctx.get("assembly_error")
    assert "code" not in enhanced or enhanced["code"] != {"primary_origin": {"functions_inlined": 0}}


def test_an_empty_primary_code_does_not_void_the_best_effort_set():
    """r5-F2/r6-F1: an empty primary_code cannot contain every body — the
    containment check requires a non-empty primary, so the best-effort part
    is kept (zero real producers; the guard is pinned)."""
    from utilities.agentic_enhancer.agent import _assemble_include_parts, _BEST_EFFORT_REASON
    parts = _assemble_include_parts(_Index(), [{"id": "lib.py:helper", "reason": _BEST_EFFORT_REASON}], "", "\n")
    assert len(parts) == 1 and "def helper():" in parts[0][0]
    # the control: a primary already containing the body skips it
    assert _assemble_include_parts(_Index(), [{"id": "lib.py:helper", "reason": _BEST_EFFORT_REASON}],
                                  "def helper():\n    return 42\n", "\n") == []


def test_an_include_list_adding_nothing_leaves_an_oversized_primary_untouched(tmp_path):
    """C730-02: a completed finish whose only include id is unresolved adds no
    part — the primary the agent did not grow is left exactly as the parser
    left it (no truncation, no marker), the stale delivery count reset."""
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    primary = "x = 1\n" * (DEFAULT_MAX_ENHANCED_CODE_CHARS // 4 + 1)
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary, "primary_origin": {"file_path": "t.py", "functions_inlined": 7}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(), _FakeBinding(_FakeAdapter(
        [_result([_finish_block("neutral")], "tool_use")])), tracker=_FakeTracker())
    assert enhanced["code"]["primary_code"] == primary
    assert enhanced["code"]["primary_origin"] == {"file_path": "t.py", "functions_inlined": 0}
    assert "assembly_error" not in enhanced["agent_context"], enhanced["agent_context"].get("assembly_error")


def test_a_non_dict_primary_origin_does_not_raise_at_the_stamp(tmp_path):
    """C730-04: a truthy non-dict primary_origin (a malformed dataset) fails
    inside the #614 preserve wrap and the delivery stamp is skipped — no
    raise outside the wrap, the hostile value left as it was."""
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": "def fn():\n    return 1\n", "primary_origin": "invalid"},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(), _FakeBinding(_FakeAdapter(
        [_result([_read()], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    ctx = enhanced["agent_context"]
    assert ctx["security_classification"] == "incomplete"
    assert ctx["assembly_error"]["exception_class"] == "AttributeError", ctx.get("assembly_error")
    assert enhanced["code"]["primary_origin"] == "invalid"


def test_a_marker_only_assembly_keeps_the_parsers_dependency_provenance(tmp_path):
    """C730-05: deps_inlined and files_included describe the dependency code
    PRESENT in the assembled code — the parser's static inlining survives a
    budget that kept none of the agent's new parts."""
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS as CAP
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    # a primary that fits the budget on its own, with no room for the part
    primary = "def fn():\n    return 1\n" + "x = 1\n" * ((CAP - 1000) // 6)
    body = "y = 2\n" * 300
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary,
                     "primary_origin": {"file_path": "t.py", "deps_inlined": True, "files_included": ["dep.py"]}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index({"lib.py:helper": {"code": body}}), _FakeBinding(_FakeAdapter(
        [_result([_read("lib.py:helper")], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    origin = enhanced["code"]["primary_origin"]
    assert enhanced["code"]["primary_code"].startswith(primary)
    assert "y = 2" not in enhanced["code"]["primary_code"]
    assert origin.get("enhanced_truncated") is True and origin["functions_inlined"] == 0
    assert origin["deps_inlined"] is True and origin["files_included"] == ["dep.py"], origin


def test_an_over_cap_primary_is_kept_whole_instead_of_being_truncated(tmp_path):
    """C730-06 (supersedes C730-05): a primary that ALONE exceeds the cap is
    never cut by the agentic stage. The agent's parts are budgeted against
    the room REMAINING after the primary — here none — so every part is
    omitted and the overflow is disclosed by the marker, while the parser's
    own provenance (which still describes code that is all still present)
    is left exactly as the parser wrote it.

    This replaces the earlier C730-05 expectation that the primary be cut and
    the provenance reset: cutting it destroyed parser-assembled dependency
    bodies mid-function and wrote ``deps_inlined=False``/``files_included=[]``
    over code that was still in the blob."""
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    primary = "x = 1\n" * (DEFAULT_MAX_ENHANCED_CODE_CHARS // 4 + 1)
    assert len(primary) > DEFAULT_MAX_ENHANCED_CODE_CHARS
    unit = {"id": "t.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary,
                     "primary_origin": {"file_path": "t.py", "deps_inlined": True, "files_included": ["dep.py"]}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(unit, _Index(), _FakeBinding(_FakeAdapter(
        [_result([_read("lib.py:helper")], "tool_use"), _end_turn()])), tracker=_FakeTracker())
    origin = enhanced["code"]["primary_origin"]
    assert enhanced["code"]["primary_code"].startswith(primary), "the primary was cut"
    assert "the primary code was truncated" not in enhanced["code"]["primary_code"]
    assert "dependency part(s) omitted" in enhanced["code"]["primary_code"]
    assert origin["deps_inlined"] is True and origin["files_included"] == ["dep.py"], origin
    assert origin.get("enhanced_truncated") is True and origin["functions_inlined"] == 0


def test_the_executor_records_only_successful_reads():
    """A read of an unknown id (not found) records nothing; a found read is
    recorded once per id, in order."""
    ex = ToolExecutor(_Index({"lib.py:a": {"code": "a"}, "lib.py:b": {"code": "b"}}))
    assert ex.execute("read_function", {"function_id": "lib.py:nope"})["found"] is False
    ex.execute("read_function", {"function_id": "lib.py:a"})
    ex.execute("read_function", {"function_id": "lib.py:nope"})
    ex.execute("read_function", {"function_id": "lib.py:b"})
    ex.execute("read_function", {"function_id": "lib.py:a"})
    assert list(ex.read_function_ids) == ["lib.py:a", "lib.py:b"]
    ex.set_unit_context([], [])
    assert list(ex.read_function_ids) == []


# --- #730 r4-F1/F2: the agentic stage never cuts the parser's primary --------

def _finish_block_with(ids, classification="exploitable"):
    """A COMPLETE, valid finish naming the given include ids (the shared
    ``_finish_block`` hard-codes a single unresolvable id)."""
    return ToolUseBlock(id="t1", name="finish", input={
        "include_functions": [{"id": i, "reason": "needed"} for i in ids],
        "usage_context": "ctx", "security_classification": classification,
        "classification_reasoning": "r", "confidence": 0.9,
    })


def test_a_raised_cap_parser_primary_survives_the_agentic_assembly_whole():
    """r4-F1 (blocking): a 70,130-char primary the parser legitimately
    assembled under a raised ``--max-enhanced-chars`` (two dependency bodies
    inlined, the parser's own #721 marker at the end) plus ONE resolving part
    from a COMPLETED `exploitable` finish.

    Before the fix the agentic consumer budgeted at the hard-coded 60,000 and
    ``budget_chunks`` returned ``primary[:room]``: 10,130 chars of
    parser-inlined dependency code cut mid-function, the parser's marker
    deleted, the agent's own requested part dropped, and
    ``deps_inlined=False``/``files_included=[]`` written over dependency code
    that was still in the blob. Master never truncated anything here."""
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    from core.file_boundary import boundary_for_language
    boundary = boundary_for_language("python")
    d2 = "def d2():\n" + ("    y = 2\n" * 3000)
    tail = "# [parser #721 marker]"
    head = ("def fn():\n" + "    z = 3\n" * 2000) + boundary + d2
    primary = head + "#" * (70_130 - len(head) - len(tail)) + tail
    assert len(primary) == 70_130
    body = "def newfn():\n    return 'the agent part'\n"
    unit = {"id": "a.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary,
                     "primary_origin": {"file_path": "a.py", "deps_inlined": True,
                                        "files_included": ["a.py", "d.py"],
                                        "enhanced_length": len(primary)}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(
        unit, _Index({"c.py:newfn": {"code": body}}),
        _FakeBinding(_FakeAdapter([_result([_finish_block_with(["c.py:newfn"])], "tool_use")])),
        tracker=_FakeTracker())
    out = enhanced["code"]["primary_code"]
    origin = enhanced["code"]["primary_origin"]
    assert enhanced["agent_context"]["security_classification"] == "exploitable"
    assert out.startswith(primary), f"the primary was cut: {len(primary)} -> {len(out)}"
    assert d2 in out, "a parser-inlined dependency body was cut"
    assert tail in out, "the parser's own #721 marker was deleted"
    # no room remains, so the agent's part is omitted -- and SAID to be
    assert "dependency part(s) omitted" in out
    assert "the primary code was truncated" not in out
    assert origin["deps_inlined"] is True, origin
    assert origin["files_included"] == ["a.py", "d.py"], origin
    assert origin["enhanced_length"] == len(out)


def test_the_default_cap_overflow_band_the_parser_itself_emits_is_not_cut():
    """r4-F1, the half reachable from the MAIN CLI (which never forwards
    ``--max-enhanced-chars``): ``assemble_budgeted_parts`` at the DEFAULT cap
    emits primaries in the 60,001-60,110 band (budgeted code plus its own
    boundary-separated marker line). Any such unit the agent touched was cut
    to 60,000 mid-line and had the parser's marker replaced."""
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, truncation_marker
    from utilities.agentic_enhancer.agent import enhance_unit_with_agent
    from core.file_boundary import boundary_for_language
    boundary = boundary_for_language("python")
    parser_marker = truncation_marker(1, DEFAULT_MAX_ENHANCED_CODE_CHARS)
    body = "def fn():\n" + ("    y \n" * 8000)
    body += "#" * (59_950 - len(body))
    primary = body + boundary + parser_marker
    assert DEFAULT_MAX_ENHANCED_CODE_CHARS < len(primary) <= 60_110, len(primary)
    unit = {"id": "a.py:fn", "unit_type": "function", "language": "python",
            "code": {"primary_code": primary,
                     "primary_origin": {"file_path": "a.py", "deps_inlined": True,
                                        "files_included": ["a.py", "b.py"],
                                        "enhanced_truncated": True}},
            "metadata": {}}
    enhanced = enhance_unit_with_agent(
        unit, _Index({"c.py:newfn": {"code": "def newfn():\n    return 1\n"}}),
        _FakeBinding(_FakeAdapter([_result([_finish_block_with(["c.py:newfn"])], "tool_use")])),
        tracker=_FakeTracker())
    out = enhanced["code"]["primary_code"]
    origin = enhanced["code"]["primary_origin"]
    assert out.startswith(primary), f"the primary was cut: {len(primary)} -> {len(out)}"
    assert parser_marker in out, "the parser's own #721 marker was deleted"
    assert origin["deps_inlined"] is True and origin["files_included"] == ["a.py", "b.py"], origin


def test_the_agentic_stats_tolerate_a_corrupt_checkpoint_row():
    """r4-F2: ``_compute_agentic_stats`` runs over EVERY restored row at the
    end of ``enhance_dataset_agentic``, so a hand-edited or corrupt checkpoint
    whose ``code`` or ``primary_origin`` is not a dict re-raised
    ``AttributeError`` on every resume. The C730-04 guard on the stamp in
    agent.py (and ``analysis_core``'s own ``isinstance(code_field, dict)``
    read) tolerate the identical shape; this read now does too, falling back
    to the request count because a non-dict shape carries no stamp."""
    from utilities.context_enhancer import ContextEnhancer
    ctx = {"include_functions": [{"id": "x"}], "security_classification": "neutral"}
    for code in ("not a dict", [1, 2], 7,
                 {"primary_code": "x", "primary_origin": "garbage"},
                 {"primary_code": "x", "primary_origin": ["a"]},
                 {"primary_code": "x", "primary_origin": 7}):
        stats = ContextEnhancer._compute_agentic_stats(
            [{"id": "u", "code": code, "agent_context": dict(ctx)}])
        assert stats["units_processed"] == 1, code
        assert stats["functions_added"] == 1, code      # request-count fallback
        assert stats["units_with_context"] == 1, code
