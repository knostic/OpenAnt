"""#722: the orphan-rate advisory promoted to a decision input.

Before #722 the reachability filter kept ONLY the forward closure of the
entry-point seeds, so a call graph with many unresolved sites pruned every
unit it could not connect — the #301 orphan-rate advisory described that
prune afterwards and changed nothing. The guard here fires on the advisory's
own condition (at least ORPHAN_MIN_PRUNED_FOR_ADVISORY would-be-pruned units
and an orphan share strictly above ORPHAN_RATE_WARN_THRESHOLD) and retains
every orphan root plus its forward closure instead of pruning it.

The witnesses assert on the kept set the EXISTING filter produces (no new
symbol is imported before the first assertion); the absence-red nodes cover
the shared helper, the artifact record and the per-unit marker.
"""
import importlib.util
import json
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from core import parser_adapter  # noqa: E402
import parsers.swift.test_pipeline as swift_pipeline  # noqa: E402


def _graph(seed_calls=(), orphan_calls=None, extra_units=None, orphans=12, clusters=0):
    """A seed ``main`` plus ``orphans`` orphan units (callers: []) and
    ``clusters`` dead-cluster members whose only caller is a graph-only id
    (a phantom: in the reverse graph, never a unit). ``orphan_calls`` maps an
    orphan id to the ids it forward-calls."""
    orphan_calls = orphan_calls or {}
    functions = {"a.c:main": {"name": "main", "file_path": "a.c", "code": "int main(void){return 0;}",
                             "unit_type": "function", "is_entry_point": True}}
    units = [{"id": "a.c:main", "name": "main", "file_path": "a.c", "code": "int main(void){return 0;}",
              "unit_type": "function", "is_entry_point": True}]
    call_graph = {"a.c:main": list(seed_calls)}
    reverse = {"a.c:main": []}
    for i in range(orphans):
        oid = f"lib.c:orphan{i}"
        functions[oid] = {"name": f"orphan{i}", "file_path": "lib.c", "code": f"int orphan{i}(void){{return {i};}}",
                          "unit_type": "function"}
        units.append({"id": oid, "name": f"orphan{i}", "file_path": "lib.c", "code": f"int orphan{i}(void){{return {i};}}",
                      "unit_type": "function"})
        calls = orphan_calls.get(oid, [])
        call_graph[oid] = list(calls)
        reverse[oid] = []
    for i in range(clusters):
        cid = f"lib.c:cluster{i}"
        functions[cid] = {"name": f"cluster{i}", "file_path": "lib.c", "code": f"int cluster{i}(void){{return {i};}}",
                          "unit_type": "function"}
        units.append({"id": cid, "name": f"cluster{i}", "file_path": "lib.c", "code": f"int cluster{i}(void){{return {i};}}",
                      "unit_type": "function"})
        call_graph[cid] = []
        reverse[cid] = [f"MACRO{i}"]  # a phantom caller: in the reverse graph, never a unit
    for uid, fn in (extra_units or {}).items():
        functions[uid] = fn
        units.append({"id": uid, "name": fn["name"], "file_path": fn["file_path"], "code": fn["code"], "unit_type": "function"})
        call_graph.setdefault(uid, [])
        reverse.setdefault(uid, [])
    for caller, callees in call_graph.items():
        for callee in callees:
            reverse.setdefault(callee, [])
            if caller not in reverse[callee]:
                reverse[callee].append(caller)
    return {"functions": functions, "call_graph": call_graph, "reverse_call_graph": reverse,
            "classes": {}, "repository": "/repo"}, units


def _write(tmp_path, cg):
    (tmp_path / "call_graph.json").write_text(json.dumps(cg))
    return str(tmp_path)


def _run(tmp_path, cg, units, **kw):
    _write(tmp_path, cg)
    dataset = {"units": [dict(u) for u in units], "metadata": {}}
    out = parser_adapter.apply_reachability_filter(dataset, str(tmp_path), "reachable", **kw)
    return out, [u["id"] for u in out["units"]]


def _ids(units, prefix):
    return sorted(u["id"] for u in units if prefix in u["id"])


def _isolated(lang, name):
    """Load parsers/<lang>/test_pipeline.py in isolation WITHOUT leaving its
    directory on sys.path (its bare-name sibling imports need the directory
    while it loads; a lingering entry re-points later tests' bare imports —
    the test-pollution the first cut of this battery introduced)."""
    tp = _CORE / "parsers" / lang / "test_pipeline.py"
    added = [p for p in (str(tp.parent), str(_CORE)) if p not in sys.path]
    for p in added:
        sys.path.insert(0, p)
    before = set(sys.modules)
    try:
        spec = importlib.util.spec_from_file_location(f"isolated_{lang}_{name}", tp)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for p in added:
            sys.path.remove(p)
        # the bare-name siblings the module imported (call_graph_builder,
        # unit_generator, ...) stay cached under their bare names and would
        # answer a later test's same-named import — drop the ones this load added
        for key in set(sys.modules) - before:
            if "." not in key and key not in ("core", "utilities", "parsers"):
                sys.modules.pop(key, None)


# --- the witnesses (assertion-red at the base on the pre-existing filter) ----

def test_the_core_filter_retains_orphan_roots_when_the_orphan_rate_fires(tmp_path):
    """The falsifier: a seed plus 12 orphans (callers: []) — at the base every
    orphan is pruned ('an orphan is pruned once any seed exists', the issue's
    own probe); with the guard they are retained."""
    cg, units = _graph()
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable")
    kept = [u["id"] for u in out["units"]]
    assert sorted(kept) == ["a.c:main"] + _ids(units, "orphan"), kept
    assert kept[0] == "a.c:main" and len(kept) == 13, kept


def test_the_retained_orphans_carry_their_forward_closure(tmp_path):
    """An orphan root's callees are retained with it (dead-cluster members
    hanging off a retained root), including through a graph-only phantom."""
    cg, units = _graph(orphan_calls={"lib.c:orphan0": ["lib.c:c1"], "lib.c:orphan1": ["MACRO_X"]},
                       extra_units={"lib.c:c1": {"name": "c1", "file_path": "lib.c", "code": "int c1(void){return 1;}"},
                                    "lib.c:c2": {"name": "c2", "file_path": "lib.c", "code": "int c2(void){return 2;}"}})
    # c1 is called by orphan0; c2 is called only by the phantom MACRO_X, which orphan1 calls
    cg["reverse_call_graph"]["lib.c:c2"] = ["MACRO_X"]
    cg["call_graph"]["MACRO_X"] = ["lib.c:c2"]
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable")
    kept = [u["id"] for u in out["units"]]
    assert "lib.c:c1" in kept and "lib.c:c2" in kept, kept
    guard = out["metadata"]["reachability_filter"]["orphan_guard"]
    # 12 roots + c1 + c2 (through the phantom MACRO_X) = 14 of 14 retained,
    # and the record counts CANDIDATES only (the phantom is never counted)
    assert guard["would_prune_units"] == 14 and guard["orphan_roots"] == 12, guard
    assert guard["retained_units"] == 14 and guard["retained_closure_units"] == 2, guard
    assert guard["pruned_after_guard"] == 0, guard


def test_a_dead_cluster_under_a_phantom_is_pruned_when_the_guard_does_not_fire(tmp_path):
    """The guard keeps the advisory's fire condition: 6 orphans + 6 phantom
    clusters = 50% — not strictly above the threshold — so nothing is
    retained (byte-identical to the base's kept set)."""
    cg, units = _graph(orphans=6, clusters=6)
    out, kept = _run(tmp_path, cg, units)
    assert kept == ["a.c:main"], kept


def test_the_guard_stays_silent_below_the_floor(tmp_path):
    """3 orphans (below ORPHAN_MIN_PRUNED_FOR_ADVISORY = 10): the rate would be
    100%, but a tiny prune set is noise — pruned as before."""
    cg, units = _graph(orphans=3)
    out, kept = _run(tmp_path, cg, units)
    assert kept == ["a.c:main"], kept


def test_a_second_pass_with_the_same_seeds_keeps_the_same_units(tmp_path):
    """The same seeds applied to the guard's own output keep exactly the same
    units: the retained roots are still roots (no caller appeared), so the
    guard fires again and keeps them. (Under --llm-reachability the parse runs
    at level 'all' and the refilter is the ONLY pass — no production path runs
    the filter twice; under seed growth a second pass may narrow, which is
    the refilter's job.)"""
    cg, units = _graph()
    out, kept = _run(tmp_path, cg, units)
    out2 = parser_adapter.apply_reachability_filter(out, str(tmp_path), "reachable")
    assert [u["id"] for u in out2["units"]] == kept
    assert out2["metadata"]["reachability_filter"]["orphan_guard"]["orphan_roots"] == 12


# --- the artifact (absence-red at the base) ----------------------------------

def test_the_record_names_the_guard_and_the_final_prune(tmp_path):
    cg, units = _graph(orphans=12, clusters=3)
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable")
    kept = [u["id"] for u in out["units"]]
    assert len(kept) == 13 and "lib.c:cluster0" not in kept, kept
    rf = out["metadata"]["reachability_filter"]
    guard = rf["orphan_guard"]
    assert guard["policy"] == "retain_orphan_roots_and_forward_closure", guard
    assert guard["would_prune_units"] == 15 and guard["orphan_roots"] == 12, guard
    assert guard["orphan_rate_pruned"] == 80.0, guard
    assert guard["retained_units"] == 12 and guard["pruned_after_guard"] == 3, guard
    assert guard["threshold"] == 0.5, guard
    # the record's counts describe the FINAL prune
    assert rf["reachable_units"] == 13 and rf["filtered_out"] == 3, rf
    assert rf["pruned_orphan_count"] == 0 and rf["pruned_in_dead_cluster_count"] == 3, rf
    sidecar = json.loads((tmp_path / "pruned_units.json").read_text())
    assert [u["id"] for u in sidecar["units"]] == _ids(units, "cluster"), sidecar
    assert "orphan guard" in rf["orphan_advisory"] and "RETAINED" in rf["orphan_advisory"], rf["orphan_advisory"]


def test_no_guard_record_when_the_guard_does_not_fire(tmp_path):
    cg, units = _graph(orphans=6, clusters=6)
    out, kept = _run(tmp_path, cg, units)
    assert "orphan_guard" not in out["metadata"]["reachability_filter"], out["metadata"]["reachability_filter"]


def test_the_retained_units_carry_the_marker_and_the_seed_closure_does_not(tmp_path):
    cg, units = _graph(orphan_calls={"lib.c:orphan0": ["lib.c:c1"]},
                       extra_units={"lib.c:c1": {"name": "c1", "file_path": "lib.c", "code": "int c1(void){return 1;}"}})
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable")
    by_id = {u["id"]: u for u in out["units"]}
    assert by_id["a.c:main"].get("orphan_guard_retained") is None
    assert by_id["lib.c:orphan0"]["orphan_guard_retained"] is True
    assert by_id["lib.c:c1"]["orphan_guard_retained"] is True
    assert all(u["reachable"] is True for u in out["units"])


def test_the_llm_decomposition_does_not_count_guard_retained_units_as_llm_gains(tmp_path):
    """#602's units_newly_reachable is the LLM extras' contribution; the
    guard's retained units are not LLM gains."""
    cg, units = _graph()
    out, kept = _run(tmp_path, cg, units, extra_entry_points=set())
    # no extras -> no decomposition; with an extra seed that resolves to nothing new
    out2, kept2 = _run(tmp_path, cg, units, extra_entry_points={"a.c:main"})
    rf = out2["metadata"]["reachability_filter"]
    assert rf["units_newly_reachable"] == 0, rf


# --- the shared helper --------------------------------------------------------

def test_the_shared_helper_reuses_the_advisory_fire_condition():
    from utilities.prune_telemetry import (
        ORPHAN_MIN_PRUNED_FOR_ADVISORY, ORPHAN_RATE_WARN_THRESHOLD, orphan_root_retention,
    )
    reverse = {f"o{i}": [] for i in range(10)}
    retain, guard = orphan_root_retention(set(reverse), {}, reverse)
    assert len(retain) == 10 and guard["orphan_roots"] == 10, guard
    # exactly at the floor with exactly half orphans -> silent
    reverse2 = {**{f"o{i}": [] for i in range(5)}, **{f"c{i}": ["PH"] for i in range(5)}}
    retain2, guard2 = orphan_root_retention(set(reverse2), {}, reverse2)
    assert retain2 == set() and guard2 is None
    assert ORPHAN_MIN_PRUNED_FOR_ADVISORY == 10 and ORPHAN_RATE_WARN_THRESHOLD == 0.5
    # below the floor -> silent even at 100%
    retain3, guard3 = orphan_root_retention({"a", "b"}, {}, {"a": [], "b": []})
    assert retain3 == set() and guard3 is None
    # null graphs tolerated
    retain4, guard4 = orphan_root_retention(set(reverse), None, None)
    assert len(retain4) == 10


# --- the per-language prune sites --------------------------------------------

def _swift(tmp_path, cg, library_mode=False):
    return swift_pipeline.apply_reachability_filter(
        cg, "/tmp/repo", output_dir=str(tmp_path), library_mode=library_mode)


def test_the_swift_pipeline_retains_orphan_roots(tmp_path):
    """The campaign's site: swift-jpeg's decoder core pruned as orphans."""
    cg, _units = _graph()
    result = swift_pipeline.apply_reachability_filter(cg, "/tmp/repo", output_dir=str(tmp_path))
    kept = sorted(result["functions"])
    assert kept == ["a.c:main"] + sorted(f"lib.c:orphan{i}" for i in range(12)), kept
    guard = result["_reachability_filter"]["orphan_guard"]
    assert guard["orphan_roots"] == 12 and guard["retained_units"] == 12, guard
    assert result["_reachability_filter"]["reachable_units"] == 13
    # the pruned graph is the retained set's
    assert "lib.c:orphan0" in result["reverse_call_graph"]


def test_the_swift_pipeline_keep_all_branch_writes_no_guard(tmp_path):
    cg, _units = _graph()
    cg["functions"] = {k: v for k, v in cg["functions"].items() if "main" not in k}
    result = _swift(tmp_path, cg)
    assert "orphan_guard" not in result["_reachability_filter"]


@pytest.mark.parametrize("lang,cls_name", [("c", "CPipelineTest"), ("php", "PHPPipelineTest"),
                                           ("ruby", "RubyPipelineTest"), ("go", "GoPipelineTest"),
                                           ("javascript", "PipelineTest")])
def test_the_class_pipelines_retain_orphan_roots(lang, cls_name, tmp_path):
    mod = _isolated(lang, "issue722")
    functions = {"app.c:main": {"name": "main", "unitType": "function", "file_path": "app.c",
                                "code": "int main(void){return 0;}", "isExported": False, "isStatic": False}}
    units = [{"id": "app.c:main", "metadata": {"direct_calls": [], "direct_callers": []}}]
    for i in range(12):
        fid = f"lib.c:orphan{i}"
        functions[fid] = {"name": f"orphan{i}", "unitType": "function", "file_path": "lib.c",
                         "code": f"int orphan{i}(void){{return {i};}}", "isExported": False, "isStatic": False}
        units.append({"id": fid, "metadata": {"direct_calls": [], "direct_callers": []}})
    (tmp_path / "analyzer.json").write_text(json.dumps({"functions": functions}))
    (tmp_path / "dataset.json").write_text(json.dumps({"units": units}))
    p = getattr(mod, cls_name)(repo_path=str(tmp_path))
    p.analyzer_output_file = str(tmp_path / "analyzer.json")
    p.dataset_file = str(tmp_path / "dataset.json")
    assert p.apply_reachability_filter() is True
    ds = json.loads((tmp_path / "dataset.json").read_text())
    kept = sorted(u["id"] for u in ds["units"])
    assert kept == ["app.c:main"] + sorted(f"lib.c:orphan{i}" for i in range(12)), kept
    rec = ds["metadata"]["reachability_filter"]
    assert rec["orphan_guard"]["orphan_roots"] == 12 and rec["reachable_units"] == 13, rec
    assert all(u.get("orphan_guard_retained") is True for u in ds["units"] if "orphan" in u["id"])


@pytest.mark.parametrize("lang", ["zig", "rust"])
def test_the_per_file_pipelines_retain_orphan_roots(lang):
    """The zig and rust pipelines carry their own prune (the functions-shaped
    sibling of the Swift site): the guard reaches them through the shared helper."""
    mod = _isolated(lang, "issue722b")
    cg, _units = _graph()
    out = mod.apply_reachability_filter(cg, "/tmp/repo")
    kept = sorted(out["functions"])
    assert kept == ["a.c:main"] + sorted(f"lib.c:orphan{i}" for i in range(12)), kept
    guard = out["_reachability_filter"]["orphan_guard"]
    assert guard["orphan_roots"] == 12 and guard["retained_units"] == 12, guard
    assert out["_reachability_filter"]["reachable_units"] == 13


# --- the deliverable: the scan-wide aggregate and the reporter -----------------

_GUARD_PY = {"would_prune_units": 15, "orphan_roots": 12, "retained_units": 12, "pruned_after_guard": 3}
_GUARD_SW = {"would_prune_units": 80, "orphan_roots": 76, "retained_units": 80, "pruned_after_guard": 0}


def test_the_scanner_aggregate_sums_the_guard_across_languages():
    from core.scanner import aggregate_reachability_telemetry
    agg = aggregate_reachability_telemetry({
        "python": {"orphan_guard": _GUARD_PY, "pruned_orphan_count": 0},
        "swift": {"orphan_guard": _GUARD_SW},
        "go": {"pruned_orphan_count": 5}})
    assert agg["orphan_guard"] == {"would_prune_units": 95, "orphan_roots": 88, "retained_units": 92,
                                   "pruned_after_guard": 3, "languages": 2}, agg
    # present-only: a scan where no language fired carries no guard block
    assert "orphan_guard" not in aggregate_reachability_telemetry({"go": {"pruned_orphan_count": 5}})


def test_the_reporter_forwards_the_guard_to_pipeline_stats(tmp_path):
    from core.reporter import build_pipeline_output
    from utilities.file_io import write_json
    results = {"dataset": "t", "code_by_route": {}, "metrics": {"total": 2},
               "confirmed_findings": [], "results": []}
    write_json(tmp_path / "results.json", results)
    write_json(tmp_path / "dataset.json", {
        "metadata": {"reachability_filter": {
            "reachable_units": 13, "original_units": 16, "reduction_percentage": 18.8,
            "orphan_guard": _GUARD_PY, "pruned_orphan_count": 0}},
        "units": []})
    out = tmp_path / "pipeline_output.json"
    build_pipeline_output(results_path=str(tmp_path / "results.json"), output_path=str(out),
                           language="python", repo_name="t/r", processing_level="reachable")
    stats = json.loads(out.read_text())["pipeline_stats"]
    assert stats["orphan_guard"] == _GUARD_PY, stats


# --- the review chain's catches (r1) ------------------------------------------

def test_a_self_recursive_orphan_is_a_root(tmp_path):
    """r1-F4: a recursive orphan (a decoder calling itself) is still an
    orphan — the self-edge is not a caller. With 7 of 12 self-recursive the
    rate stays 100% and the guard fires."""
    cg, units = _graph()
    for i in range(7):
        oid = f"lib.c:orphan{i}"
        cg["call_graph"][oid] = [oid]
        cg["reverse_call_graph"][oid] = [oid]
    out, kept = _run(tmp_path, cg, units)
    assert sorted(kept) == ["a.c:main"] + _ids(units, "orphan"), kept
    assert out["metadata"]["reachability_filter"]["orphan_guard"]["orphan_roots"] == 12


def test_a_root_less_mutually_recursive_pair_is_retained(tmp_path):
    """r1-F2: parse_block <-> parse_sub with no caller outside the pair —
    each member "has a caller" (the other), so a per-node rule pruned the
    decoder's core even when the guard fired. The root is the COMPONENT."""
    cg, units = _graph(extra_units={"dec.c:parse_block": {"name": "parse_block", "file_path": "dec.c", "code": "x"},
                                    "dec.c:parse_sub": {"name": "parse_sub", "file_path": "dec.c", "code": "x"}})
    cg["call_graph"]["dec.c:parse_block"] = ["dec.c:parse_sub"]
    cg["call_graph"]["dec.c:parse_sub"] = ["dec.c:parse_block"]
    cg["reverse_call_graph"]["dec.c:parse_block"] = ["dec.c:parse_sub"]
    cg["reverse_call_graph"]["dec.c:parse_sub"] = ["dec.c:parse_block"]
    out, kept = _run(tmp_path, cg, units)
    assert "dec.c:parse_block" in kept and "dec.c:parse_sub" in kept, kept
    guard = out["metadata"]["reachability_filter"]["orphan_guard"]
    assert guard["orphan_roots"] == 14 and guard["root_components"] == 13, guard
    assert guard["retained_units"] == 14 and guard["pruned_after_guard"] == 0, guard


def test_a_cycle_whose_only_outside_caller_is_a_phantom_stays_pruned(tmp_path):
    """The complement: a cycle entered only by a graph-only id that no root
    reaches is not a root component — it remains pruned and the sentence
    says why (a graph-only caller outside the retained roots' closure)."""
    cg, units = _graph(orphan_calls={"lib.c:orphan0": ["lib.c:orphan1"]},
                       extra_units={"dec.c:pa": {"name": "pa", "file_path": "dec.c", "code": "x"},
                                    "dec.c:pb": {"name": "pb", "file_path": "dec.c", "code": "x"}})
    cg["call_graph"]["dec.c:pa"] = ["dec.c:pb"]
    cg["call_graph"]["dec.c:pb"] = ["dec.c:pa"]
    cg["reverse_call_graph"]["dec.c:pa"] = ["dec.c:pb", "MACRO_ENTRY"]
    cg["reverse_call_graph"]["dec.c:pb"] = ["dec.c:pa"]
    out, kept = _run(tmp_path, cg, units)
    assert "dec.c:pa" not in kept and "dec.c:pb" not in kept, kept
    guard = out["metadata"]["reachability_filter"]["orphan_guard"]
    # orphan1 has an outside caller (orphan0), so 11 roots; the pair is entered
    # only by MACRO_ENTRY, which no root reaches
    assert guard["orphan_roots"] == 11 and guard["pruned_after_guard"] == 2, guard
    assert "a graph-only id on a symmetric graph" in out["metadata"]["reachability_filter"]["orphan_advisory"]


def test_the_asymmetry_class_is_retained_and_still_warned(tmp_path):
    """r1-F3: candidates a REACHABLE unit forward-calls (the #301 asymmetry
    invariant) are retained — they are reachable in truth — and the pre-guard
    count keeps the warning loud instead of healing the graph bug silently."""
    cg, units = _graph()
    cg["call_graph"] = {"a.c:main": [f"lib.c:orphan{i}" for i in range(12)], **{f"lib.c:orphan{i}": [] for i in range(12)}}
    cg["reverse_call_graph"] = {"a.c:main": [], **{f"lib.c:orphan{i}": [] for i in range(12)}}  # the asymmetry: no reverse edges
    out, kept = _run(tmp_path, cg, units)
    assert len(kept) == 13, kept
    rf = out["metadata"]["reachability_filter"]
    assert rf["orphan_guard"]["forward_called_by_reachable_pre_guard"] == 12, rf
    # these twelve are roots as well (no callers at all), so none is retained
    # for the asymmetry reason ALONE — the record partitions the retention
    g = rf["orphan_guard"]
    assert g["orphan_roots"] + g["retained_closure_units"] + g["retained_asymmetry_units"] == g["retained_units"] == 12, g
    assert g["retained_asymmetry_units"] == 0, g
    assert rf["pruned_forward_called_by_reachable_count"] == 0, rf
    assert "ASYMMETRY" in rf["warning"] and "12" in rf["warning"], rf
    assert "forward-called by a REACHABLE unit" in rf["orphan_advisory"]


def test_an_asymmetry_retained_unit_keeps_its_own_callees(tmp_path):
    """r2-F1: a unit retained because a reachable unit calls it is reachable
    in truth — the units IT calls are retained with it, so the post-guard
    invariant stays 0 and the pre-guard count carries the warning."""
    cg, units = _graph(orphan_calls={"lib.c:orphan0": ["lib.c:d1"]},
                       extra_units={"lib.c:d1": {"name": "d1", "file_path": "lib.c", "code": "x"},
                                    "lib.c:d2": {"name": "d2", "file_path": "lib.c", "code": "x"}})
    cg["call_graph"]["a.c:main"] = ["lib.c:d1"]          # the asymmetry: no reverse edge
    cg["call_graph"]["lib.c:d1"] = ["lib.c:d2"]
    cg["reverse_call_graph"]["lib.c:d1"] = ["lib.c:orphan0", "PHANTOM"]
    cg["reverse_call_graph"]["lib.c:d2"] = ["lib.c:d1"]
    out, kept = _run(tmp_path, cg, units)
    assert "lib.c:d1" in kept and "lib.c:d2" in kept, kept
    rf = out["metadata"]["reachability_filter"]
    g = rf["orphan_guard"]
    assert g["forward_called_by_reachable_pre_guard"] == 1 and g["retained_asymmetry_units"] == 1, g
    # 12 roots + d1 (asymmetry only) + d2 (closure-only) = every candidate retained
    assert g["retained_closure_units"] == 1 and g["pruned_after_guard"] == 0, g
    assert g["orphan_roots"] + g["retained_closure_units"] + g["retained_asymmetry_units"] == g["retained_units"], g
    assert rf["pruned_forward_called_by_reachable_count"] == 0, rf
    assert "1 would-be-pruned unit(s) were forward-called" in rf["warning"], rf["warning"]


def test_the_asymmetry_warning_is_unchanged_when_the_guard_is_silent(tmp_path):
    """Below the floor the guard does not fire and the pre-existing invariant
    path is byte-identical: the asym-pruned units stay pruned and warned."""
    cg, units = _graph(orphans=3)
    cg["call_graph"] = {"a.c:main": [f"lib.c:orphan{i}" for i in range(3)], **{f"lib.c:orphan{i}": [] for i in range(3)}}
    cg["reverse_call_graph"] = {"a.c:main": [], **{f"lib.c:orphan{i}": [] for i in range(3)}}
    out, kept = _run(tmp_path, cg, units)
    assert kept == ["a.c:main"], kept
    rf = out["metadata"]["reachability_filter"]
    assert "orphan_guard" not in rf and rf["pruned_forward_called_by_reachable_count"] == 3, rf
    assert "ASYMMETRY" in rf["warning"]


def test_the_candidates_are_the_dataset_units_not_the_graph_functions(tmp_path):
    """r1-F4 (M11): the core filter's candidate universe is the DATASET unit
    ids — a graph-only function id (no unit) is never a candidate."""
    cg, units = _graph()
    cg["functions"]["lib.c:ghost"] = {"name": "ghost", "file_path": "lib.c", "code": "x", "unit_type": "function"}
    cg["call_graph"]["lib.c:ghost"] = []
    cg["reverse_call_graph"]["lib.c:ghost"] = []
    out, kept = _run(tmp_path, cg, units)
    assert "lib.c:ghost" not in kept
    assert out["metadata"]["reachability_filter"]["orphan_guard"]["would_prune_units"] == 12


def test_the_reporter_sums_the_guard_over_the_per_language_merge(tmp_path):
    """r2-F3: the multi-language shape (each language's record under
    metadata.per_language) must carry the guard's counters like the single
    language shape does — summed, present-only."""
    from core.reporter import build_pipeline_output
    from utilities.file_io import write_json
    results = {"dataset": "t", "code_by_route": {}, "metrics": {"total": 2},
               "confirmed_findings": [], "results": []}
    write_json(tmp_path / "results.json", results)
    per_language = {
        "python": {"units": 16, "reachability_filter": {
            "original_units": 16, "reachable_units": 13, "reduction_percentage": 18.8,
            "orphan_guard": _GUARD_PY, "orphan_advisory": "python guard sentence"}},
        "go": {"units": 80, "reachability_filter": {
            "original_units": 80, "reachable_units": 80, "reduction_percentage": 0,
            "orphan_guard": _GUARD_SW}},
        "c": {"units": 5, "reachability_filter": {
            "original_units": 5, "reachable_units": 5, "reduction_percentage": 0}},
    }
    write_json(tmp_path / "dataset.json", {"metadata": {"per_language": per_language}, "units": []})
    out = tmp_path / "pipeline_output.json"
    build_pipeline_output(results_path=str(tmp_path / "results.json"), output_path=str(out),
                           language="python", repo_name="t/r", processing_level="reachable")
    stats = json.loads(out.read_text())["pipeline_stats"]
    assert stats["orphan_guard"] == {"would_prune_units": 95, "orphan_roots": 88, "retained_units": 92,
                                     "pruned_after_guard": 3, "languages": 2}, stats
    assert "python: python guard sentence" in stats["orphan_advisory"], stats


# --- the review chain's catches (r3) ------------------------------------------

@pytest.mark.parametrize("extras", [set(), {"lib.c:orphan0"}, {"lib.c:orphan0", "lib.c:orphan1", "lib.c:orphan2"},
                                    {f"lib.c:orphan{i}" for i in range(11)}])
def test_the_kept_set_is_monotone_in_the_llm_extras(tmp_path, extras):
    """r3-F1: promoting some orphan roots as entry points (the LLM path's
    expected outcome on a missing-edge repo) shrinks the candidate set and
    with it the rate — the combined-seed guard alone could go SILENT and prune
    the roots the structural pass had kept (13 -> 4). The structural
    baseline's retention rides along, so extras can only add."""
    cg, units = _graph()
    _write(tmp_path, cg)
    base = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable")
    _write(tmp_path, cg)
    withx = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable",
        extra_entry_points=extras)
    kept_base = {u["id"] for u in base["units"]}
    kept_x = {u["id"] for u in withx["units"]}
    assert kept_base <= kept_x, (sorted(kept_base - kept_x), extras)
    assert len(kept_x) == 13, (len(kept_x), extras)
    rf = withx["metadata"]["reachability_filter"]
    assert "orphan_guard" in rf, rf   # present whichever pass's retention applied
    # every unit kept through the guard is marked, whichever pass retained it
    # — minus the ones the extras themselves seeded (a seed is not a guard keep)
    assert sum(1 for u in withx["units"] if u.get("orphan_guard_retained")) == 12 - len(extras), extras


def test_the_decomposition_never_credits_the_llm_with_a_guard_retained_unit(tmp_path):
    """r3-F2: the #602 counterfactual is the structural pass AS IT RUNS — guard
    included — so a guard-retained orphan is never reported as an LLM gain."""
    cg, units = _graph()
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable",
        extra_entry_points={"lib.c:orphan0"})
    rf = out["metadata"]["reachability_filter"]
    assert rf["structural_reachable_units"] == 13, rf
    assert rf["units_newly_reachable"] == 0, rf


def test_orphan_root_files_are_deterministic_across_hash_seeds(tmp_path):
    """r3-F3: the top-files tie order must not follow set iteration."""
    import subprocess, sys as _sys
    code = ("import sys; sys.path.insert(0, %r); from utilities.prune_telemetry import orphan_root_retention; "
            "cands={f'f{i}.c:o' for i in range(12)}; rcg={c: [] for c in cands}; "
            "print(orphan_root_retention(cands, {}, rcg)[1]['orphan_root_files'])" % (str(_CORE),))
    outs = set()
    for seed in ("0", "1", "2", "3"):
        r = subprocess.run([_sys.executable, "-c", code], capture_output=True, text=True,
                           env=dict(__import__("os").environ, PYTHONHASHSEED=seed))
        outs.add(r.stdout.strip())
    assert len(outs) == 1, outs


def _library_fixture():
    """12 orphans, 6 of them exported (library seeds): with --library-mode the
    six become seeds and the candidate set falls to 6 — below the floor — so
    the combined-seed guard alone would go silent and prune the other six,
    keeping FEWER units than the run without the flag."""
    cg, units = _graph()
    for i in range(12):
        # library_seed_ids reads a missing is_exported as exported — spell it out
        cg["functions"][f"lib.c:orphan{i}"]["is_exported"] = i < 6
    return cg, units


def test_library_mode_never_keeps_fewer_units_than_the_plain_run_swift(tmp_path):
    cg, _units = _library_fixture()
    plain = swift_pipeline.apply_reachability_filter(cg, "/tmp/repo", output_dir=str(tmp_path))
    lib = swift_pipeline.apply_reachability_filter(cg, "/tmp/repo", output_dir=str(tmp_path), library_mode=True)
    assert len(lib["functions"]) >= len(plain["functions"]) == 13, (len(lib["functions"]), len(plain["functions"]))
    g = lib["_reachability_filter"]["orphan_guard"]
    # r5-F1: the run-level numbers describe THIS run (six would-be-pruned, all
    # six retained); the baseline's own twelve live under baseline_record
    assert g["evaluated_on"] == "detector_only", g
    assert g["would_prune_units"] == 6 and g["retained_units"] == 6 and g["pruned_after_guard"] == 0, g
    assert g["baseline_record"]["retained_units"] == 12 and g["baseline_retained_units"] == {"detector_only": 12}, g


@pytest.mark.parametrize("lang,cls_name", [("c", "CPipelineTest"), ("javascript", "PipelineTest"),
                                           ("php", "PHPPipelineTest"), ("ruby", "RubyPipelineTest"),
                                           ("go", "GoPipelineTest")])
def test_library_mode_never_keeps_fewer_units_than_the_plain_run_class(lang, cls_name, tmp_path):
    mod = _isolated(lang, "issue722lib")
    functions = {"app.c:main": {"name": "main", "unitType": "function", "file_path": "app.c",
                                "code": "int main(void){return 0;}", "isExported": False, "isStatic": False}}
    units = [{"id": "app.c:main", "metadata": {"direct_calls": [], "direct_callers": []}}]
    for i in range(12):
        fid = f"lib.c:orphan{i}"
        functions[fid] = {"name": f"orphan{i}", "unitType": "function", "file_path": "lib.c",
                          "code": f"int orphan{i}(void){{return {i};}}", "isExported": i < 6, "isStatic": False}
        units.append({"id": fid, "metadata": {"direct_calls": [], "direct_callers": []}})

    def run(library_mode):
        d = tmp_path / f"{library_mode}"
        d.mkdir()
        (d / "analyzer.json").write_text(json.dumps({"functions": functions}))
        (d / "dataset.json").write_text(json.dumps({"units": units}))
        p = getattr(mod, cls_name)(repo_path=str(d), library_mode=library_mode)
        p.analyzer_output_file = str(d / "analyzer.json")
        p.dataset_file = str(d / "dataset.json")
        assert p.apply_reachability_filter() is True
        ds = json.loads((d / "dataset.json").read_text())
        return ds

    plain, lib = run(False), run(True)
    assert len(plain["units"]) == 13
    assert len(lib["units"]) >= 13, (len(lib["units"]), len(plain["units"]))
    g = lib["metadata"]["reachability_filter"]["orphan_guard"]
    assert g["evaluated_on"] == "detector_only", g
    assert g["would_prune_units"] == 6 and g["retained_units"] == 6 and g["pruned_after_guard"] == 0, g
    assert g["baseline_record"]["retained_units"] == 12, g
    # r4-F2: the library-baseline retention carries the marker too; r5-F3: the
    # six exported orphans are library SEEDS here, so only the six the guard
    # alone kept carry it
    marked = sorted(u["id"] for u in lib["units"] if u.get("orphan_guard_retained"))
    assert marked == sorted(f"lib.c:orphan{i}" for i in range(6, 12)), marked


def test_library_mode_with_extras_never_reports_a_structural_keep_as_an_llm_gain(tmp_path):
    """r4-F1: under library mode + extras the detector-only baseline's retention
    belongs to the no-extras library run's kept set — never an LLM gain."""
    cg, units = _library_fixture()
    _write(tmp_path, cg)
    lib = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable",
        library_mode=True, extra_entry_points={"a.c:main"})
    rf = lib["metadata"]["reachability_filter"]
    assert len(lib["units"]) == 13
    assert rf["structural_reachable_units"] == 13 and rf["units_newly_reachable"] == 0, rf


def test_turning_library_mode_on_never_shrinks_an_extras_run(tmp_path):
    """r4-F3: the extras-without-library-seeds run is a seed subset of the
    library + extras run; its retention rides along, so the flag can only add."""
    cg, units = _graph(clusters=12, extra_units={"lib.c:x": {"name": "x", "file_path": "lib.c", "code": "x"}})
    for i in range(12):
        cg["functions"][f"lib.c:orphan{i}"]["is_exported"] = i < 6
    cg["functions"]["lib.c:x"]["is_exported"] = False
    # x (itself phantom-called, so not a root) reaches every cluster; the
    # analyzer walks the REVERSE graph, so x must appear as the clusters' caller
    cg["call_graph"]["lib.c:x"] = [f"MACRO{i}" for i in range(12)]
    for i in range(12):
        cg["call_graph"][f"MACRO{i}"] = [f"lib.c:cluster{i}"]
        cg["reverse_call_graph"][f"lib.c:cluster{i}"] = ["MACRO{i}", "lib.c:x"]
    cg["reverse_call_graph"]["lib.c:x"] = ["PH"]
    _write(tmp_path, cg)
    off = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable",
        extra_entry_points={"lib.c:x"})
    _write(tmp_path, cg)
    on = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable",
        library_mode=True, extra_entry_points={"lib.c:x"})
    kept_off = {u["id"] for u in off["units"]}
    kept_on = {u["id"] for u in on["units"]}
    assert len(kept_off) == 26 and kept_off <= kept_on, (len(kept_off), sorted(kept_off - kept_on))
    # without the third baseline the library run kept 20 (the six exported
    # orphans became seeds, the candidate set fell to six — below the floor)
    assert on["metadata"]["reachability_filter"]["orphan_guard"]["baseline_retained_units"].get(
        "extras_without_library") == 12, on["metadata"]["reachability_filter"]["orphan_guard"]


def test_a_borrowed_record_describes_the_run_not_the_baseline(tmp_path):
    """r5-F1: when the run's own guard is silent and a baseline's fired, the
    run-level record and the advisory describe THIS run — its own would-be
    prune, what rode along, what remains — never the counterfactual pass
    (which said '12 remain pruned' on a run that pruned nothing)."""
    cg, units = _graph(orphans=13, extra_units={"lib.c:x": {"name": "x", "file_path": "lib.c", "code": "x"},
                                               **{f"lib.c:z{i}": {"name": f"z{i}", "file_path": "lib.c", "code": "x"} for i in range(11)}})
    # x is phantom-called (not a root) and reaches z0..z10 through symmetric edges
    cg["call_graph"]["lib.c:x"] = [f"lib.c:z{i}" for i in range(11)]
    for i in range(11):
        cg["reverse_call_graph"][f"lib.c:z{i}"] = ["lib.c:x"]
    cg["reverse_call_graph"]["lib.c:x"] = ["PHX"]
    out, kept = _run(tmp_path, cg, units, extra_entry_points={"lib.c:x", *[f"lib.c:orphan{i}" for i in range(7)]})
    rf = out["metadata"]["reachability_filter"]
    g = rf["orphan_guard"]
    assert "baseline_record" in g and g["evaluated_on"] == "structural", g   # the run's own guard was silent
    # the run-level numbers are the RUN's: six would-be-pruned orphans, all retained
    assert g["would_prune_units"] == 6 and g["retained_units"] == 6, g
    assert g["pruned_after_guard"] == rf["filtered_out"] == 0, (g, rf)
    # the counterfactual pass's own numbers are labelled as such
    assert g["baseline_record"]["would_prune_units"] == 25 and g["baseline_record"]["pruned_after_guard"] == 12, g
    assert "this run's own guard did not fire" in rf["orphan_advisory"], rf["orphan_advisory"]
    assert "0 remain pruned" in rf["orphan_advisory"], rf["orphan_advisory"]


def test_a_both_fire_record_describes_the_run_over_the_union(tmp_path):
    """r6-F1: the run's own guard fires AND a baseline's retention adds a unit
    the own closure missed — the outcome keys describe the RUN (the union over
    the run's candidates), so pruned_after_guard equals filtered_out and the
    advisory never reports a kept unit as pruned."""
    # 20 orphans, 6 exported (library seeds); the exported e calls a phantom
    # (forward-only) that calls c (reverse-only) — the run's own closure cannot
    # reach c from any of its roots, the detector-only baseline (where e is a
    # root) can
    cg, units = _graph(orphans=20, extra_units={"lib.c:c": {"name": "c", "file_path": "lib.c", "code": "x"}})
    for i in range(20):
        cg["functions"][f"lib.c:orphan{i}"]["is_exported"] = i < 6
    cg["functions"]["lib.c:c"]["is_exported"] = False
    e = "lib.c:orphan0"
    cg["call_graph"][e] = ["PH"]
    cg["reverse_call_graph"]["lib.c:c"] = ["PH"]
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable", library_mode=True)
    kept = {u["id"] for u in out["units"]}
    assert "lib.c:c" in kept, kept
    rf = out["metadata"]["reachability_filter"]
    g = rf["orphan_guard"]
    assert rf["filtered_out"] == 0 and g["pruned_after_guard"] == 0, (rf, g)
    assert g["retained_units"] + g["pruned_after_guard"] == g["would_prune_units"], g
    assert g["baseline_added_units"] == 1 and g["own_pass_retained_units"] == g["retained_units"] - 1, g
    assert "remain pruned" not in rf["orphan_advisory"], rf["orphan_advisory"]


def _both_fire_cg():
    """The r6/r7 both-fire shape: 20 orphans, 6 exported; the exported orphan0
    calls a phantom (forward-only) that calls c (reverse-only) — the run's own
    closure cannot reach c, the detector-only baseline (where orphan0 is a
    root) can."""
    cg, units = _graph(orphans=20, extra_units={"lib.c:c": {"name": "c", "file_path": "lib.c", "code": "x"}})
    for i in range(20):
        cg["functions"][f"lib.c:orphan{i}"]["is_exported"] = i < 6
    cg["functions"]["lib.c:c"]["is_exported"] = False
    cg["call_graph"]["lib.c:orphan0"] = ["PH"]
    cg["reverse_call_graph"]["lib.c:c"] = ["PH"]
    return cg, units


@pytest.mark.parametrize("lang", ["swift", "zig", "rust"])
def test_the_both_fire_record_is_partitioned_at_the_per_file_sites(lang):
    mod = _isolated(lang, "both")
    cg, _units = _both_fire_cg()
    out = mod.apply_reachability_filter(cg, "/tmp/repo", library_mode=True)
    assert "lib.c:c" in out["functions"]
    g = out["_reachability_filter"]["orphan_guard"]
    assert g["pruned_after_guard"] == 0 and g["retained_units"] + g["pruned_after_guard"] == g["would_prune_units"], g
    assert g["baseline_added_units"] == 1 and g["own_pass_retained_units"] == g["retained_units"] - 1, g
    assert g["orphan_roots"] + g["retained_closure_units"] + g["retained_asymmetry_units"] == g["own_pass_retained_units"], g


@pytest.mark.parametrize("lang,cls_name", [("c", "CPipelineTest")])
def test_the_both_fire_record_is_partitioned_at_the_class_sites(lang, cls_name, tmp_path):
    """(the JavaScript pipeline builds its graph from the analyzer output, not
    unit metadata — its library baseline is covered by the library-mode test)"""
    mod = _isolated(lang, "bothcls")
    functions = {"app.c:main": {"name": "main", "unitType": "function", "file_path": "app.c",
                                "code": "int main(void){return 0;}", "isExported": False, "isStatic": False}}
    units = [{"id": "app.c:main", "metadata": {"direct_calls": [], "direct_callers": []}}]
    for i in range(20):
        fid = f"lib.c:orphan{i}"
        functions[fid] = {"name": f"orphan{i}", "unitType": "function", "file_path": "lib.c",
                          "code": f"int orphan{i}(void){{return {i};}}", "isExported": i < 6, "isStatic": False}
        units.append({"id": fid, "metadata": {"direct_calls": [], "direct_callers": []}})
    functions["lib.c:c"] = {"name": "c", "unitType": "function", "file_path": "lib.c", "code": "x",
                            "isExported": False, "isStatic": False}
    units.append({"id": "lib.c:c", "metadata": {"direct_calls": [], "direct_callers": []}})
    # the class sites build their graph from unit metadata: orphan0 -> PH (forward only), PH -> c (reverse only)
    units[1]["metadata"]["direct_calls"] = ["PH"]
    units[-1]["metadata"]["direct_callers"] = ["PH"]
    (tmp_path / "analyzer.json").write_text(json.dumps({"functions": functions}))
    (tmp_path / "dataset.json").write_text(json.dumps({"units": units}))
    p = getattr(mod, cls_name)(repo_path=str(tmp_path), library_mode=True)
    p.analyzer_output_file = str(tmp_path / "analyzer.json")
    p.dataset_file = str(tmp_path / "dataset.json")
    assert p.apply_reachability_filter() is True
    ds = json.loads((tmp_path / "dataset.json").read_text())
    assert "lib.c:c" in {u["id"] for u in ds["units"]}
    g = ds["metadata"]["reachability_filter"]["orphan_guard"]
    assert g["pruned_after_guard"] == 0 and g["baseline_added_units"] == 1, g
    assert g["orphan_roots"] + g["retained_closure_units"] + g["retained_asymmetry_units"] == g["own_pass_retained_units"], g


def test_no_guard_retained_unit_is_ever_an_llm_gain(tmp_path):
    """r7-F2: the third baseline's retention (extras without library seeds) is
    excluded from units_newly_reachable like every other guard retention."""
    cg, units = _library_fixture()
    cg["functions"]["lib.c:x"] = {"name": "x", "file_path": "lib.c", "code": "x", "is_exported": False}
    units.append({"id": "lib.c:x", "name": "x", "file_path": "lib.c", "code": "x", "unit_type": "function"})
    cg["call_graph"]["lib.c:x"] = []
    cg["reverse_call_graph"]["lib.c:x"] = ["PH"]
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable",
        library_mode=True, extra_entry_points={"lib.c:x"})
    rf = out["metadata"]["reachability_filter"]
    marked = {u["id"] for u in out["units"] if u.get("orphan_guard_retained")}
    assert rf["units_newly_reachable"] == 1, rf          # x itself (the extra seed), nothing the guard kept
    assert marked == {f"lib.c:orphan{i}" for i in range(6, 12)}, marked   # the six the guard alone kept
    assert rf["structural_reachable_units"] + rf["units_newly_reachable"] == len(out["units"]), rf


def _borrowed_asym_cg():
    """r8-F1's shape: the run's own guard is silent (six candidates under
    library mode), the detector-only baseline fires, and its retention covers
    c — which the exported seed orphan0 forward-calls through a forward-only
    edge (the run's own asymmetry class)."""
    cg, units = _library_fixture()
    units.append({"id": "lib.c:c", "name": "c", "file_path": "lib.c", "code": "x", "unit_type": "function"})
    cg["functions"]["lib.c:c"] = {"name": "c", "file_path": "lib.c", "code": "x", "unit_type": "function", "is_exported": False}
    cg["call_graph"]["lib.c:orphan0"] = ["lib.c:c"]
    cg["reverse_call_graph"]["lib.c:c"] = ["PH"]
    return cg, units


def test_the_borrowed_record_counts_the_run_asymmetry_at_core(tmp_path):
    cg, units = _borrowed_asym_cg()
    out, kept = _run(tmp_path, cg, units, library_mode=True)
    assert "lib.c:c" in kept
    rf = out["metadata"]["reachability_filter"]
    g = rf["orphan_guard"]
    assert "baseline_record" in g and g["forward_called_by_reachable_pre_guard"] == 1, g
    assert "ASYMMETRY" in rf["warning"] and "orphan guard retained them" in rf["warning"], rf["warning"]


def test_the_borrowed_record_counts_the_run_asymmetry_at_swift(tmp_path):
    cg, _units = _borrowed_asym_cg()
    result = swift_pipeline.apply_reachability_filter(cg, "/tmp/repo", output_dir=str(tmp_path), library_mode=True)
    assert "lib.c:c" in result["functions"]
    rf = result["_reachability_filter"]
    g = rf["orphan_guard"]
    assert "baseline_record" in g and g["forward_called_by_reachable_pre_guard"] == 1, g
    assert "ASYMMETRY" in rf["warning"], rf["warning"]


def test_the_borrowed_record_counts_the_run_asymmetry_at_a_class_site(tmp_path):
    mod = _isolated("c", "borrowedasym")
    functions = {"app.c:main": {"name": "main", "unitType": "function", "file_path": "app.c",
                                "code": "int main(void){return 0;}", "isExported": False, "isStatic": False}}
    units = [{"id": "app.c:main", "metadata": {"direct_calls": [], "direct_callers": []}}]
    for i in range(12):
        fid = f"lib.c:orphan{i}"
        functions[fid] = {"name": f"orphan{i}", "unitType": "function", "file_path": "lib.c",
                          "code": f"int orphan{i}(void){{return {i};}}", "isExported": i < 6, "isStatic": False}
        units.append({"id": fid, "metadata": {"direct_calls": [], "direct_callers": []}})
    functions["lib.c:c"] = {"name": "c", "unitType": "function", "file_path": "lib.c", "code": "x",
                            "isExported": False, "isStatic": False}
    units.append({"id": "lib.c:c", "metadata": {"direct_calls": [], "direct_callers": ["PH"]}})
    units[1]["metadata"]["direct_calls"] = ["lib.c:c"]     # orphan0 (exported seed) -> c, forward only
    (tmp_path / "analyzer.json").write_text(json.dumps({"functions": functions}))
    (tmp_path / "dataset.json").write_text(json.dumps({"units": units}))
    p = mod.CPipelineTest(repo_path=str(tmp_path), library_mode=True)
    p.analyzer_output_file = str(tmp_path / "analyzer.json")
    p.dataset_file = str(tmp_path / "dataset.json")
    assert p.apply_reachability_filter() is True
    ds = json.loads((tmp_path / "dataset.json").read_text())
    assert "lib.c:c" in {u["id"] for u in ds["units"]}
    g = ds["metadata"]["reachability_filter"]["orphan_guard"]
    assert "baseline_record" in g and g["forward_called_by_reachable_pre_guard"] == 1, g


def test_a_reverse_only_edge_carries_the_closure(tmp_path):
    """r5-F2: the analyzer's forward edges are the reverse graph inverted; an
    edge recorded only there must carry the guard's closure too (a retained
    root's callee reached only through the reverse graph is kept)."""
    cg, units = _graph(orphan_calls={"lib.c:orphan0": ["lib.c:r1"]},
                       extra_units={"lib.c:r1": {"name": "r1", "file_path": "lib.c", "code": "x"},
                                    "lib.c:r2": {"name": "r2", "file_path": "lib.c", "code": "x"}})
    # r1 -> r2 exists ONLY in the reverse graph (the forward graph lacks it)
    cg["reverse_call_graph"]["lib.c:r2"] = ["lib.c:r1"]
    cg["call_graph"]["lib.c:r1"] = []
    out, kept = _run(tmp_path, cg, units)
    assert "lib.c:r1" in kept and "lib.c:r2" in kept, kept
    g = out["metadata"]["reachability_filter"]["orphan_guard"]
    assert g["retained_closure_units"] == 2 and g["pruned_after_guard"] == 0, g


def test_the_merged_sentence_names_the_baseline_addition(tmp_path):
    """r8-F3: when the own guard fires and a baseline adds units, the advisory
    says so."""
    cg, units = _both_fire_cg()
    _write(tmp_path, cg)
    out = parser_adapter.apply_reachability_filter(
        {"units": [dict(u) for u in units], "metadata": {}}, str(tmp_path), "reachable", library_mode=True)
    rf = out["metadata"]["reachability_filter"]
    assert rf["orphan_guard"]["baseline_added_units"] == 1, rf["orphan_guard"]
    assert "1 unit(s) of that closure were added by the detector_only baseline guard(s)" in rf["orphan_advisory"], rf["orphan_advisory"]
    assert "remain pruned" not in rf["orphan_advisory"]


def test_a_unit_kept_only_by_the_extras_baseline_is_never_an_llm_gain(tmp_path):
    """r7-F2's own shape: the structural and detector-only guards are SILENT and
    only the extras-without-library baseline fires — its retention must still
    be excluded from units_newly_reachable (the C4 revert of the exclusion
    hunk survived every other fixture)."""
    cg, units = _library_fixture()
    # x (phantom-called, not a root) reaches twelve phantom-called clusters
    units += [{"id": f"lib.c:cluster{i}", "name": f"cluster{i}", "file_path": "lib.c", "code": "x", "unit_type": "function"} for i in range(12)]
    units.append({"id": "lib.c:x", "name": "x", "file_path": "lib.c", "code": "x", "unit_type": "function"})
    for i in range(12):
        cg["functions"][f"lib.c:cluster{i}"] = {"name": f"cluster{i}", "file_path": "lib.c", "code": "x", "unit_type": "function", "is_exported": False}
    cg["functions"]["lib.c:x"] = {"name": "x", "file_path": "lib.c", "code": "x", "unit_type": "function", "is_exported": False}
    cg["call_graph"]["lib.c:x"] = [f"MACRO{i}" for i in range(12)]
    for i in range(12):
        cg["call_graph"][f"MACRO{i}"] = [f"lib.c:cluster{i}"]
        cg["reverse_call_graph"][f"lib.c:cluster{i}"] = ["MACRO{i}", "lib.c:x"]
    cg["reverse_call_graph"]["lib.c:x"] = ["PHX"]
    out, kept = _run(tmp_path, cg, units, library_mode=True, extra_entry_points={"lib.c:x"})
    rf = out["metadata"]["reachability_filter"]
    g = rf["orphan_guard"]
    assert g["evaluated_on"] == "extras_without_library", g      # only the third baseline fired
    assert g["baseline_retained_units"] == {"extras_without_library": 12}, g
    marked = {u["id"] for u in out["units"] if u.get("orphan_guard_retained")}
    assert marked == {f"lib.c:orphan{i}" for i in range(6, 12)}, marked
    # x and the twelve clusters it reaches ARE the extras' doing (13); the six
    # guard-kept orphans are not — without the exclusion this would read 19
    assert rf["structural_reachable_units"] == 7 and rf["units_newly_reachable"] == 13, rf
    assert rf["structural_reachable_units"] + rf["units_newly_reachable"] + len(marked) == len(kept), rf


def test_an_asymmetry_unit_no_root_reaches_is_still_retained(tmp_path):
    """The asymmetry class SEEDS the closure (r2-F1): a unit a reachable unit
    forward-calls is retained even when no orphan root reaches it — without
    the asymmetry seeds the guard would keep the roots and prune it."""
    cg, units = _graph(extra_units={"lib.c:d1": {"name": "d1", "file_path": "lib.c", "code": "x"},
                                    "lib.c:d2": {"name": "d2", "file_path": "lib.c", "code": "x"}})
    cg["call_graph"]["a.c:main"] = ["lib.c:d1"]           # forward-only: the asymmetry
    cg["call_graph"]["lib.c:d1"] = ["lib.c:d2"]
    cg["reverse_call_graph"]["lib.c:d1"] = ["PH"]          # a phantom caller: not a root
    cg["reverse_call_graph"]["lib.c:d2"] = ["lib.c:d1"]
    out, kept = _run(tmp_path, cg, units)
    assert "lib.c:d1" in kept and "lib.c:d2" in kept, kept
    g = out["metadata"]["reachability_filter"]["orphan_guard"]
    assert g["retained_asymmetry_units"] == 1 and g["retained_closure_units"] == 1 and g["pruned_after_guard"] == 0, g
    assert g["orphan_roots"] + g["retained_closure_units"] + g["retained_asymmetry_units"] == g["retained_units"] == 14, g
