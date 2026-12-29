"""Shared per-unit reachability-prune telemetry (Sol+Fable design).

Lives in ``utilities`` so BOTH the core (Python) reachability filter and the
per-language parser filters (Swift today; the class-based siblings can adopt it)
import it without a parser->core layering inversion — parsers already depend on
``utilities`` (file_io, agentic_enhancer), never on ``core``.

ADDITIVE, all-language. The telemetry itself changes which units survive
NOWHERE; the #722 orphan guard beside it (``orphan_root_retention``) is the
one decision this module makes about survival, and every prune site calls it
BEFORE filtering so the telemetry describes the final prune.
"""
import os
import sys
from collections import Counter

from utilities.file_io import open_utf8


# #301: above this share of pruned units being ORPHANS, surface a scan-summary
# advisory. Advisory only, deliberately NOT the reserved ``warning`` slot (the
# forward-asymmetry / blackout class owns that): an orphan is a missing-edge
# ROOT *candidate* — genuinely dead code is also an orphan, so a high rate is a
# call-graph HEALTH signal to check (dispatch-table targets prune as orphans:
# #295/#298/#299), never a proven defect count.
ORPHAN_RATE_WARN_THRESHOLD = 0.5

# #301 (wave catch): the advisory stays silent on tiny prune sets — the same
# rate on 3 units is noise where on 3,000 it is the signal the issue filed.
ORPHAN_MIN_PRUNED_FOR_ADVISORY = 10

# #722: the advisory's fire condition, promoted to a decision input. A prune
# set that is mostly orphans is a call graph missing its edges, not a repo
# full of dead code — so when the advisory would fire, the filter RETAINS
# every orphan root and its forward closure instead of pruning it (the
# reachability-safe direction: an over-seeded unit costs analysis, a pruned
# one costs a finding). The advisory and the guard share ONE condition, so
# they can never disagree about the same prune set.
ORPHAN_GUARD_POLICY = "retain_orphan_roots_and_forward_closure"


def _candidate_sccs(candidates, call_graph):
    """Strongly connected components of the candidate-induced subgraph
    (call_graph edges restricted to candidates) — iterative Tarjan, O(V+E),
    deterministic order (sorted starts). Iterative on purpose: a 200k-deep
    chain must not depend on the recursion limit."""
    index, low, on_stack, stack, sccs = {}, {}, set(), [], []
    counter = 0
    for start in sorted(candidates):
        if start in index:
            continue
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        work = [(start, iter([c for c in (call_graph.get(start) or []) if c in candidates]))]
        while work:
            node, it = work[-1]
            advanced = False
            for callee in it:
                if callee not in index:
                    index[callee] = low[callee] = counter
                    counter += 1
                    stack.append(callee)
                    on_stack.add(callee)
                    work.append((callee, iter([c for c in (call_graph.get(callee) or []) if c in candidates])))
                    advanced = True
                    break
                if callee in on_stack:
                    low[node] = min(low[node], index[callee])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                scc = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    scc.append(w)
                    if w == node:
                        break
                sccs.append(scc)
    return sccs


def orphan_root_retention(would_prune_ids, call_graph, reverse_call_graph,
                          reachable_ids=None):
    """#722: the orphan-rate guard over the ids a filter is about to prune.

    ``would_prune_ids``: every candidate unit id minus the reachable closure
    (the PRE-guard closure). ``reachable_ids``: that pre-guard closure, so the
    asymmetry class can be retained and counted (a candidate that a reachable
    unit forward-calls is a wrong prune by the #301 invariant — retained here
    because it is reachable in truth, and still warned about there).
    Returns ``(retain_ids, guard_record_or_None)`` — an empty set and ``None``
    when the guard does not fire (fewer than ``ORPHAN_MIN_PRUNED_FOR_ADVISORY``
    candidates, or a root share at or below ``ORPHAN_RATE_WARN_THRESHOLD``:
    the advisory's own condition). When it fires, the retained set is:

    * every ROOT of the candidate-induced subgraph — a per-node orphan (no
      non-self caller) is one, and so is a whole strongly connected component
      with no caller outside itself (a mutually recursive decoder pair that
      nothing in the graph enters: the issue's own shape, missed by a
      per-node rule because each member "has a caller" — the other one);
      the roots are the rate's numerator;
    * the forward closure of those roots through the UN-pruned call graph —
      through graph-only ids too, since a unit downstream of a retained root
      is in its closure whether or not an intermediate resolved to a unit —
      intersected with the candidate set;
    * the asymmetry class: candidates forward-called by a pre-guard reachable
      unit (only when ``reachable_ids`` is given).

    The record carries the pre-retention numbers (the would-be-pruned total,
    the roots, the rate) beside the retained and the remaining prune, so the
    artifact explains the decision that the final counts embody.
    """
    call_graph = call_graph or {}
    reverse_call_graph = reverse_call_graph or {}
    candidates = set(would_prune_ids)
    if len(candidates) < ORPHAN_MIN_PRUNED_FOR_ADVISORY:
        return set(), None
    roots = set()
    root_sccs = 0
    for scc in _candidate_sccs(candidates, call_graph):
        members = set(scc)
        # a self-edge (c == m) is already excluded: the member is in its own component
        external = any(c not in members
                       for m in scc for c in (reverse_call_graph.get(m) or []))
        if not external:
            roots.update(members)
            root_sccs += 1
    if not roots or len(roots) / len(candidates) <= ORPHAN_RATE_WARN_THRESHOLD:
        return set(), None
    # the asymmetry class seeds the SAME closure (r2-F1): a unit retained
    # because a reachable unit calls it is reachable in truth, so everything
    # it calls is too — retaining it while pruning its callee would re-create
    # the very invariant this guard exists to keep at zero.
    asym = set()
    if reachable_ids:
        asym = {c for r in reachable_ids for c in (call_graph.get(r) or []) if c in candidates}
    # the closure walks call_graph ∪ the inverted reverse graph (r5-F2): the
    # analyzer's forward edges are the reverse graph inverted, so an edge
    # recorded only there must carry the closure too (parity with reachability)
    _inv = {}
    for callee, callers in reverse_call_graph.items():
        for caller in callers:
            _inv.setdefault(caller, []).append(callee)
    seeds = roots | asym
    retain, seen, stack = set(), set(seeds), list(seeds)
    while stack:
        node = stack.pop()
        if node in candidates:
            retain.add(node)
        for callee in list(call_graph.get(node) or []) + _inv.get(node, []):
            if callee not in seen:
                seen.add(callee)
                stack.append(callee)
    asym_only = asym - roots
    # the record PARTITIONS the retention: roots + closure-only + asymmetry-only
    # == retained_units (r2-F2)
    root_files = Counter(pid.split(":", 1)[0] for pid in sorted(roots))   # deterministic tie order
    record = {
        "policy": ORPHAN_GUARD_POLICY,
        "threshold": ORPHAN_RATE_WARN_THRESHOLD,
        "would_prune_units": len(candidates),
        "orphan_roots": len(roots),
        "root_components": root_sccs,
        "orphan_rate_pruned": round(100 * len(roots) / len(candidates), 1),
        "retained_units": len(retain),
        "retained_closure_units": len(retain) - len(roots) - len(asym_only),
        "retained_asymmetry_units": len(asym_only),
        "forward_called_by_reachable_pre_guard": len(asym),
        "pruned_after_guard": len(candidates) - len(retain),
        "orphan_root_files": dict(root_files.most_common(3)),
    }
    return retain, record


def borrowed_guard_record(run_candidates, retention, baseline_name, baseline_record,
                          pre_guard_reachable=None, call_graph=None):
    """#722 / r5-F1: the run-level record when the run's OWN guard was silent
    and a seed-subset baseline's guard fired (its retention rode along). The
    run-level fields describe THIS run — its own would-be prune, what rode
    into it, what remains — never the counterfactual pass, whose own numbers
    live under ``baseline_record``. With the pre-guard closure and the call
    graph, the run's own asymmetry class is counted (r7-F4 / r8-F1) so the
    graph-bug warning stays loud on this path too."""
    candidates = set(run_candidates)
    retained = len(retention & candidates)
    record = {
        "policy": ORPHAN_GUARD_POLICY,
        "threshold": ORPHAN_RATE_WARN_THRESHOLD,
        "evaluated_on": baseline_name,
        "would_prune_units": len(candidates),
        "retained_units": retained,
        "pruned_after_guard": len(candidates) - retained,
        "baseline_record": baseline_record,
        "baseline_retained_units": {baseline_name: baseline_record["retained_units"]},
    }
    if pre_guard_reachable is not None and call_graph is not None:
        asym = {c for r in pre_guard_reachable for c in (call_graph.get(r) or []) if c in candidates}
        if asym:
            record["forward_called_by_reachable_pre_guard"] = len(asym)
    return record


def merge_guard_record(own_record, run_candidates, own_retention, extra_retention,
                      baseline_retained):
    """#722 / r6-F1: the run's OWN guard fired AND a seed-subset baseline's
    retention added units the own closure missed. The outcome keys describe
    the RUN — the union of the retentions over the run's own candidates —
    so ``pruned_after_guard`` equals the run's filtered_out; the own pass's
    numbers stay under ``own_pass_retained_units`` and each baseline's own
    retention under ``baseline_retained_units``."""
    candidates = set(run_candidates)
    own_retained = len(set(own_retention) & candidates)
    run_retained = len((set(own_retention) | set(extra_retention)) & candidates)
    merged = dict(own_record)
    merged["own_pass_retained_units"] = own_retained
    merged["baseline_added_units"] = run_retained - own_retained
    merged["retained_units"] = run_retained
    merged["pruned_after_guard"] = len(candidates) - run_retained
    merged["baseline_retained_units"] = dict(baseline_retained)
    return merged


def orphan_guard_advisory(record, total_parsed_units=None):
    """The advisory sentence for a fired guard. The final prune set has few
    orphans left, so the #301 text would stay silent about the decision that
    shaped it; the #741 denominators ride along when the parsed total is
    known (the same float path as the callers' reduction_percentage)."""
    top = ", ".join(f"{f} ({c})" for f, c in record.get("orphan_root_files", {}).items())
    if "baseline_record" in record:
        # r5-F1: this run's own guard was silent; a seed-subset baseline's
        # guard fired and its retention rode along — say exactly that
        base = record["baseline_record"]
        fired = list(record.get("baseline_retained_units", {})) or [record["evaluated_on"]]
        names = fired[0] if len(fired) == 1 else f"{', '.join(fired[:-1])} and {fired[-1]}"
        top = ", ".join(f"{f} ({c})" for f, c in base.get("orphan_root_files", {}).items())
        return (
            f"this run's own guard did not fire (below the floor or at or below the "
            f"threshold) over its {record['would_prune_units']} would-be-pruned unit(s); the "
            f"{names} baseline guard(s) fired (the {record['evaluated_on']} pass: "
            f"{base['orphan_roots']} of {base['would_prune_units']} roots, "
            f"{base['orphan_rate_pruned']}%) and their retention rode along: "
            f"{record['retained_units']} of this run's would-be-pruned "
            f"unit(s) RETAINED, {record['pruned_after_guard']} remain pruned (#722). "
            "Check call-graph edge coverage; orphan-root files: " + top)
    _denoms = ""
    if isinstance(total_parsed_units, int) and total_parsed_units >= record["would_prune_units"]:
        total = total_parsed_units
        prune_fraction = round((1 - (total - record["would_prune_units"]) / total) * 100, 1)
        parsed_rate = round((1 - (total - record["orphan_roots"]) / total) * 100, 1)
        _denoms = (f" DENOMINATORS: orphan_rate_pruned={record['orphan_rate_pruned']}% is a share of the "
                   f"WOULD-BE-PRUNED set only; "
                   f"prune_fraction={prune_fraction}% ({record['would_prune_units']}/{total}) of parsed units "
                   f"was slated for pruning, so the coverage signal is orphan_rate_parsed={parsed_rate}% "
                   f"({record['orphan_roots']}/{total}).")
    _asym = ""
    if record.get("forward_called_by_reachable_pre_guard"):
        _asym = (f"; {record['forward_called_by_reachable_pre_guard']} of them were forward-called by a "
                 "REACHABLE unit (a call-graph asymmetry — retained because they are reachable in truth; "
                 "the asymmetry itself is a graph bug to investigate)")
    _rest = ""
    if record.get("baseline_added_units"):
        _rest += (f"; {record['baseline_added_units']} unit(s) of that closure were added by the "
                  f"{', '.join(record.get('baseline_retained_units', {}))} baseline guard(s)")
    if record["pruned_after_guard"]:
        # after the closure, every remaining prune hangs — through pruned
        # callers — off a graph-only id that no retained unit reaches
        _rest += (f"; {record['pruned_after_guard']} unit(s) remain pruned — each hangs, through pruned "
                  "callers, off a caller outside the retained closure (a graph-only id on a symmetric graph)")
    return (
        f"{record['orphan_roots']} of {record['would_prune_units']} would-be-pruned units "
        f"({record['orphan_rate_pruned']}%) were ORPHANS: roots with no caller outside their own "
        "component, so each was a missing-edge ROOT candidate on a call graph that may be missing "
        "edges (genuinely dead code is also an orphan) — the orphan "
        f"guard RETAINED them and their forward closure ({record['retained_units']} unit(s)) "
        f"instead of pruning{_asym}{_rest} (#722)." + _denoms +
        " Check call-graph edge coverage; orphan-root files: " + top)


def compute_prune_telemetry(reachable_ids, pruned_ids, call_graph, reverse_call_graph,
                            output_dir=None, total_parsed_units=None,
                            orphan_guard=None):
    """Classify every pruned unit + enforce the forward-asymmetry invariant.

    ``orphan_guard`` is the fired guard's record (#722, ``orphan_root_retention``),
    or None. With it, the advisory is the guard's sentence: the pruned set handed
    in is the FINAL one (the orphans were retained), so the #301 rate over it
    would stay silent about the decision that shaped it.

    Classifies each prune as ``orphan`` (no non-self caller => missing-edge ROOT
    candidate) or ``dead_cluster`` (has a pruned caller => downstream shadow), and
    computes the hard INVARIANT ``pruned_forward_called_by_reachable_count`` (a REACHABLE
    unit forward-calling a PRUNED one = call_graph/reverse_call_graph asymmetry = a
    definitively wrong prune; expect 0).

    Contract:
      - ``pruned_ids`` is iterated as given — pass a SORTED list for a deterministic
        ``pruned_by_file`` tie-ordering.
      - ``call_graph``/``reverse_call_graph`` MUST be the UN-pruned graphs. Feeding a
        pruned graph (every edge to a pruned node already stripped) forces the invariant
        to a manufactured 0 — silently disabling it. This is the single highest-risk arg.
      - When ``output_dir`` is given and something was pruned, writes ``pruned_units.json``
        (best-effort; a telemetry failure never propagates).
      - ``total_parsed_units`` is the caller's PARSED total (its ``original_units``).
        It cannot be derived here: ``reachable_ids`` is the closure over the call
        graph's functions while ``pruned_ids`` is over the caller's units, so
        ``len(reachable_ids) + len(pruned_ids)`` over-counts by every graph-only
        node. Supply it and the advisory also carries ``orphan_rate_parsed`` (the
        coverage signal) and the prune fraction; omit it and the advisory text is
        byte-identical to before (#741).

    Returns ``(extra_rf_keys, asym_warning_or_None, orphan_advisory_or_None)`` — the caller merges the keys into
    its own base rf (original_units/entry_points/... stay caller-owned) and applies its
    own warning precedence (e.g. a blackout warning may override the asymmetry one).

    Telemetry is ADVISORY and must never crash the filter step, so a malformed
    present-but-null graph is treated as empty (consistent with the callers' missing-key
    defaulting) rather than raising.
    """
    from collections import Counter
    call_graph = call_graph or {}
    reverse_call_graph = reverse_call_graph or {}
    pruned_set = set(pruned_ids)
    pruned_records, by_file = [], Counter()
    orphan_by_file = Counter()
    orphan_ct = cluster_ct = 0
    for pid in pruned_ids:
        callers = [c for c in (reverse_call_graph.get(pid) or []) if c != pid]
        bucket = "dead_cluster" if callers else "orphan"
        orphan_ct += bucket == "orphan"
        cluster_ct += bucket == "dead_cluster"
        by_file[pid.split(":", 1)[0]] += 1
        # wave catch (test-validity): the advisory's "top files" pointer must
        # rank by ORPHAN-heavy files (the missing-edge candidates), not the
        # combined counter — a dead-cluster-heavy file is downstream of a
        # pruned root and would misdirect the edge-coverage check.
        if bucket == "orphan":
            orphan_by_file[pid.split(":", 1)[0]] += 1
        pruned_records.append({"id": pid, "file": pid.split(":", 1)[0],
                               "callers": sorted(callers), "bucket": bucket})
    asym = {callee for c in reachable_ids for callee in (call_graph.get(c) or [])
            if callee in pruned_set}
    extra = {
        "pruned_orphan_count": orphan_ct,
        "pruned_in_dead_cluster_count": cluster_ct,
        "pruned_forward_called_by_reachable_count": len(asym),
        "pruned_by_file": dict(by_file.most_common(20)),
    }
    if pruned_ids and output_dir:   # full sidecar (uncapped, id-sorted); best-effort
        try:
            import json as _json
            # open_utf8 (not bare open) per the repo file-io convention enforced by
            # tests/test_file_io.py::test_no_bare_open_in_non_test_code.
            with open_utf8(os.path.join(output_dir, "pruned_units.json"), "w") as _f:
                _json.dump({"schema_version": 1,
                            "units": sorted(pruned_records, key=lambda r: r["id"])}, _f, indent=2)
            extra["pruned_units_path"] = "pruned_units.json"
        except Exception as _e:
            print(f"  [Warning] could not write pruned_units.json: {_e}", file=sys.stderr)
    asym_warning = None
    if asym:
        asym_warning = (
            f"{len(asym)} pruned unit(s) are forward-called by a REACHABLE unit "
            "(call_graph/reverse_call_graph ASYMMETRY) — genuinely-reachable units were silently "
            "pruned. Investigate graph symmetry (test_callgraph_symmetry).")
    # #301: the orphan-rate advisory — the classification that distinguishes
    # "genuinely dead code" from "the call graph is missing an edge" previously
    # reached no consumer at all. Present-only (None at/below the threshold and
    # when nothing pruned). Since #722 every production caller passes the
    # guard's record when the condition fires, so THIS branch is reached only
    # by a caller that skipped the guard (the helper's own contract, pinned by
    # the #741 tests).
    # wave catches: (a) an absolute floor — 2-of-3 at 66% is not the same
    # evidence as 3128-of-5370 at 58%, so tiny sets stay silent; (b) absence is
    # a three-way overload (never ran / nothing pruned / rate at-or-below) — a
    # consumer distinguishing them checks pruned_orphan_count's presence.
    if (not asym and orphan_guard is not None
            and orphan_guard.get("forward_called_by_reachable_pre_guard")):
        # #722 / r1-F3: the guard retains the asymmetry class (and its
        # closure), so the final invariant reads 0 — the PRE-guard count
        # keeps the graph bug loud. A live post-guard invariant (asym
        # non-empty) keeps its own warning instead.
        asym_warning = (
            f"{orphan_guard['forward_called_by_reachable_pre_guard']} would-be-pruned unit(s) were "
            "forward-called by a REACHABLE unit (call_graph/reverse_call_graph ASYMMETRY) — the orphan "
            "guard retained them; the asymmetry itself remains a graph bug. Investigate graph symmetry "
            "(test_callgraph_symmetry).")
    orphan_advisory = None
    if orphan_guard is not None:
        # #722: the rate keys describe the WOULD-BE prune (the guard's input),
        # so a record never reads as "nothing was an orphan" after a retention.
        if "orphan_rate_pruned" in orphan_guard:
            extra["orphan_rate_pruned"] = orphan_guard["orphan_rate_pruned"]
        if ("orphan_roots" in orphan_guard and isinstance(total_parsed_units, int)
                and total_parsed_units >= orphan_guard["would_prune_units"]):
            extra["orphan_rate_parsed"] = round(
                (1 - (total_parsed_units - orphan_guard["orphan_roots"]) / total_parsed_units) * 100, 1)
        orphan_advisory = orphan_guard_advisory(orphan_guard, total_parsed_units)
    elif (len(pruned_ids) >= ORPHAN_MIN_PRUNED_FOR_ADVISORY
            and orphan_ct / len(pruned_ids) > ORPHAN_RATE_WARN_THRESHOLD):
        rate = round(100 * orphan_ct / len(pruned_ids), 1)
        # #741: the denominator inverts the advisory's meaning on a SMALL prune
        # set. ``rate`` is a share of the PRUNED set, so when the filter keeps
        # almost everything (the library-mode shape) the denominator shrinks
        # toward the orphan count and the rate explodes — the advisory reads
        # scariest exactly where coverage is best (measured: 76 of 80 = 95% on a
        # run that pruned only 80 of 359 units and KEPT the library core,
        # 164/172; the unflagged run, which really did drop the core, read a
        # LOWER 84% because its pruned denominator was 315). So print all three
        # numbers, each NAMED: the per-pruned rate is only readable next to the
        # prune fraction, and the per-parsed rate is the coverage signal.
        # PRESENTATION ONLY — the fire condition above is untouched; promoting
        # this advisory to a decision input is #722's policy ask, not this.
        extra["orphan_rate_pruned"] = rate
        # A caller that cannot supply the parsed total keeps the pruned rate
        # alone rather than a denominator this helper guessed (see the contract
        # note above). A total below the pruned count is a caller bug — stay
        # silent rather than render a rate above 100%.
        _denoms = ""
        if isinstance(total_parsed_units, int) and total_parsed_units >= len(pruned_ids):
            # F1+F2 (fable T1 r1/r2): every printed percentage over this
            # denominator uses ONE float path — round((1 - kept/total) * 100, 1),
            # the formula behind the recorded reduction_percentage
            # (core/parser_adapter.py:598). The naive round(100 * n/total, 1)
            # is algebraically equal but rounds differently on hundreds of
            # (total, n) pairs, which put the printed prune_fraction out of step
            # with the record (F1, 819 pairs) and the two printed rates out of
            # step with EACH OTHER in the same sentence (F2: 809 pairs where the
            # same fraction rendered two ways; 423 pairs where orphan_rate_parsed
            # read HIGHER than prune_fraction — all counts over [1, 3000]).
            _prune_fraction = round(
                (1 - (total_parsed_units - len(pruned_ids)) / total_parsed_units) * 100, 1)
            _parsed_rate = round(
                (1 - (total_parsed_units - orphan_ct) / total_parsed_units) * 100, 1)
            extra["orphan_rate_parsed"] = _parsed_rate
            _denoms = (
                f" DENOMINATORS: orphan_rate_pruned={rate}% "
                f"({orphan_ct}/{len(pruned_ids)}) is a share of the PRUNED set only "
                f"— prune_fraction={_prune_fraction}% "
                f"({len(pruned_ids)}/{total_parsed_units}) of parsed units was pruned, "
                f"so the coverage signal is orphan_rate_parsed={_parsed_rate}% "
                f"({orphan_ct}/{total_parsed_units}). A high orphan_rate_pruned over a "
                "small prune_fraction means a SMALL PRUNE SET, not worse coverage.")
        orphan_advisory = (
            f"{orphan_ct} of {len(pruned_ids)} pruned units ({rate}%) are ORPHANS: "
            "no non-self caller, so each is a missing-edge ROOT candidate (genuinely "
            "dead code is also an orphan — a rate above "
            f"{int(ORPHAN_RATE_WARN_THRESHOLD * 100)}% is a call-graph health "
            "signal, not a proven defect count; dispatch-table targets prune "
            f"as orphans).{_denoms} Check call-graph edge coverage; top files: "
            + ", ".join(f"{f} ({c})" for f, c in sorted(
                orphan_by_file.items(), key=lambda kv: (-kv[1], kv[0]))[:3]))
    return extra, asym_warning, orphan_advisory
