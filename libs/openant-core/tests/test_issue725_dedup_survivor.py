"""#725: a caller/callee collapse never removes every finding of a group.

The caller/callee dedup removes a callee whose sole recorded caller carries
the same non-zero CWE. Removals were computed against the original set with
no requirement that a representative survive: in a call cycle (mutual
recursion) each member is the other's sole callee, so the dedup removed
every finding in the cycle. The fix keeps one representative per group of
findings joined by collapse edges whenever every member would be removed;
a chain keeps its head exactly as before.

The witnesses assert on the kept list the pre-existing helper produces.
"""
import json
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from core import reporter  # noqa: E402


def _finding(key, cwe=79):
    return {"route_key": key, "unit_id": key, "verdict": "vulnerable", "finding": "vulnerable",
            "attack_vector": "a", "reasoning": "r", "cwe_id": cwe, "cwe_name": "XSS"}


def _run(tmp_path, findings, reverse, all_results=None):
    """Write the reverse call graph and return the arguments for the REAL
    dedup; every test calls the production function in its own body so the
    assertion is on bytes the shipped code produces."""
    cg = tmp_path / "call_graph.json"
    cg.write_text(json.dumps({"call_graph": {}, "reverse_call_graph": reverse}))
    return findings, all_results if all_results is not None else findings, str(cg)


# --- the witnesses (assertion-red at the base on the pre-existing helper) ----

def test_a_two_cycle_keeps_one_representative(tmp_path):
    """The issue's own shape: A's sole caller is B, B's sole caller is A,
    both CWE-79 — before the fix both were removed."""
    findings = [_finding("unit://A"), _finding("unit://B")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B"], "unit://B": ["unit://A"]}))
    assert len(kept) == 1, kept
    assert kept[0]["route_key"] == "unit://A"   # the lexicographically first key survives


def test_a_three_cycle_keeps_one_representative(tmp_path):
    findings = [_finding(f"unit://{k}") for k in ("A", "B", "C")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://C"], "unit://B": ["unit://A"], "unit://C": ["unit://B"]}))
    assert [f["route_key"] for f in kept] == ["unit://A"], kept


def test_a_self_recursive_finding_survives(tmp_path):
    """A function that is its own sole caller (a self-edge in the reverse
    graph) is one group of one — it is never removed."""
    findings = [_finding("unit://rec")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://rec": ["unit://rec"]}))
    assert len(kept) == 1, kept


def test_a_chain_keeps_its_head_as_before(tmp_path):
    """The control: a chain A -> B -> C (C's sole caller B, B's sole caller
    A) collapses to its head — unchanged behaviour."""
    findings = [_finding(f"unit://{k}") for k in ("A", "B", "C")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://B": ["unit://A"], "unit://C": ["unit://B"]}))
    assert [f["route_key"] for f in kept] == ["unit://A"], kept


def test_the_surviving_representative_is_order_independent(tmp_path):
    """The same cycle described in the opposite order keeps the same key."""
    findings = [_finding("unit://B"), _finding("unit://A")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://B": ["unit://A"], "unit://A": ["unit://B"]}))
    assert [f["route_key"] for f in kept] == ["unit://A"], kept


# --- the contract (absence-red at the base) ----------------------------------

def test_a_cycle_member_with_a_second_caller_keeps_the_other_member(tmp_path):
    """A <-> B, and X also calls A: B's sole caller is A (B collapses into
    A); A has two callers (never a collapse target) — one finding removed,
    one kept, as the sole-caller rule intends."""
    findings = [_finding(f"unit://{k}") for k in ("A", "B", "X")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B", "unit://X"], "unit://B": ["unit://A"]}))
    assert sorted(f["route_key"] for f in kept) == ["unit://A", "unit://X"], kept



def test_a_cycle_with_different_cwes_is_never_collapsed(tmp_path):
    """Same CWE is the collapse condition: a cycle of different CWEs keeps
    every finding (two groups by CWE never merge)."""
    findings = [_finding("unit://A", 79), _finding("unit://B", 89)]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B"], "unit://B": ["unit://A"]}))
    assert len(kept) == 2, kept


def test_a_cycle_of_unknown_cwes_is_never_collapsed(tmp_path):
    """CWE-0 never matches: a cycle of unknown CWEs keeps both findings."""
    findings = [_finding("unit://A", 0), _finding("unit://B", 0)]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B"], "unit://B": ["unit://A"]}))
    assert len(kept) == 2, kept


def test_a_cycle_with_an_unconfirmed_member_keeps_the_confirmed_one(tmp_path):
    """A <-> B where only A is confirmed: B is not a collapse candidate (it
    carries no finding), so A — whose sole caller B is not a confirmed
    finding — is kept; nothing is removed."""
    findings = [_finding("unit://A")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B"], "unit://B": ["unit://A"]}))
    assert len(kept) == 1, kept


def test_a_mixed_chain_and_cycle_keep_one_per_group(tmp_path):
    """A <-> B (a cycle) and B -> C (a chain hanging off the cycle): one
    group — the representative survives, the rest collapse; exactly one
    finding remains."""
    findings = [_finding(f"unit://{k}") for k in ("A", "B", "C")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B"], "unit://B": ["unit://A"], "unit://C": ["unit://B"]}))
    assert [f["route_key"] for f in kept] == ["unit://A"], kept


# --- the real runner ---------------------------------------------------------

def _results(findings, reverse, metrics_vulnerable):
    return {
        "dataset": "dedup-cycle",
        "results": [dict(f, verdict="vulnerable") for f in findings],
        "code_by_route": {f["route_key"]: "x" for f in findings},
        "confirmed_findings": [{"unit_id": f["route_key"], "route_key": f["route_key"],
                                "verdict": "vulnerable", "finding": "vulnerable", "attack_vector": "a"}
                               for f in findings],
        "metrics": {"total": len(findings), "vulnerable": metrics_vulnerable},
        "call_graph": {"call_graph": {}, "reverse_call_graph": reverse},
    }


def test_the_pipeline_output_reports_a_cycle_with_its_representative(tmp_path):
    """Through the real reporter: a two-cycle yields one finding, and the
    dedup metric counts the one removal (not two)."""
    from core.reporter import build_pipeline_output
    results = _results([_finding("app.py:A"), _finding("app.py:B")],
                       {"app.py:A": ["app.py:B"], "app.py:B": ["app.py:A"]}, 2)
    rp = tmp_path / "results.json"
    rp.write_text(json.dumps(results))
    (tmp_path / "call_graph.json").write_text(json.dumps({"reverse_call_graph": results["call_graph"]["reverse_call_graph"]}))
    out = tmp_path / "pipeline_output.json"
    build_pipeline_output(results_path=str(rp), output_path=str(out), language="python", repo_name="t/r")
    data = json.loads(out.read_text())
    assert len(data["findings"]) == 1, data["findings"]
    assert data["findings"][0]["location"] == {"file": "app.py", "function": "A"}, data["findings"][0]
    summary = data["results"]
    assert summary["vulnerable"] == 1 and summary["vulnerable_before_dedup"] == 2, summary
    # the dedup delta counts the ONE removal, never the two the cycle would lose
    assert summary["deduplicated"] == 1, summary


# --- the review chain's catches (r1) ------------------------------------------

def test_a_chain_hanging_below_a_cycle_never_supplies_the_representative(tmp_path):
    """r1-F1: a chain member whose sole caller is a cycle member sorts first
    — the representative must still come from the cycle (the callee-into-
    caller policy: the leaf collapses into its caller, the cycle keeps one)."""
    findings = [_finding("unit://A"), _finding("unit://Y"), _finding("unit://Z")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://Y"], "unit://Y": ["unit://Z"], "unit://Z": ["unit://Y"]}))
    assert [f["route_key"] for f in kept] == ["unit://Y"], kept


def test_a_chain_whose_head_sorts_after_its_callee_still_collapses(tmp_path, capsys):
    """r1-F2: a plain chain is never mistaken for a cycle — the callee
    collapses into its caller even when the callee's key sorts first, and
    no representative line is printed."""
    findings = [_finding("unit://A"), _finding("unit://Z")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://Z"]}))
    assert [f["route_key"] for f in kept] == ["unit://Z"], kept
    assert "surviving representative" not in capsys.readouterr().err


def test_a_lone_self_call_is_kept_without_a_dedup_line(tmp_path, capsys):
    """r1-F3: a lone self-call is simply never removed — nothing is
    announced as a cycle survivor."""
    findings = [_finding("unit://rec")]
    kept = reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://rec": ["unit://rec"]}))
    assert len(kept) == 1, kept
    err = capsys.readouterr().err
    assert "surviving representative" not in err and "Deduplicated" not in err, err


def test_a_cycle_announces_its_representative(tmp_path, capsys):
    findings = [_finding("unit://A"), _finding("unit://B")]
    reporter._dedup_caller_callee(*_run(tmp_path, findings, {"unit://A": ["unit://B"], "unit://B": ["unit://A"]}))
    assert "Kept unit://A as the surviving representative of a caller/callee cycle" in capsys.readouterr().err
