"""Issue #721 — the dependency inliners' assembled enhanced code has a budget.

Every generator (C and JavaScript in both directions, Swift, Rust and Go
upstream-only) concatenated the primary code with every inlined dependency and
caller with no byte cap and no truncation marker, so one unit's assembled
``primary_code`` could grow without bound (34x on a campaign corpus) and, since
analyze has no input cap of its own, the payload was paid at the analyze stage.

Contract locked here:
- the shared selection (``parsers.enhanced_code_budget.budget_chunks``): the
  primary is always kept (truncated only when it alone exceeds the budget); the
  remaining chunks are included in order while the whole fits; the first chunk
  that does not fit ends the selection and an explicit truncation marker is
  appended as its own boundary-separated part; ``0`` disables the budget;
- the C, Swift and Rust generators assemble within the budget and their
  ``files_included`` names only the dependencies whose code is present; an
  assembly that fits is byte-identical to the unbudgeted render and unmarked;
- the JavaScript and Go generators carry the same budget and the same marker
  sentence (literal copies pinned to the Python module);
- the JavaScript budgeted assembly, executed through node, stops at the budget
  with the marker.
"""
from __future__ import annotations

import json
import re
import textwrap
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_CORE_ROOT = Path(__file__).resolve().parents[2]
if str(_CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(_CORE_ROOT))

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is required for the JavaScript generator")


def _run_node_script(script, tmp_path):
    """Run a probe script from a FILE: a probe embedding a budget-sized payload
    is larger than one argv element may be on Linux (128 KiB) or Windows (32 KiB)."""
    probe = tmp_path / "probe.js"
    probe.write_text(script)
    return subprocess.run([NODE, str(probe)], capture_output=True, text=True)


def _budget():
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, budget_chunks, truncation_marker
    return DEFAULT_MAX_ENHANCED_CODE_CHARS, budget_chunks, truncation_marker


def _boundary():
    from parsers.c.unit_generator import FILE_BOUNDARY
    return FILE_BOUNDARY


# --- the shared selection ---------------------------------------------------

def test_the_primary_is_kept_and_the_first_non_fitting_chunk_ends_the_selection():
    budget, budget_chunks, marker = _budget()
    boundary = _boundary()
    chunks = [("PRIMARY", "a.c")] + [(boundary + f"dep{i}", f"d{i}.c") for i in range(10)]
    # budget 400: the primary + the first two chunks fit under (400 - 160); the
    # third does not, and the selection stops there (no skipping ahead)
    per_chunk = len(boundary) + 4
    result = budget_chunks(chunks, 400, boundary)
    assert result.included[0] == ("PRIMARY", "a.c")
    assert len(result.included) == 1 + (400 - 160 - len("PRIMARY")) // per_chunk
    assert len(result.included) < 11
    assert result.omitted == 10 - (len(result.included) - 1)
    assert result.marker == boundary + marker(result.omitted, 400)
    assert result.primary_truncated is False


def test_an_oversized_primary_is_truncated_with_its_own_marker():
    budget, budget_chunks, marker = _budget()
    boundary = _boundary()
    chunks = [("x" * 500, "a.c"), (boundary + "dep", "d.c")]
    result = budget_chunks(chunks, 300, boundary)
    assert result.primary_truncated is True
    assert len(result.included[0][0]) + len(boundary) + len(marker(0, 300, True)) <= 300
    assert result.marker == boundary + marker(0, 300, True)
    assert len(result.included) == 1, "an oversized primary admits no dependency"


def test_zero_or_negative_budget_disables_the_cap():
    budget, budget_chunks, _ = _budget()
    boundary = _boundary()
    chunks = [("x" * 5000, "a.c"), (boundary + "dep", "d.c")]
    for off in (0, -1):
        result = budget_chunks(chunks, off, boundary)
        assert result.included == chunks
        assert result.marker is None


def test_a_fitting_assembly_is_unmarked():
    budget, budget_chunks, _ = _budget()
    boundary = _boundary()
    chunks = [("P", "a.c"), (boundary + "dep", "d.c")]
    result = budget_chunks(chunks, budget, boundary)
    assert result.included == chunks and result.marker is None and result.omitted == 0


def test_the_option_read_takes_the_generator_option_and_rejects_non_integers():
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, MAX_ENHANCED_CODE_CHARS_OPTION, max_enhanced_chars_from
    assert max_enhanced_chars_from(None) == DEFAULT_MAX_ENHANCED_CODE_CHARS
    assert max_enhanced_chars_from({MAX_ENHANCED_CODE_CHARS_OPTION: 123}) == 123
    assert max_enhanced_chars_from({MAX_ENHANCED_CODE_CHARS_OPTION: "many"}) == DEFAULT_MAX_ENHANCED_CODE_CHARS
    assert max_enhanced_chars_from({MAX_ENHANCED_CODE_CHARS_OPTION: True}) == DEFAULT_MAX_ENHANCED_CODE_CHARS


# --- the C generator (the issue's own probe shape) ----------------------------

C_SHAPED = ["c", "php", "ruby", "python"]


def _c_generator(max_chars, lang="c"):
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    gen = object.__new__(module.UnitGenerator)
    gen.call_graph, gen.reverse_call_graph, gen.repo_path = {}, {}, ""
    gen.max_depth, gen.dataset_name = 3, "probe"
    gen.max_enhanced_chars = max_chars
    return gen


def _boundary_of(lang="c"):
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["FILE_BOUNDARY"])
    return module.FILE_BOUNDARY


def _c_deps(n, size):
    return [{"code": f"static int dep{i}(void){{return {i};}} /* {'x' * size} */",
             "file_path": f"d{i}.c", "name": f"dep{i}"} for i in range(n)]


@pytest.mark.parametrize("lang", C_SHAPED)
def test_the_c_assembly_stops_at_the_budget_with_the_marker_and_a_consistent_file_list(lang):
    gen = _c_generator(60_000, lang)
    primary = {"code": "int f(void){return 0;}", "name": "f", "file_path": "a.c"}
    deps = _c_deps(400, 300)
    text, included_up, included_down = gen.assemble_enhanced_code_budgeted(primary, deps, [])
    assert text.startswith("int f(void){return 0;}")
    omitted = len(deps) - len(included_up)
    assert omitted > 0
    assert "(#721)]" in text
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS as budget, truncation_marker as marker  # noqa: PLC0415
    assert text.endswith(marker(omitted, budget))
    # the exact contract: the budget bounds the primary + the included parts; the
    # marker (one boundary + one line) is the disclosure riding on top
    assert len(text) <= budget + len(_boundary_of(lang)) + len(marker(omitted, budget)), len(text)
    files = gen.collect_files_included("a.c", included_up, included_down)
    assert "a.c" in files
    assert all(dep["file_path"] in files for dep in included_up)
    assert all(dep["file_path"] not in files for dep in deps if dep not in included_up)


@pytest.mark.parametrize("lang", C_SHAPED)
def test_the_c_assembly_that_fits_is_unmarked_and_complete(lang):
    budget, _, _ = _budget()
    gen = _c_generator(budget, lang)
    primary = {"code": "int f(void){return 0;}", "name": "f", "file_path": "a.c"}
    deps = _c_deps(3, 10)
    text, included_up, _ = gen.assemble_enhanced_code_budgeted(primary, deps, [])
    assert len(included_up) == 3 and "(#721)" not in text
    unbudgeted = _c_generator(0, lang).assemble_enhanced_code_budgeted(primary, deps, [])[0]
    assert text == unbudgeted, "a fitting assembly must be byte-identical to the unbudgeted render"


@pytest.mark.parametrize("lang", C_SHAPED)
def test_the_c_callers_leg_is_budgeted_after_the_upstream_leg(lang):
    budget, _, marker = _budget()
    gen = _c_generator(budget, lang)
    primary = {"code": "int f(void){return 0;}", "name": "f", "file_path": "a.c"}
    deps = _c_deps(400, 300)
    callers = [{"code": f"void c{i}(void){{f();}} /* {'y' * 300} */", "file_path": f"c{i}.c", "name": f"c{i}"} for i in range(400)]
    text, included_up, included_down = gen.assemble_enhanced_code_budgeted(primary, deps, callers)
    assert len(included_down) == 0, "the upstream leg exhausts the budget before any caller fits"
    omitted = 800 - len(included_up)
    assert text.endswith(marker(omitted, budget))


@pytest.mark.parametrize("lang", C_SHAPED)
def test_the_c_public_assembly_is_budgeted_through_the_generator_option(lang):
    """The issue's falsifier on the pre-existing public method: an assembly that
    stops at a per-unit code-point budget with an explicit marker, on inputs that
    produced an unbounded payload before (assertion-red at the base, where the
    option does not exist and the join is unbounded)."""
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    gen = module.UnitGenerator({}, {"max_enhanced_chars": 60_000})
    primary = {"code": "int f(void){return 0;}", "name": "f", "file_path": "a.c"}
    deps = _c_deps(400, 300)
    text = gen.assemble_enhanced_code(primary, deps, [])
    # the falsifier first, on the bytes the existing method returns (assertion-red
    # at the base, where the option is unknown and the join unbounded); the new
    # symbol is touched only after it
    assert len(text) <= 60_200, len(text)
    assert "(#721)]" in text and text.startswith("int f(void){return 0;}")
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS  # noqa: PLC0415
    assert DEFAULT_MAX_ENHANCED_CODE_CHARS == 60_000


@pytest.mark.parametrize("lang", C_SHAPED)
def test_the_c_unit_path_writes_a_file_list_of_only_the_dependencies_present(lang):
    """The reader reach (Card R): the unit's files_included is written by
    create_unit from the budgeted selection, never from the full dependency
    lists (a caller hunk reverting to the full lists is killed here)."""
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    functions = {"a.c:f": {"name": "f", "file_path": "a.c", "code": "int f(void){return 0;}", "unit_type": "function"}}
    call_graph = {}
    deps = _c_deps(400, 300)
    for i, dep in enumerate(deps):
        fid = f"d{i}.c:dep{i}"
        functions[fid] = {"name": f"dep{i}", "file_path": f"d{i}.c", "code": dep["code"], "unit_type": "function"}
        call_graph.setdefault("a.c:f", []).append(fid)
    gen = module.UnitGenerator({"functions": functions, "call_graph": call_graph, "reverse_call_graph": {}, "repository": "/repo"},
                               {"max_enhanced_chars": 60_000})
    unit = gen.create_unit("a.c:f", functions["a.c:f"])
    origin = unit["code"]["primary_origin"]
    files = origin["files_included"]
    assert files[0] == "a.c"
    assert 1 < len(files) < 401, len(files)
    assert "(#721)]" in unit["code"]["primary_code"]
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS  # noqa: PLC0415
    assert DEFAULT_MAX_ENHANCED_CODE_CHARS == 60_000
    present_files = {dep["file_path"] for dep in deps[:len(files) - 1]}
    assert set(files[1:]) == present_files, "files_included names exactly the dependencies whose code is present"


@needs_node
def test_the_javascript_unit_path_writes_a_file_list_of_only_the_dependencies_present(tmp_path):
    """The reader reach on the JavaScript side: generateUnits writes
    files_included from the budgeted selection (the caller hunk's kill)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    # the resolver reads calls from the primary's CODE (a standalone-call regex),
    # so the body names every dependency
    calls_src = " ".join(f"dep{i}();" for i in range(400))
    functions = {"src/a.js:f": {"name": "f", "code": f"function f(){{ {calls_src} return 0; }}", "startLine": 1, "endLine": 2}}
    for i in range(400):
        functions[f"src/d{i}.js:dep{i}"] = {"name": f"dep{i}", "code": f"function dep{i}(){{return {i};}} /* {'x' * 300} */", "startLine": 1, "endLine": 2}
    analyzer_output = {"functions": functions, "classes": {}, "repoRoot": "/repo"}
    out_json = tmp_path / "analyzer_output.json"
    out_json.write_text(json.dumps(analyzer_output))
    driver = tmp_path / "driver.js"
    driver.write_text(textwrap.dedent(f"""
        const fs = require('fs');
        const {{ UnitGenerator }} = require({json.dumps(str(js_file))});
        const analyzerOutput = JSON.parse(fs.readFileSync({json.dumps(str(out_json))}, 'utf8'));
        const gen = new UnitGenerator('/repo', 'testds', {{ maxDepth: 1, maxEnhancedChars: 60000 }});
        const result = gen.generateUnits(analyzerOutput, null);
        const unit = gen.units.find((u) => u.id === 'src/a.js:f');
        process.stdout.write(JSON.stringify({{ files: unit.code.primary_origin.files_included, marker: unit.code.primary_code.endsWith('(#721)]'), up: unit.code.primary_origin.deps_inlined }}));
    """))
    proc = subprocess.run([NODE, str(driver)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["files"][0] == "src/a.js"
    assert 1 < len(result["files"]) < 401, result
    assert result["marker"] is True
    present = {f"src/d{i}.js" for i in range(len(result["files"]) - 1)}
    assert set(result["files"][1:]) == present, result


# --- the Swift and Rust generators (per-file chunks) ---------------------------

def _sr_call_graph(lang):
    functions = {
        f"{lang}/main.{lang}": {"name": "f", "file_path": f"{lang}/main.{lang}", "code": f"// primary {lang}", "unit_type": "function", "start_line": 1, "end_line": 2},
    }
    for i in range(300):
        fid = f"{lang}/dep{i}.{lang}:d{i}"
        functions[fid] = {"name": f"d{i}", "file_path": f"{lang}/dep{i}.{lang}", "code": f"// dep {i} " + "z" * 300, "unit_type": "function", "start_line": 1, "end_line": 2}
    return {"functions": functions, "classes": {}, "call_graph": {}, "reverse_call_graph": {}}


@pytest.mark.parametrize("lang", ["swift", "rust", "zig"])
def test_the_per_file_generators_stop_at_the_budget_and_keep_the_file_list_honest(lang):
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, truncation_marker
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    cg = _sr_call_graph(lang)
    primary_id = f"{lang}/main.{lang}"
    upstream = {k for k in cg["functions"] if k != primary_id}
    budgeted = module.UnitGenerator(cg, f"/repo/{lang}", 3, DEFAULT_MAX_ENHANCED_CODE_CHARS)
    text, files, _ = budgeted._build_enhanced_code(primary_id, cg["functions"][primary_id], upstream)
    assert text.startswith(f"// primary {lang}")
    # the per-file generators join each part with a blank line too, so the
    # assembled text is at most budget + one boundary + the marker + that joiner
    assert "(#721)]" in text
    assert len(text) <= DEFAULT_MAX_ENHANCED_CODE_CHARS + 2 + len(module.UnitGenerator.FILE_BOUNDARY) + len(truncation_marker(300, DEFAULT_MAX_ENHANCED_CODE_CHARS)), len(text)
    listed = [f for f in files if f != f"{lang}/main.{lang}"]
    assert 0 < len(listed) < 300
    # every listed file's code is present; an unlisted dependency's code is not
    for f in listed:
        assert f in text or any(cg["functions"][k]["code"] in text for k in upstream if cg["functions"][k]["file_path"] == f)
    unbudgeted = module.UnitGenerator(cg, f"/repo/{lang}", 3, 0)
    text0, files0, _ = unbudgeted._build_enhanced_code(primary_id, cg["functions"][primary_id], upstream)
    assert len(files0) == 301 and "(#721)" not in text0 and len(text0) > len(text)


@pytest.mark.parametrize("lang", ["swift", "rust", "zig"])
def test_the_per_file_generators_render_a_fitting_assembly_byte_identically(lang):
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    functions = {
        f"{lang}/main.{lang}": {"name": "f", "file_path": f"{lang}/main.{lang}", "code": "// primary", "unit_type": "function", "start_line": 1, "end_line": 2},
        f"{lang}/dep.{lang}:d": {"name": "d", "file_path": f"{lang}/dep.{lang}", "code": "// dep", "unit_type": "function", "start_line": 1, "end_line": 2},
    }
    cg = {"functions": functions, "classes": {}, "call_graph": {}, "reverse_call_graph": {}}
    primary_id = f"{lang}/main.{lang}"
    budgeted = module.UnitGenerator(cg, "/repo", 3, 60_000)
    unbudgeted = module.UnitGenerator(cg, "/repo", 3, 0)
    assert budgeted._build_enhanced_code(primary_id, functions[primary_id], {f"{lang}/dep.{lang}:d"}) == \
        unbudgeted._build_enhanced_code(primary_id, functions[primary_id], {f"{lang}/dep.{lang}:d"})


# --- the JavaScript and Go literal copies (parity) -----------------------------

@needs_node
def test_the_javascript_literals_match_the_python_module():
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, truncation_marker
    js = (_CORE_ROOT / "parsers" / "javascript" / "unit_generator.js").read_text()
    literal = re.search(r"const DEFAULT_MAX_ENHANCED_CODE_CHARS = (\d+);", js)
    assert literal and int(literal.group(1)) == DEFAULT_MAX_ENHANCED_CODE_CHARS
    # the marker sentence: execute the JS function and compare with the Python one
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    script = (f"const m = require({json.dumps(str(js_file))});"
              "process.stdout.write(m.enhancedCodeTruncationMarker(7, 60000, false));")
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert out.stdout == truncation_marker(7, DEFAULT_MAX_ENHANCED_CODE_CHARS, False), (out.stdout, out.stderr)


def test_the_go_literals_match_the_python_module():
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, truncation_marker
    go = (_CORE_ROOT / "parsers" / "go" / "go_parser" / "generator.go").read_text()
    literal = re.search(r"const DefaultMaxEnhancedCodeChars = (\d+)", go)
    assert literal and int(literal.group(1)) == DEFAULT_MAX_ENHANCED_CODE_CHARS
    # the Go format string renders the SAME sentence as the Python marker for the
    # shapes the generators emit
    assert 'fmt.Sprintf("... [enhanced code truncated at %d chars: %s (#721)]", budget, what)' in go
    assert "%d dependency part(s) omitted" in go and "the primary code was truncated" in go
    go_sentence = "... [enhanced code truncated at %d chars: %s (#721)]" % (DEFAULT_MAX_ENHANCED_CODE_CHARS, "%d dependency part(s) omitted" % 7)
    assert go_sentence == truncation_marker(7, DEFAULT_MAX_ENHANCED_CODE_CHARS)


@needs_node
@needs_node
def test_the_javascript_public_assembly_is_budgeted_through_the_generator_option(tmp_path):
    """The falsifier on the pre-existing public JavaScript method (assertion-red
    at the base, where the option is unknown and the join is unbounded)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    deps = [{"code": f"function dep{i}(){{return {i};}} /* {'x' * 300} */", "filePath": f"d{i}.js", "id": f"d{i}.js:dep{i}"} for i in range(400)]
    script = f"""
const {{ UnitGenerator }} = require({json.dumps(str(js_file))});
const gen = new UnitGenerator('/tmp/issue721-probe', 'probe', {{ maxEnhancedChars: 60000 }});
const funcData = {{ code: 'function f() {{ return 0; }}', filePath: 'a.js' }};
const text = gen._assembleEnhancedCode(funcData, {json.dumps(deps)}, []);
process.stdout.write(JSON.stringify({{ len: text.length, marker: text.endsWith('(#721)]') }}));
"""
    out = _run_node_script(script, tmp_path)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result["len"] <= 60_000 + 200, result
    assert result["marker"] is True, result


@needs_node
def test_the_javascript_budgeted_assembly_stops_at_the_budget_with_the_marker(tmp_path):
    from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS, truncation_marker
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    deps = [{"code": f"function dep{i}(){{return {i};}} /* {'x' * 300} */", "filePath": f"d{i}.js", "id": f"d{i}.js:dep{i}"} for i in range(400)]
    script = f"""
const {{ UnitGenerator }} = require({json.dumps(str(js_file))});
const gen = new UnitGenerator('/tmp/issue721-probe', 'probe', {{}});
const funcData = {{ code: 'function f() {{ return 0; }}', filePath: 'a.js' }};
const deps = {json.dumps(deps)};
const out = gen._assembleEnhancedCodeBudgeted(funcData, deps, []);
process.stdout.write(JSON.stringify({{ len: out.text.length, up: out.includedUpstream.length, marker: out.text.endsWith({json.dumps('(#721)]')}) }}));
"""
    out = _run_node_script(script, tmp_path)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result["marker"] is True
    assert 0 < result["up"] < 400
    assert result["len"] <= DEFAULT_MAX_ENHANCED_CODE_CHARS + 60 + len(truncation_marker(400, DEFAULT_MAX_ENHANCED_CODE_CHARS))


# --- the review chain's catches (r1) ------------------------------------------

@pytest.mark.parametrize("lang", C_SHAPED)
def test_deps_inlined_is_false_when_the_budget_drops_every_dependency(lang):
    """r1-F5: deps_inlined must describe the assembled code, not the resolved
    dependency lists (a 60k primary leaves no room; one dependency resolved)."""
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    functions = {"a.c:f": {"name": "f", "file_path": "a.c", "code": "x" * 59_990, "unit_type": "function"},
                 "d.c:dep": {"name": "dep", "file_path": "d.c", "code": "int dep(void){return 1;}", "unit_type": "function"}}
    gen = module.UnitGenerator({"functions": functions, "call_graph": {"a.c:f": ["d.c:dep"]}, "reverse_call_graph": {}, "repository": "/repo"},
                               {"max_enhanced_chars": 60_000})
    unit = gen.create_unit("a.c:f", functions["a.c:f"])
    origin = unit["code"]["primary_origin"]
    assert origin["deps_inlined"] is False, origin
    assert origin["files_included"] == ["a.c"]


@needs_node
def test_the_javascript_zero_budget_disables_the_cap(tmp_path):
    """r1-F2: an explicit 0 disables the budget in the JavaScript generator too
    (the Python generators' semantics; `??` not `||`)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    deps = [{"code": f"function dep{i}(){{return {i};}} /* {'x' * 300} */", "filePath": f"d{i}.js", "id": f"d{i}.js:dep{i}"} for i in range(400)]
    script = f"""
const {{ UnitGenerator }} = require({json.dumps(str(js_file))});
const gen = new UnitGenerator('/tmp/issue721-probe', 'probe', {{ maxEnhancedChars: 0 }});
const out = gen._assembleEnhancedCodeBudgeted({{ code: 'function f() {{ return 0; }}', filePath: 'a.js' }}, {json.dumps(deps)}, []);
process.stdout.write(JSON.stringify({{ len: out.text.length, up: out.includedUpstream.length, marker: out.text.includes('(#721)') }}));
"""
    out = _run_node_script(script, tmp_path)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result["up"] == 400 and result["marker"] is False and result["len"] > 60_000, result


def test_the_go_truncation_cuts_on_a_rune_boundary():
    """r1-F3: the Go primary truncation must not split a multi-byte UTF-8 rune
    (the Go unit test, run from the Python suite so the evidence is in one place)."""
    import shutil as _shutil
    if not _shutil.which("go"):
        pytest.skip("go is required for the Go parser's unit tests")
    proc = subprocess.run(["go", "test", "-run", "TestIssue721RuneBoundary", "./..."],
                          cwd=str(_CORE_ROOT / "parsers" / "go" / "go_parser"), capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.parametrize("entry", [
    "parsers/c/unit_generator.py", "parsers/php/unit_generator.py", "parsers/ruby/unit_generator.py",
    "parsers/python/unit_generator.py", "parsers/python/parse_repository.py", "parsers/c/test_pipeline.py",
    "parsers/php/test_pipeline.py", "parsers/ruby/test_pipeline.py", "parsers/javascript/test_pipeline.py",
    "parsers/go/test_pipeline.py", "parsers/swift/test_pipeline.py", "parsers/rust/test_pipeline.py", "parsers/zig/test_pipeline.py",
])
def test_every_pipeline_entry_point_exposes_the_budget_flag(entry):
    """r1-F4: the budget is the owner's to tune, so every standalone pipeline
    entry point that exposes --depth also exposes --max-enhanced-chars."""
    # the standalone CLIs import the package root (the pipeline convention:
    # run from libs/openant-core with it on PYTHONPATH)
    import os as _os
    env = dict(_os.environ, PYTHONPATH=str(_CORE_ROOT))
    proc = subprocess.run([sys.executable, str(_CORE_ROOT / entry), "--help"], capture_output=True, text=True,
                          timeout=120, cwd=str(_CORE_ROOT), env=env)
    assert proc.returncode == 0, (entry, proc.stderr[-400:])
    assert "--max-enhanced-chars" in proc.stdout, entry


def test_the_go_binary_exposes_the_budget_flag():
    import shutil as _shutil
    binary = _CORE_ROOT / "parsers" / "go" / "go_parser" / "go_parser"
    if not _shutil.which("go"):
        pytest.skip("go is required to build the Go parser")
    # always rebuilt: a stale binary would answer from before the flag existed
    subprocess.run(["go", "build", "-o", "go_parser", "."], cwd=str(binary.parent), check=True, capture_output=True)
    proc = subprocess.run([str(binary), "all", "-h"], capture_output=True, text=True, timeout=120)
    # Go's flag package prints flags with a single dash, the usage to stderr,
    # and exits 2 on -h
    assert "-max-enhanced-chars" in proc.stdout + proc.stderr, proc.stdout + proc.stderr
    # the generate command registers the flag too
    proc_g = subprocess.run([str(binary), "generate", "-h"], capture_output=True, text=True, timeout=120)
    assert "-max-enhanced-chars" in proc_g.stdout + proc_g.stderr, proc_g.stdout + proc_g.stderr


def test_the_c_standalone_cli_budgets_the_assembly_end_to_end(tmp_path):
    """The flag reaches the assembly through the standalone C generator CLI."""
    call_graph = {"functions": {"a.c:f": {"name": "f", "file_path": "a.c", "code": "int f(void){return 0;}", "unit_type": "function"},
                                 **{f"d{i}.c:dep{i}": {"name": f"dep{i}", "file_path": f"d{i}.c", "code": f"static int dep{i}(void){{return {i};}} /* {'x' * 300} */", "unit_type": "function"} for i in range(200)}},
                  "call_graph": {"a.c:f": [f"d{i}.c:dep{i}" for i in range(200)]}, "reverse_call_graph": {}, "repository": "/repo"}
    (tmp_path / "call_graph.json").write_text(json.dumps(call_graph))
    import os as _os
    proc = subprocess.run([sys.executable, str(_CORE_ROOT / "parsers" / "c" / "unit_generator.py"), str(tmp_path / "call_graph.json"),
                            "--max-enhanced-chars", "20000", "--name", "probe"],
                           capture_output=True, text=True, timeout=120, cwd=str(_CORE_ROOT),
                           env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc.returncode == 0, proc.stderr[-600:]
    dataset = json.loads(proc.stdout)
    unit = dataset["units"][0]
    assert "(#721)]" in unit["code"]["primary_code"]
    assert len(unit["code"]["primary_code"]) <= 20_000 + 60 + 120
    assert unit["code"]["primary_origin"]["deps_inlined"] is True
    assert 1 < len(unit["code"]["primary_origin"]["files_included"]) < 201


# --- the flag plumbing's wiring hunks (r1-F4's reach, the reader side) ---------

PIPELINE_CLASSES = {
    "c": ("parsers.c.test_pipeline", "CPipelineTest"),
    "php": ("parsers.php.test_pipeline", "PHPPipelineTest"),
    "ruby": ("parsers.ruby.test_pipeline", "RubyPipelineTest"),
    "javascript": ("parsers.javascript.test_pipeline", "PipelineTest"),
    "go": ("parsers.go.test_pipeline", "GoPipelineTest"),
}


@pytest.mark.parametrize("lang", ["go", "javascript"])
def test_the_subprocess_pipelines_store_the_budget_option(lang):
    """The Go and JavaScript pipeline classes store the option from their
    constructor (the param and assignment hunks' kill: a reverted parameter is a
    TypeError, a reverted assignment leaves the attribute missing)."""
    module_name, cls_name = PIPELINE_CLASSES[lang]
    import os as _os
    lang_dir = _CORE_ROOT / "parsers" / lang
    driver = (f"import sys, json; sys.path.insert(0, {json.dumps(str(lang_dir))}); sys.path.insert(0, {json.dumps(str(_CORE_ROOT))});"
              f"from test_pipeline import {cls_name}; p = {cls_name}('/tmp/issue721-nonexistent-repo', max_enhanced_chars=123);"
              "print(p.max_enhanced_chars)")
    proc = subprocess.run([sys.executable, "-c", driver], capture_output=True, text=True, timeout=120,
                          cwd=str(lang_dir), env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc.returncode == 0, (lang, proc.stderr[-400:])
    assert proc.stdout.strip() == "123", lang


@pytest.mark.parametrize("lang", ["c", "php", "ruby"])
def test_every_pipeline_class_carries_the_budget_option_to_its_generator(lang):
    """The in-process class pipelines: the option is stored on the pipeline and
    reaches the unit generator's options through the one builder (the param /
    __init__ / builder hunks). The Go and JavaScript pipelines invoke a binary
    and a script, so their reach is the command line they build (pinned on the
    source below)."""
    module_name, cls_name = PIPELINE_CLASSES[lang]
    # the pipeline modules import their siblings by bare name (they run as
    # scripts from their own directory), so the construction is driven from
    # that directory
    import os as _os
    lang_dir = _CORE_ROOT / "parsers" / lang
    driver = (f"import sys, json; sys.path.insert(0, {json.dumps(str(lang_dir))}); sys.path.insert(0, {json.dumps(str(_CORE_ROOT))});"
              f"from test_pipeline import {cls_name}; p = {cls_name}('/tmp/issue721-nonexistent-repo', max_enhanced_chars=123, name='ds');"
              "print(json.dumps(p._unit_generator_options()))")
    proc = subprocess.run([sys.executable, "-c", driver], capture_output=True, text=True, timeout=120,
                          cwd=str(lang_dir), env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc.returncode == 0, (lang, proc.stderr[-400:])
    opts = json.loads(proc.stdout)
    # the behavioural reach: the option the unit generator is BUILT with
    assert opts["max_enhanced_chars"] == 123 and opts["dataset_name"] == "ds", (lang, opts)


@pytest.mark.parametrize("entry", [
    "parsers/c/test_pipeline.py", "parsers/php/test_pipeline.py", "parsers/ruby/test_pipeline.py",
    "parsers/javascript/test_pipeline.py", "parsers/go/test_pipeline.py",
    "parsers/swift/test_pipeline.py", "parsers/rust/test_pipeline.py", "parsers/zig/test_pipeline.py",
    "parsers/python/parse_repository.py", "parsers/c/unit_generator.py", "parsers/php/unit_generator.py",
    "parsers/ruby/unit_generator.py", "parsers/python/unit_generator.py",
])
def test_every_entry_point_forwards_the_budget_flag(entry):
    """The forward from argparse to the generator is pinned on the source of
    each entry point (a one-line wiring hunk; its revert drops the forward)."""
    source = (_CORE_ROOT / entry).read_text()
    if entry == "parsers/javascript/test_pipeline.py":
        # its main unpacks the arg into a local before the pipeline call: both
        # lines are the forward
        assert "max_enhanced_chars = args.max_enhanced_chars" in source and "max_enhanced_chars=max_enhanced_chars" in source, entry
        return
    assert ("max_enhanced_chars=args.max_enhanced_chars" in source
            or "'max_enhanced_chars': args.max_enhanced_chars" in source), entry


def test_the_python_parse_repository_passes_the_option_through():
    """parse_repository builds the generator options from its options dict: the
    budget flows through the library entry point Python scans use."""
    source = (_CORE_ROOT / "parsers" / "python" / "parse_repository.py").read_text()
    assert "max_enhanced_chars = options.get('max_enhanced_chars'" in source
    assert "'max_enhanced_chars': max_enhanced_chars," in source


# --- the review chain's catches (r2) ------------------------------------------

@pytest.mark.parametrize("lang", ["swift", "rust", "zig"])
def test_the_per_file_generators_deps_inlined_describes_the_assembled_code(lang):
    """r2-F1: deps_inlined on the per-file generators is written from the
    budgeted selection, not the resolved upstream set."""
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    functions = {f"{lang}/main.{lang}": {"name": "f", "file_path": f"{lang}/main.{lang}", "code": "x" * 59_990, "unit_type": "function", "start_line": 1, "end_line": 2},
                 f"{lang}/dep.{lang}:d": {"name": "d", "file_path": f"{lang}/dep.{lang}", "code": "// dep", "unit_type": "function", "start_line": 1, "end_line": 2}}
    cg = {"functions": functions, "classes": {}, "call_graph": {f"{lang}/main.{lang}": [f"{lang}/dep.{lang}:d"]}, "reverse_call_graph": {}}
    gen = module.UnitGenerator(cg, "/repo", 3, 60_000)
    unit = gen._generate_unit(f"{lang}/main.{lang}", functions[f"{lang}/main.{lang}"])
    assert unit["code"]["primary_origin"]["deps_inlined"] is False, unit["code"]["primary_origin"]
    assert unit["code"]["primary_origin"]["files_included"] == [f"{lang}/main.{lang}"]


@needs_node
def test_the_javascript_cli_budgets_the_assembly_end_to_end(tmp_path):
    """r2-F2: the standalone JavaScript CLI's --max-enhanced-chars reaches the
    assembly (the argument-parsing hunk's kill)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    functions = {"src/a.js:f": {"name": "f", "code": "function f(){ " + " ".join(f"dep{i}();" for i in range(400)) + " return 0; }", "startLine": 1, "endLine": 2}}
    for i in range(400):
        functions[f"src/d{i}.js:dep{i}"] = {"name": f"dep{i}", "code": f"function dep{i}(){{return {i};}} /* {'x' * 300} */", "startLine": 1, "endLine": 2}
    (tmp_path / "analyzer_output.json").write_text(json.dumps({"functions": functions, "classes": {}, "repoRoot": "/repo"}))
    out_file = tmp_path / "dataset.json"
    proc = subprocess.run([NODE, str(js_file), str(tmp_path / "analyzer_output.json"), "--output", str(out_file),
                           "--max-enhanced-chars", "1000"], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-600:]
    dataset = json.loads(out_file.read_text())
    unit = next(u for u in dataset["units"] if u["id"] == "src/a.js:f")
    assert "(#721)]" in unit["code"]["primary_code"] and len(unit["code"]["primary_code"]) <= 1000 + 60 + 120


@pytest.mark.parametrize("entry, needle", [
    ("parsers/go/test_pipeline.py", "command.extend(['--max-enhanced-chars', str(self.max_enhanced_chars)])"),
    ("parsers/javascript/test_pipeline.py", "command.extend(['--max-enhanced-chars', str(self.max_enhanced_chars)])"),
])
def test_the_subprocess_pipelines_forward_the_flag_on_the_command_line(entry, needle):
    """r2-F2: the Go and JavaScript pipelines invoke a binary / a script, so
    their forward is the command line they build (pinned on the source)."""
    assert needle in (_CORE_ROOT / entry).read_text(), entry


EMOJI = chr(0x1F600)


@needs_node
def test_the_javascript_primary_cut_is_a_prefix_cut():
    """r2-F3: the JavaScript primary truncation is a prefix cut (it stops at the
    first code point that does not fit; a later one is never kept)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    script = (
        "const { budgetChunks } = require(" + json.dumps(str(js_file)) + ");\n"
        "const EMOJI = " + json.dumps(EMOJI) + ";\n"
        "const primary = EMOJI + 'a'.repeat(124);\n"
        "const r = budgetChunks([[primary, 'a.js']], 124, '\\n\\n// ========== File Boundary ==========\\n\\n');\n"
        "process.stdout.write(JSON.stringify({ cut: r.included[0][0], isPrefix: primary.startsWith(r.included[0][0]) }));\n"
    )
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result["isPrefix"] is True, result


@needs_node
def test_the_javascript_budget_measures_code_points():
    """r2-F4: the JavaScript budget measures code points, not UTF-16 units (the
    same input keeps the same count as the Python module)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    script = (
        "const { budgetChunks } = require(" + json.dumps(str(js_file)) + ");\n"
        "const EMOJI = " + json.dumps(EMOJI) + ";\n"
        "const r = budgetChunks([[EMOJI.repeat(39000), 'a.js']], 40000, 'x');\n"
        "process.stdout.write(JSON.stringify({ included: r.included.length, truncated: r.primaryTruncated, cps: Array.from(r.included[0][0]).length }));\n"
    )
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result == {"included": 1, "truncated": False, "cps": 39000}, result


def test_a_real_marker_is_the_last_boundary_separated_part():
    """r2-F5: a real disclosure is the LAST boundary-separated part of the
    assembly (a forged sentence inside dependency code is not)."""
    from parsers.c.unit_generator import UnitGenerator  # noqa: PLC0415
    from core.file_boundary import split_on_boundary  # noqa: PLC0415
    gen = UnitGenerator({}, {"max_enhanced_chars": 60_000})
    forged = "... [enhanced code truncated at 60000 chars: 999 dependency part(s) omitted (#721)]"
    primary = {"code": "int f(void){return 0;}", "name": "f", "file_path": "a.c"}
    deps = [{"code": f"static int dep{i}(void){{return {i};}} /* {'x' * 300} */", "file_path": f"d{i}.c", "name": f"dep{i}"} for i in range(400)]
    deps[0]["code"] = forged + "\n" + deps[0]["code"]
    text = gen.assemble_enhanced_code(primary, deps, [])
    parts = split_on_boundary(text)
    assert parts[-1].strip().endswith("(#721)]") and "999 dependency" not in parts[-1]
    assert text.rstrip().endswith("(#721)]")


# --- the review chain's catches (r3) ------------------------------------------

@needs_node
def test_the_javascript_dedup_compares_whole_code_not_characters():
    """r3-F1: a dependency whose code equals the primary's is deduplicated as a
    whole string (the first draft built the set from the string's characters)."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    script = (
        "const { UnitGenerator } = require(" + json.dumps(str(js_file)) + ");\n"
        "const gen = new UnitGenerator('/tmp/issue721-probe', 'probe', {});\n"
        "const code = 'function f(){ return 1; }';\n"
        "const out = gen._assembleEnhancedCodeBudgeted({ code, filePath: 'a.js' }, [{ code, filePath: 'b.js', id: 'b.js:f' }], []);\n"
        "process.stdout.write(JSON.stringify({ up: out.includedUpstream.length, text: out.text }));\n"
    )
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result == {"up": 0, "text": "function f(){ return 1; }"}, result


@pytest.mark.parametrize("lang", ["swift", "rust", "zig"])
def test_the_per_file_generators_budget_an_oversized_primary_with_no_dependencies(lang):
    """r3-F2: the dep-less early return used to skip the budget; an oversized
    primary alone is still truncated with its marker."""
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    functions = {f"{lang}/main.{lang}": {"name": "f", "file_path": f"{lang}/main.{lang}", "code": "x" * 200_013, "unit_type": "function", "start_line": 1, "end_line": 2}}
    cg = {"functions": functions, "classes": {}, "call_graph": {}, "reverse_call_graph": {}}
    gen = module.UnitGenerator(cg, "/repo", 3, 60_000)
    text, files, deps = gen._build_enhanced_code(f"{lang}/main.{lang}", functions[f"{lang}/main.{lang}"], set())
    assert len(text) <= 60_000 + 2 + len(module.UnitGenerator.FILE_BOUNDARY) + 120, len(text)
    assert "the primary code was truncated" in text and deps is False and files == [f"{lang}/main.{lang}"]


def test_the_python_dataset_enhancer_budgets_its_combined_code(tmp_path, monkeypatch):
    """r3-F3: parsers/python/dataset_enhancer.py concatenates dependencies into
    combined_code — the tenth inliner; it now assembles within the budget. The
    resolver is stubbed (it is a separate, untested legacy component) so the
    assembly path is what is under test."""
    from parsers.python import dataset_enhancer as de  # noqa: PLC0415

    class _Resolver:
        def __init__(self, repo_path):
            pass

        def resolve_dependencies(self, file_path, code, max_depth=3):
            return [{"origin": {"file_path": f"pkg/dep{i}.py"}, "code": f"def dep{i}():\n    return {i}  # " + "x" * 300 + "\n"} for i in range(400)]

    monkeypatch.setattr(de, "PythonDependencyResolver", _Resolver)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "main.py").write_text("def f():\n    return 0\n")
    dataset = {"units": [{"id": "pkg/main.py:f", "code": {"primary_code": "def f():\n    return 0\n",
                                                   "primary_origin": {"file_path": "pkg/main.py"}}}]}
    (tmp_path / "dataset.json").write_text(json.dumps(dataset))
    out_path = tmp_path / "enhanced.json"
    de.enhance_dataset(str(tmp_path / "dataset.json"), str(repo), str(out_path), 20_000)
    unit = json.loads(out_path.read_text())["units"][0]
    combined = unit["code"]["combined_code"]
    assert "(#721)]" in combined and len(combined) <= 20_000 + 4 + 120, len(combined)
    files = unit["code"]["primary_origin"]["files_included"]
    assert files[0] == "pkg/main.py" and 1 < len(files) < 401
    for f in files[1:]:
        assert f"# File: {f}\n" in combined
    # 0 disables: every dependency present, no marker
    de.enhance_dataset(str(tmp_path / "dataset.json"), str(repo), str(out_path), 0)
    unit0 = json.loads(out_path.read_text())["units"][0]
    assert "(#721)" not in unit0["code"]["combined_code"] and len(unit0["code"]["primary_origin"]["files_included"]) == 401


@needs_node
def test_the_javascript_cli_rejects_a_non_integer_budget(tmp_path):
    """r3-F5b: `--max-enhanced-chars abc` must not silently disable the budget."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    analyzer = tmp_path / "analyzer_output.json"
    analyzer.write_text(json.dumps({"functions": {"a.js:f": {"name": "f", "code": "function f(){ return 0; }", "startLine": 1, "endLine": 2}}, "classes": {}, "repoRoot": "/repo"}))
    proc = subprocess.run([NODE, str(js_file), str(analyzer), "--max-enhanced-chars", "abc"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 2 and "integer" in proc.stderr, (proc.returncode, proc.stderr)


def test_the_go_truncation_is_linear_on_a_large_primary():
    """r3-F4: truncateRunes recounted the prefix per rune (quadratic); it is a
    single counting pass now (a 2 MB primary truncates well inside the bound)."""
    import shutil as _shutil
    import time as _time
    if not _shutil.which("go"):
        pytest.skip("go is required for the Go parser's unit tests")
    start = _time.monotonic()
    proc = subprocess.run(["go", "test", "-run", "TestIssue721TruncateRunesLinear", "./..."],
                          cwd=str(_CORE_ROOT / "parsers" / "go" / "go_parser"), capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _time.monotonic() - start < 120


# --- the review chain's catches (r4) ------------------------------------------

def test_the_python_dataset_enhancer_selection_is_hash_seed_stable(tmp_path, monkeypatch):
    """r4-F2: the resolver returns a set; the budgeted selection (and the file
    list it produces) must not depend on PYTHONHASHSEED."""
    import subprocess as _sp
    import os as _os
    (tmp_path / "ds.json").write_text(json.dumps({"units": [{"id": "pkg/a.py:f", "code": {"primary_code": "def f():\n    return 0\n", "primary_origin": {"file_path": "pkg/a.py"}}}]}))
    outputs = []
    for seed in ("0", "1", "3"):
        script = f"""
import sys, json
sys.path.insert(0, {json.dumps(str(_CORE_ROOT))})
from parsers.python import dataset_enhancer as de
class R:
    def __init__(self, repo_path): pass
    def resolve_dependencies(self, file_path, code, max_depth=3):
        deps = [{{"origin": {{"file_path": f"pkg/m{{i}}.py"}}, "code": f"def m{{i}}():\\n    return {{i}}  # " + "x" * 300 + "\\n"}} for i in range(400)]
        import random; random.Random(len(str(file_path))).shuffle(deps); return deps
de.PythonDependencyResolver = R
de.enhance_dataset({json.dumps(str(tmp_path / 'ds.json'))}, {json.dumps(str(tmp_path))}, {json.dumps(str(tmp_path / f'out{{int(sys.argv[1])}}.json'))}, 400)
print(sorted(json.load(open({json.dumps(str(tmp_path / f'out{{int(sys.argv[1])}}.json'))}))['units'][0]['code']['primary_origin']['files_included']))
"""
        proc = _sp.run([sys.executable, "-c", script, seed], capture_output=True, text=True, timeout=120,
                       env=dict(_os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(_CORE_ROOT)))
        assert proc.returncode == 0, proc.stderr[-400:]
        outputs.append(proc.stdout.strip().splitlines()[-1])
    assert len(set(outputs)) == 1, outputs


def test_the_python_dataset_enhancer_rejects_a_trailing_flag(tmp_path):
    """r4-F3: a trailing --max-enhanced-chars without a value is refused, not
    taken as the output path."""
    import subprocess as _sp
    import os as _os
    (tmp_path / "ds.json").write_text(json.dumps({"units": []}))
    proc = _sp.run([sys.executable, str(_CORE_ROOT / "parsers" / "python" / "dataset_enhancer.py"), str(tmp_path / "ds.json"), str(tmp_path), "--max-enhanced-chars"],
                   capture_output=True, text=True, timeout=60, cwd=str(_CORE_ROOT), env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc.returncode == 2 and "integer" in proc.stdout + proc.stderr, (proc.returncode, proc.stdout, proc.stderr)
    assert not (tmp_path / "--max-enhanced-chars").exists()


# --- the review chain's catches (r5) ------------------------------------------

def test_the_python_dataset_enhancer_accepts_the_equals_form_of_the_flag(tmp_path):
    """r5-F1: `--max-enhanced-chars=500` is a flag (argparse's spelling), never
    a positional output path."""
    import subprocess as _sp
    import os as _os
    (tmp_path / "ds.json").write_text(json.dumps({"units": []}))
    proc = _sp.run([sys.executable, str(_CORE_ROOT / "parsers" / "python" / "dataset_enhancer.py"), str(tmp_path / "ds.json"), str(tmp_path),
                    "--max-enhanced-chars=500", "--unknown"], capture_output=True, text=True, timeout=60, cwd=str(_CORE_ROOT),
                   env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc.returncode == 2 and "Unknown option" in proc.stdout + proc.stderr, (proc.returncode, proc.stdout, proc.stderr)
    assert not any(p.name.startswith("--") for p in tmp_path.iterdir()), list(tmp_path.iterdir())
    # and the `=` form is ACCEPTED as the budget (not merely refused as unknown):
    # through the real main() with the resolver stubbed, one oversized dependency
    # under a 500-char budget leaves the marker
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "primary.py").write_text("def f():\n    return dep()\n")
    (tmp_path / "ds2.json").write_text(json.dumps({"units": [{"id": "pkg/primary.py:f", "code": {"primary_code": "def f():\n    return dep()\n", "primary_origin": {"file_path": "pkg/primary.py"}}}]}))
    out = tmp_path / "eq.json"
    driver = (
        "import sys\n"
        "sys.path.insert(0, " + json.dumps(str(_CORE_ROOT)) + ")\n"
        "from parsers.python import dataset_enhancer as de\n"
        "class R:\n"
        "    def __init__(self, repo_path): pass\n"
        "    def resolve_dependencies(self, file_path, code, max_depth=3):\n"
        "        return [{'origin': {'file_path': 'pkg/dep.py'}, 'code': 'def dep():\\n    return 1  # ' + 'x' * 2000 + '\\n'}]\n"
        "de.PythonDependencyResolver = R\n"
        "sys.argv = ['dataset_enhancer.py', " + json.dumps(str(tmp_path / "ds2.json")) + ", " + json.dumps(str(repo)) + ", " + json.dumps(str(out)) + ", '--max-enhanced-chars=500']\n"
        "de.main()\n"
    )
    proc2 = _sp.run([sys.executable, "-c", driver], capture_output=True, text=True, timeout=120, cwd=str(_CORE_ROOT),
                    env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc2.returncode == 0, proc2.stderr[-400:]
    combined = json.loads(out.read_text())["units"][0]["code"]["combined_code"]
    assert "(#721)]" in combined and len(combined) <= 500 + 4 + 120, (len(combined), combined[-80:])


@pytest.mark.parametrize("entry", ["parsers/c/unit_generator.py", "parsers/php/unit_generator.py", "parsers/ruby/unit_generator.py",
                                   "parsers/python/unit_generator.py", "parsers/python/parse_repository.py", "parsers/c/test_pipeline.py"])
def test_the_help_text_names_the_unit(entry):
    """r5-F2: the budget measures code points; the help text must say so."""
    import os as _os
    proc = subprocess.run([sys.executable, str(_CORE_ROOT / entry), "--help"], capture_output=True, text=True, timeout=120,
                          cwd=str(_CORE_ROOT), env=dict(_os.environ, PYTHONPATH=str(_CORE_ROOT)))
    assert proc.returncode == 0
    assert "code-point budget" in proc.stdout and "byte budget" not in proc.stdout, entry


# --- the reader reach of the wiring (the C4 chain's two green reverts) -------

@pytest.mark.parametrize("entry", ["parsers/c/test_pipeline.py", "parsers/php/test_pipeline.py", "parsers/ruby/test_pipeline.py"])
def test_the_class_pipelines_build_the_generator_through_the_options_builder(entry):
    """The unit generator is built through the one options builder (a source pin
    on the call; the builder's output is asserted behaviourally above)."""
    source = (_CORE_ROOT / entry).read_text()
    assert "UnitGenerator(graph_result, self._unit_generator_options())" in source, entry


def test_the_go_usage_text_names_the_flag():
    """The Go binary's usage block documents the flag (the usage hunk's kill)."""
    source = (_CORE_ROOT / "parsers" / "go" / "go_parser" / "main.go").read_text()
    assert "--max-enhanced-chars  Per-unit code-point budget" in source


def _write_cross_package_module(module):
    """A Go module whose main function calls ten exported functions in a
    sub-package (the call graph resolves cross-package calls; same-file calls
    to unexported helpers are not edges the generator inlines)."""
    (module / "go.mod").write_text("module example.com/budget\n\ngo 1.21\n")
    (module / "pkg").mkdir()
    (module / "pkg" / "deps.go").write_text("package pkg\n\n" + "".join("func Dep%d() int {\n\treturn %d // %s\n}\n\n" % (i, i, "x" * 300) for i in range(10)))
    (module / "main.go").write_text("package main\n\nimport \"example.com/budget/pkg\"\n\nfunc f() int {\n\tsum := 0\n" + "".join(f"\tsum += pkg.Dep{i}()\n" for i in range(10)) + "\treturn sum\n}\n\nfunc main() { _ = f() }\n")


def test_the_go_all_command_applies_the_flag_to_the_emitted_dataset(tmp_path):
    """The binary's `all` command end to end: -max-enhanced-chars reaches the
    generator through the command's own plumbing (the Python test rebuilds the
    binary from the tree under test, so a disconnected flag is caught here)."""
    import shutil as _shutil
    if not _shutil.which("go"):
        pytest.skip("go is required to build the Go parser")
    module = tmp_path / "mod"
    module.mkdir()
    (module / "go.mod").write_text("module example.com/budget\n\ngo 1.21\n")
    _write_cross_package_module(module)
    binary = tmp_path / "go_parser"
    subprocess.run(["go", "build", "-o", str(binary), "."], cwd=str(_CORE_ROOT / "parsers" / "go" / "go_parser"), check=True, capture_output=True)
    out = tmp_path / "dataset.json"
    proc = subprocess.run([str(binary), "all", "-max-enhanced-chars", "600", "--output", str(out), str(module)], capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-600:]
    dataset = json.loads(out.read_text())
    units = dataset["units"] if isinstance(dataset, dict) else dataset
    budgeted = [u for u in units if "(#721)]" in u["code"]["primary_code"]]
    assert budgeted, "the flag did not reach the generator through the all command"
    for u in budgeted:
        assert len(u["code"]["primary_code"]) <= 600 + 60 + 160



def test_the_go_generate_command_applies_the_flag_to_the_emitted_dataset(tmp_path):
    """The binary's `generate` command end to end (its own generator call): the
    flag reaches the generator through the generate path as well."""
    import shutil as _shutil
    if not _shutil.which("go"):
        pytest.skip("go is required to build the Go parser")
    module = tmp_path / "mod"
    module.mkdir()
    (module / "go.mod").write_text("module example.com/budget\n\ngo 1.21\n")
    _write_cross_package_module(module)
    binary = tmp_path / "go_parser"
    subprocess.run(["go", "build", "-o", str(binary), "."], cwd=str(_CORE_ROOT / "parsers" / "go" / "go_parser"), check=True, capture_output=True)
    out = tmp_path / "dataset.json"
    proc = subprocess.run([str(binary), "generate", "-max-enhanced-chars", "600", "--output", str(out), str(module)], capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-600:]
    dataset = json.loads(out.read_text())
    units = dataset["units"] if isinstance(dataset, dict) else dataset
    budgeted = [u for u in units if "(#721)]" in u["code"]["primary_code"]]
    assert budgeted, "the flag did not reach the generator through the generate command"
    for u in budgeted:
        assert len(u["code"]["primary_code"]) <= 600 + 60 + 160


# --- the final audit's catches (A721-03 / A721-04) -----------------------------

def test_an_assembly_that_fits_the_budget_is_kept_whole_even_near_the_budget():
    """A721-04: the marker's reserve must not shrink an assembly that already
    fits the stated budget (a 100-char primary + a 300-char dependency under a
    500-char budget is kept whole and unmarked, byte-identical to the disabled
    render)."""
    from parsers.enhanced_code_budget import budget_chunks  # noqa: PLC0415
    boundary = _boundary()
    chunks = [("p" * 100, "a.c"), (boundary + "d" * 300, "d.c")]
    result = budget_chunks(chunks, 500, boundary)
    assert result.included == chunks and result.marker is None and result.omitted == 0


@pytest.mark.parametrize("lang", C_SHAPED)
def test_the_c_shaped_generators_keep_an_assembly_that_fits_the_budget_whole(lang):
    gen = _c_generator(500, lang)
    primary = {"code": "p" * 100, "name": "f", "file_path": "a.c"}
    deps = [{"code": "d" * 300, "file_path": "d.c", "name": "d"}]
    text, up, _ = gen.assemble_enhanced_code_budgeted(primary, deps, [])
    assert len(up) == 1 and "(#721)" not in text
    assert text == _c_generator(0, lang).assemble_enhanced_code_budgeted(primary, deps, [])[0]


@pytest.mark.parametrize("lang", ["swift", "rust", "zig"])
def test_the_per_file_generators_keep_an_assembly_that_fits_the_budget_whole(lang):
    module = __import__(f"parsers.{lang}.unit_generator", fromlist=["UnitGenerator"])
    functions = {f"{lang}/main.{lang}": {"name": "f", "file_path": f"{lang}/main.{lang}", "code": "p" * 100, "unit_type": "function", "start_line": 1, "end_line": 2},
                 f"{lang}/dep.{lang}:d": {"name": "d", "file_path": f"{lang}/dep.{lang}", "code": "d" * 300, "unit_type": "function", "start_line": 1, "end_line": 2}}
    cg = {"functions": functions, "classes": {}, "call_graph": {}, "reverse_call_graph": {}}
    budgeted = module.UnitGenerator(cg, "/repo", 3, 500)
    text, files, _ = budgeted._build_enhanced_code(f"{lang}/main.{lang}", functions[f"{lang}/main.{lang}"], {f"{lang}/dep.{lang}:d"})
    assert "(#721)" not in text and len(files) == 2


@needs_node
def test_the_javascript_selection_keeps_an_assembly_that_fits_the_budget_whole():
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    script = (
        "const { budgetChunks, FILE_BOUNDARY } = require(" + json.dumps(str(js_file)) + ");\n"
        "const chunks = [['p'.repeat(100), 'a.js'], [FILE_BOUNDARY + 'd'.repeat(300), 'd.js']];\n"
        "const r = budgetChunks(chunks, 500, FILE_BOUNDARY);\n"
        "process.stdout.write(JSON.stringify({ included: r.included.length, marker: r.marker }));\n"
    )
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == {"included": 2, "marker": None}


@needs_node
def test_the_javascript_cli_without_the_flag_uses_the_default_budget(tmp_path):
    """A721-03: the default CLI path (no --max-enhanced-chars) depends on the
    option's null-sentinel declaration: a scratch copy with only that line
    removed fails with a ReferenceError, so the declaration is load-bearing."""
    js_file = _CORE_ROOT / "parsers" / "javascript" / "unit_generator.js"
    analyzer = tmp_path / "analyzer_output.json"
    analyzer.write_text(json.dumps({"functions": {"a.js:f": {"name": "f", "code": "function f(){ return 0; }", "startLine": 1, "endLine": 2}}, "classes": {}, "repoRoot": "/repo"}))
    out_file = tmp_path / "dataset.json"
    proc = subprocess.run([NODE, str(js_file), str(analyzer), "--output", str(out_file)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(out_file.read_text())["units"][0]["id"] == "a.js:f"
    # the declaration removed: the same default path crashes (the sentinel is read)
    src = js_file.read_text()
    assert src.count("    let maxEnhancedChars = null;") == 1
    # written beside the original (it requires its sibling modules), removed after
    broken = js_file.parent / "unit_generator_broken_probe.js"
    try:
        broken.write_text(src.replace("    let maxEnhancedChars = null;", "    // (declaration removed)", 1))
        proc2 = subprocess.run([NODE, str(broken), str(analyzer), "--output", str(tmp_path / "d2.json")], capture_output=True, text=True, timeout=60)
    finally:
        broken.unlink(missing_ok=True)
    assert proc2.returncode != 0 and "maxEnhancedChars is not defined" in proc2.stderr, (proc2.returncode, proc2.stderr[-200:])
