#!/usr/bin/env python3
"""
Go Parser Pipeline Test Script

Tests the Go parser pipeline components:
1. go_parser scan - Enumerates source files
2. go_parser extract - Extracts functions with unit type classification
3. go_parser callgraph - Builds bidirectional call graphs
4. go_parser generate - Creates OpenAnt dataset format
5. CodeQL (optional) - Static analysis pre-filter
6. ContextEnhancer (optional) - LLM enhancement using Claude Sonnet

Usage:
    python test_pipeline.py <repo_path> [--output <dir>] [--llm] [--agentic] [--processing-level LEVEL]

Processing Levels (cumulative filtering):
    Level 1: all         - Process all units (no filtering)
    Level 2: reachable   - Process only units reachable from entry points
    Level 3: codeql      - Process only reachable + CodeQL-flagged units
    Level 4: exploitable - Process only reachable + CodeQL-flagged + exploitable units

Example:
    # Static analysis only
    python test_pipeline.py /path/to/repo --output /tmp/output

    # With agentic LLM enhancement
    python test_pipeline.py /path/to/repo --output /tmp/output --llm --agentic

    # CodeQL pre-filter + agentic classification
    python test_pipeline.py /path/to/repo --output /tmp/output --llm --agentic --processing-level codeql

    # Maximum cost savings: only exploitable units
    python test_pipeline.py /path/to/repo --output /tmp/output --llm --agentic --processing-level exploitable
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Set

# Add parent directories to path so utilities can be found when run as a subprocess
_parser_dir = Path(__file__).parent
_core_root = _parser_dir.parent.parent
if str(_core_root) not in sys.path:
    sys.path.insert(0, str(_core_root))

from utilities.file_io import open_utf8, read_json, run_utf8, write_json

# #686: the repo's only cross-platform Python file lock, reused rather than
# re-implemented. It is `msvcrt.locking` on Windows and `fcntl.flock`
# elsewhere, and its acquisition is DEADLINE-BOUNDED on both branches
# (#325/PR #450: a blocking `LOCK_EX` let one wedged holder block every other
# process without limit). Two reasons not to grow a second copy here: PR #43's
# ruling, that a duplicate of a primitive master already has gets closed; and
# tests/test_issue481_bare_open_conformance.py, whose sweep covers this file
# and names the by-design prod `open` sites as exactly two -- `open_utf8` and
# parser_adapter's try/finally-closed lock handle -- so a hand-rolled handle
# here would be an unlisted third. The import direction is safe: this
# orchestrator is a SUBPROCESS of core/parser_adapter.py, never an import of
# it, so there is no cycle.
from core.parser_adapter import _file_lock
from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS

# The lockfile sits next to the binary it guards, which keeps it on the same
# filesystem as the build target -- the clause PR #422 carried over from the JS
# bootstrap's `.openant-npm-install.lock`. The wait budget outlasts a cold
# build of the parser module by a wide margin; past it `_file_lock` raises its
# own named diagnosis instead of spinning.
_GO_BUILD_LOCK_NAME = '.openant-go-build.lock'
_GO_BUILD_LOCK_WAIT_S = 600

# The staging directory's name prefix. A constant, not a literal at the call
# site, because `.gitignore` has to carry the same prefix -- a rename in one
# place and not the other puts an untracked directory in every checkout that
# runs a Go scan. The leading dot is load-bearing twice: the Go tool skips
# `.`/`_` directories when it loads the package, and `git status` reports an
# untracked directory by name, which the ignore pattern then matches.
_GO_BUILD_STAGING_PREFIX = '.openant-go-build-'


def normalize_go_function_records(raw_functions: dict) -> dict:
    """Normalize Go FunctionInfo records to the snake_case consumer contract.

    The Go parser is a separate Go binary whose FunctionInfo records
    (parsers/go/go_parser/types.go) use camelCase json keys
    (``unitType``/``startLine``/``endLine``/``isExported``/``filePath``/
    ``className``), while every other parser emits snake_case. The Python
    reachability/entry-point consumers (EntryPointDetector, etc.) read
    snake_case — e.g. ``func_data.get('unit_type')``. Without normalization the
    Go records' snake keys are ``None`` and any unit_type-based logic is
    silently broken for Go (BUG-NEW 5).

    This maps the known FunctionInfo fields to snake_case, reading from either
    shape so it is idempotent: already-snake records pass through unchanged.
    Scope is the call_graph.json ``functions`` map only — the separate
    analyzer_output.json camelCase contract is intentionally NOT touched.
    """
    normalized: dict = {}
    for func_id, fd in raw_functions.items():
        normalized[func_id] = {
            'name': fd.get('name', ''),
            'unit_type': fd.get('unit_type', fd.get('unitType', 'function')),
            'code': fd.get('code', ''),
            'file_path': fd.get('file_path', fd.get('filePath', '')),
            'start_line': fd.get('start_line', fd.get('startLine', 0)),
            'end_line': fd.get('end_line', fd.get('endLine', 0)),
            'package': fd.get('package', ''),
            'receiver': fd.get('receiver', ''),
            'is_exported': fd.get('is_exported', fd.get('isExported', False)),
            'class_name': fd.get('class_name', fd.get('className', '')),
            'decorators': fd.get('decorators', []),
            # Schema-completeness (BUG-5 re-verify): carry the remaining
            # FunctionInfo fields so a Go func record matches the snake_case
            # shape the other parsers emit. No live consumer reads these today,
            # but leaving them None is a latent drift for future consumers.
            'parameters': fd.get('parameters', []),
            'returns': fd.get('returns', []),
            'is_async': fd.get('is_async', fd.get('isAsync', False)),
        }
    return normalized


def _stdout_supports_unicode() -> bool:
    """Return True if sys.stdout can emit the symbols we use for status.

    Returns False when stdout is piped or redirected (common in CI) and
    the encoding cannot be determined — this degrades output to plain ASCII
    rather than raising UnicodeEncodeError at runtime.
    """
    encoding = getattr(sys.stdout, "encoding", None)
    if not encoding:
        return False
    try:
        # Probe with the actual symbols we emit. This catches cp1252 and
        # other limited code pages without us having to enumerate them.
        "✓✗→".encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


_UNICODE_OK = _stdout_supports_unicode()
SYM_OK = "✓" if _UNICODE_OK else "OK"
SYM_FAIL = "✗" if _UNICODE_OK else "FAIL"
SYM_ARROW = "→" if _UNICODE_OK else "->"

# Add parent directory to path for utilities import
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from utilities.context_enhancer import ContextEnhancer
from utilities.prune_telemetry import borrowed_guard_record, merge_guard_record, orphan_root_retention
from utilities.agentic_enhancer import (EntryPointDetector, ReachabilityAnalyzer,
                                          blackout_warning, library_seed_ids,
                                          reachability_filter_record)


class ProcessingLevel(Enum):
    """
    Processing level determines which units are processed.
    Levels are cumulative - each level includes filters from previous levels.
    """
    ALL = "all"                    # Level 1: Process all units (no filtering)
    REACHABLE = "reachable"        # Level 2: Filter to reachable from entry points
    CODEQL = "codeql"              # Level 3: Filter to reachable + CodeQL-flagged
    EXPLOITABLE = "exploitable"    # Level 4: Filter to reachable + CodeQL-flagged + exploitable


# CodeQL stage subprocess timeouts (seconds). DB `create` compiles the source -- the slower stage for
# compiled languages -- so it must not get a smaller budget than `analyze`: a too-short create times out,
# the stage degrades to reachable-only, and CodeQL security findings are silently lost.
CODEQL_DB_CREATE_TIMEOUT_SECS = 1800
CODEQL_ANALYZE_TIMEOUT_SECS = 1800


class GoPipelineTest:
    def __init__(
        self,
        repo_path: str,
        output_dir: str = None,
        enable_llm: bool = False,
        agentic: bool = False,
        processing_level: ProcessingLevel = ProcessingLevel.ALL,
        skip_tests: bool = False,
        depth: int = 3,
        max_enhanced_chars: int = DEFAULT_MAX_ENHANCED_CODE_CHARS,
        name: str = None,
        library_mode: bool = False
    ):
        self.repo_path = os.path.abspath(repo_path)
        self.output_dir = output_dir or os.path.join(os.path.dirname(__file__), 'test_output')
        self.parser_dir = os.path.dirname(os.path.abspath(__file__))
        self.enable_llm = enable_llm
        self.agentic = agentic
        self.processing_level = processing_level
        self.skip_tests = skip_tests
        self.depth = depth
        self.max_enhanced_chars = max_enhanced_chars
        self.dataset_name = name
        self.library_mode = library_mode

        # Go parser binary location
        self.go_parser = os.path.join(self.parser_dir, 'go_parser', 'go_parser')

        # Pipeline artifacts
        self.scan_results_file = None
        self.analyzer_output_file = None
        self.dataset_file = None

        # Reachability data (populated if processing_level >= REACHABLE)
        self.entry_points: Set[str] = set()
        self.reachable_units: Set[str] = set()

        # CodeQL data (populated if processing_level >= CODEQL)
        self.codeql_flagged_units: Set[str] = set()
        self.codeql_findings: list = []

        # Results
        self.results = {
            'repository': self.repo_path,
            'test_time': datetime.now().isoformat(),
            'processing_level': processing_level.value,
            'stages': {}
        }

    def _go_binary_stale(self, go_parser_dir: str) -> bool:
        """True if the Go parser binary is missing or older than any .go source.

        A build artifact that predates a source edit silently keeps running the
        old code. For a scanner whose edits include containment guards, that is a
        security regression, so staleness — not mere absence — must trigger a
        rebuild.
        """
        if not os.path.exists(self.go_parser):
            return True
        try:
            binary_mtime = os.path.getmtime(self.go_parser)
        except OSError:
            return True
        for root, _dirs, files in os.walk(go_parser_dir):
            for name in files:
                if name.endswith('.go'):
                    try:
                        if os.path.getmtime(os.path.join(root, name)) > binary_mtime:
                            return True
                    except OSError:
                        return True
        return False

    def _build_go_parser(self, go_parser_dir: str) -> bool:
        """Build the Go parser and publish it with one atomic rename.

        The build writes into a staging directory inside *go_parser_dir* and the
        result is moved onto the live path with ``os.replace``. Three details
        are load-bearing rather than cosmetic:

        * the staging directory is INSIDE the destination's own directory, so
          source and target share a filesystem. ``os.replace`` is atomic only
          within one volume; across volumes it degrades to copy+delete and
          loses the property (PR #43's finding, and the reason
          ``utilities.file_io.write_json`` stages its temp with
          ``dir=directory``). The dot prefix also keeps the staging directory
          invisible to the Go tool, which skips ``.``/``_`` directories;
        * the ``-o`` basename stays ``go_parser``, so the toolchain picks the
          executable suffix exactly as it did when it wrote the live path
          directly, and the destination is derived from the name it ACTUALLY
          produced. The published layout is therefore unchanged on every
          platform, including a toolchain that appends ``.exe``;
        * nothing but the rename touches the live path, so a build that fails
          -- or a rename the OS refuses -- leaves the previous good binary
          standing instead of a truncated one.
        """
        staging = tempfile.mkdtemp(prefix=_GO_BUILD_STAGING_PREFIX, dir=go_parser_dir)
        try:
            result = run_utf8(
                ['go', 'build', '-o', os.path.join(staging, 'go_parser'), '.'],
                cwd=go_parser_dir,
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                print(f"Error building Go parser: {result.stderr}")
                return False
            built = os.path.join(staging, 'go_parser')
            if not os.path.exists(built) and os.path.exists(built + '.exe'):
                built += '.exe'
            if not os.path.exists(built):
                print("Error building Go parser: `go build` reported success but "
                      f"left no executable in {staging}")
                return False
            destination = os.path.join(go_parser_dir, os.path.basename(built))
            try:
                os.replace(built, destination)
            except OSError as exc:
                # The rename is the only step that touches the live path. On
                # POSIX it is safe even while a scan is running the old binary:
                # that process holds the inode, and the directory entry is what
                # moves. Windows refuses to replace an image that is currently
                # executing, and refusing is the right outcome -- the previous
                # good binary stays in place and the caller gets a diagnosis.
                print(f"Error publishing Go parser to {destination}: {exc}")
                return False
            return True
        finally:
            # Best effort: the staging directory is ours alone and holds at most
            # the artifact we just moved out of it. A leftover (hard kill
            # between the build and this cleanup) is inert and gitignored.
            shutil.rmtree(staging, ignore_errors=True)

    def setup(self):
        """Create output directory and build Go parser if needed."""
        os.makedirs(self.output_dir, exist_ok=True)
        print(f"Output directory: {self.output_dir}")

        # Build the Go parser when the binary is missing OR STALE (any .go source
        # newer than the binary). Rebuild-only-if-absent left a security fix to
        # the scanner (e.g. the symlink-containment guard) inert on any machine
        # that already had a cached binary — the source was fixed but the old
        # binary kept running. The binary is gitignored, so this staleness check
        # is the only thing that makes a source change take effect.
        #
        # #686: the rebuild that this check authorizes is serialized, and its
        # result is published atomically. Previously two concurrent scans both
        # read "stale" and both ran `go build -o go_parser .` onto the single
        # path every scan execs -- and the toolchain publishes with a rename
        # that falls back to a byte COPY (shell.go:174-183), which writes the
        # destination in place, so on that fallback a scan could exec a
        # partially written binary. Both halves are needed and neither
        # substitutes for the other: a lock alone still leaves the publish
        # non-atomic on the copy path, and an atomic publish alone still runs
        # the whole build twice. This is the same shape the JS npm bootstrap
        # (core/parser_adapter.py::_ensure_js_parser_dependencies) and the CLI's
        # venv install (#62/PR #422) already use, re-check-under-the-lock
        # included.
        #
        # The first check is deliberately OUTSIDE the lock, as in the JS
        # bootstrap: a scan that finds the binary fresh has nothing to
        # serialize against, because the only other writer publishes by rename
        # -- it will exec either the old binary or the new one, never a
        # half-written one.
        go_parser_dir = os.path.join(self.parser_dir, 'go_parser')
        if self._go_binary_stale(go_parser_dir):
            # fable r1 F2: the LOCK OPEN itself can fail (an unwritable package
            # dir, an EACCES on the lockfile) and at the base that surface was
            # a clean False with a diagnosis. The JS bootstrap catches OSError
            # around its own whole serialized section for exactly this reason;
            # this catches only the lock/build/publish span (KeyboardInterrupt
            # and friends re-raise via the OSError-specific except) and returns
            # the base's clean SURFACE (printed diagnosis, False). One shape
            # is cleaner than the base: `go` absent from PATH raised an
            # uncaught FileNotFoundError traceback there; this prints the
            # diagnosis and returns False (fable r2's nit — the same exit-1
            # and the same parser_adapter RuntimeError downstream).
            try:
                with _file_lock(Path(go_parser_dir) / _GO_BUILD_LOCK_NAME,
                                what="the go_parser build",
                                wait_seconds=_GO_BUILD_LOCK_WAIT_S):
                    # Re-check under the lock: another scan may have published
                    # a fresh binary while we were waiting for it.
                    if self._go_binary_stale(go_parser_dir):
                        print("Building Go parser...")
                        if not self._build_go_parser(go_parser_dir):
                            return False
                        print("  Go parser built successfully")
            except OSError as exc:
                print(f"Error building Go parser: {exc}")
                return False

        print()
        return True

    def run_stage(self, name: str, command: list, output_file: str) -> dict:
        """Run a pipeline stage and capture results."""
        print(f"=" * 60)
        print(f"STAGE: {name}")
        print(f"=" * 60)
        print(f"Command: {' '.join(command)}")
        print()

        start_time = datetime.now()

        try:
            result = run_utf8(
                command,
                capture_output=True,
                text=True,
                cwd=self.parser_dir
            )

            elapsed = (datetime.now() - start_time).total_seconds()

            stage_result = {
                'success': result.returncode == 0,
                'elapsed_seconds': elapsed,
                'output_file': output_file if result.returncode == 0 else None,
                'stdout': result.stdout,
                'stderr': result.stderr
            }

            if result.returncode == 0:
                print(f"{SYM_OK} Success ({elapsed:.2f}s)")
                print()
                # Print stderr (often contains summary info)
                if result.stderr:
                    for line in result.stderr.strip().split('\n'):
                        print(f"  {line}")
                print()

                # Load and summarize output
                if os.path.exists(output_file):
                    data = read_json(output_file)
                    stage_result['summary'] = self._summarize_output(name, data)
            else:
                print(f"{SYM_FAIL} Failed (exit code {result.returncode})")
                print()
                if result.stderr:
                    print("STDERR:")
                    print(result.stderr)
                if result.stdout:
                    print("STDOUT:")
                    print(result.stdout[:500])

            return stage_result

        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} Error: {e}")
            return {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': str(e)
            }

    def _summarize_output(self, stage: str, data: dict) -> dict:
        """Extract summary statistics from stage output."""
        if stage == 'go_scan':
            stats = data.get('statistics', {})
            return {
                'total_files': stats.get('total_files', stats.get('totalFiles', 0)),
                'total_size_bytes': stats.get('total_size_bytes', stats.get('totalSizeBytes', 0))
            }
        elif stage == 'go_extract':
            functions = data.get('functions', {})

            # Count by unit type
            by_type = {}
            for func in functions.values():
                unit_type = func.get('unit_type', func.get('unitType', 'unknown'))
                by_type[unit_type] = by_type.get(unit_type, 0) + 1

            return {
                'total_functions': len(functions),
                'by_unit_type': by_type
            }
        elif stage == 'go_all' or stage == 'go_generate':
            stats = data.get('statistics', {})
            call_graph_stats = stats.get('call_graph', stats.get('callGraph', {}))

            return {
                'total_units': stats.get('total_units', stats.get('totalUnits', 0)),
                'by_type': stats.get('by_type', stats.get('byType', {})),
                'call_graph_edges': call_graph_stats.get('total_edges', call_graph_stats.get('totalEdges', 0)),
                'avg_out_degree': call_graph_stats.get('avg_out_degree', call_graph_stats.get('avgOutDegree', 0))
            }
        return {}

    def run_go_parser_all(self) -> bool:
        """Run go_parser all command to execute full pipeline."""
        self.dataset_file = os.path.join(self.output_dir, 'dataset.json')
        self.analyzer_output_file = os.path.join(self.output_dir, 'analyzer_output.json')

        # Build command with flags BEFORE positional argument
        command = [self.go_parser, 'all', '--output', self.dataset_file]
        if self.skip_tests:
            command.append('--skip-tests')
        if self.depth != 3:
            command.extend(['--depth', str(self.depth)])
        if self.max_enhanced_chars != DEFAULT_MAX_ENHANCED_CODE_CHARS:
            command.extend(['--max-enhanced-chars', str(self.max_enhanced_chars)])
        command.extend(['--analyzer-output', self.analyzer_output_file])
        command.append(self.repo_path)

        result = self.run_stage('go_all', command, self.dataset_file)

        # Post-process: apply dataset name if specified (Go binary doesn't support --name)
        if result.get('success', False) and self.dataset_name and os.path.exists(self.dataset_file):
            try:
                dataset = read_json(self.dataset_file)
                dataset['name'] = self.dataset_name
                write_json(self.dataset_file, dataset)
            except Exception as e:
                print(f"Warning: Could not apply dataset name: {e}")

        self.results['stages']['go_parser'] = result

        # Write call_graph.json immediately after parsing so the post-LLM
        # reachability re-filter can use it regardless of processing_level.
        # Go's analyzer_output.json has functions; the call graph edges live
        # in each unit's metadata.direct_calls / direct_callers.
        if (
            result.get('success', False)
            and self.analyzer_output_file and os.path.exists(self.analyzer_output_file)
            and self.dataset_file and os.path.exists(self.dataset_file)
        ):
            try:
                analyzer = read_json(self.analyzer_output_file)
                dataset_for_cg = read_json(self.dataset_file)

                raw_functions = analyzer.get("functions", {})
                # Normalise to the snake_case shape the Python consumers read
                # (EntryPointDetector reads func_data.get('unit_type'), etc.).
                # Idempotent: already-snake records pass through unchanged.
                normalized_functions = normalize_go_function_records(raw_functions)

                call_graph: dict = {}
                reverse_call_graph: dict = {}
                for unit in dataset_for_cg.get('units', []):
                    unit_id = unit.get('id')
                    metadata = unit.get('metadata', {})
                    direct_calls = metadata.get('direct_calls', metadata.get('directCalls', []))
                    direct_callers = metadata.get('direct_callers', metadata.get('directCallers', []))
                    if direct_calls:
                        call_graph[unit_id] = direct_calls
                    if direct_callers:
                        reverse_call_graph[unit_id] = direct_callers

                call_graph_file = os.path.join(self.output_dir, 'call_graph.json')
                write_json(call_graph_file, {
                    "functions": normalized_functions,
                    "call_graph": call_graph,
                    "reverse_call_graph": reverse_call_graph,
                })
            except (OSError, json.JSONDecodeError, KeyError) as e:
                print(f"Warning: could not write call_graph.json: {e}")

        return result.get('success', False)

    def apply_reachability_filter(self) -> bool:
        """
        Filter dataset to only include units reachable from entry points.

        This is Stage 3.5 - applied after go_parser if processing_level >= REACHABLE.
        Uses static analysis to identify entry points and trace reachability via call graph.

        Returns:
            True if filtering succeeded, False otherwise
        """
        if not self.analyzer_output_file or not os.path.exists(self.analyzer_output_file):
            print("No analyzer output for reachability filtering")
            return False

        if not self.dataset_file or not os.path.exists(self.dataset_file):
            print("No dataset to filter")
            return False

        print("=" * 60)
        print("STAGE: reachability_filter (static analysis)")
        print("=" * 60)
        print()

        start_time = datetime.now()

        try:
            # Load analyzer output for call graph
            analyzer = read_json(self.analyzer_output_file)

            functions = analyzer.get("functions", {})

            # Convert to the snake_case shape the Python consumers read.
            # The Go binary's analyzer_output uses camelCase FunctionInfo keys;
            # EntryPointDetector / ReachabilityAnalyzer read snake_case
            # (func_data.get('unit_type'), etc.). Idempotent normalization.
            normalized_functions = normalize_go_function_records(functions)

            # Load call graph from dataset (go_parser puts it in statistics)
            dataset = read_json(self.dataset_file)

            # Build call graph from unit metadata
            call_graph = {}
            reverse_call_graph = {}
            for unit in dataset.get('units', []):
                unit_id = unit.get('id')
                metadata = unit.get('metadata', {})
                direct_calls = metadata.get('direct_calls', metadata.get('directCalls', []))
                direct_callers = metadata.get('direct_callers', metadata.get('directCallers', []))

                if direct_calls:
                    call_graph[unit_id] = direct_calls
                if direct_callers:
                    reverse_call_graph[unit_id] = direct_callers

            # Detect entry points
            detector = EntryPointDetector(normalized_functions, call_graph)
            self.entry_points = detector.detect_entry_points()
            _structural_eps = set(self.entry_points)   # #722: before any library union

            # Library-mode: seed the exported public API (a library has no
            # main/route/CLI marker). Union-only — never drops a real entry point.
            if self.library_mode:
                self.entry_points = self.entry_points | library_seed_ids(normalized_functions)

            # Build reachability analyzer
            reachability = ReachabilityAnalyzer(
                functions=normalized_functions,
                reverse_call_graph=reverse_call_graph,
                entry_points=self.entry_points
            )
            self.reachable_units = reachability.get_all_reachable()

            units = dataset.get("units", [])
            original_count = len(units)

            # Filter to reachable units and stamp reachability tags
            # N4 fix: empty-seed safety-net (mirrors core/parser_adapter.py). No
            # entry points => the reachable set is empty => every unit is pruned,
            # silently blacking out the dataset (dominant failure for library /
            # no-entry-point targets). Degrade to keep-all + warn instead.
            _keep_all_why = None
            if not self.entry_points and units:
                # #768: the net's own condition, named — the record's warning
                # must state what happened, not stderr alone.
                _keep_all_why = "No entry points detected"
                print("  [Warning] No entry points detected — keeping all units "
                      "unfiltered to avoid a silent blackout.", file=sys.stderr)
                self.reachable_units = {u.get("id", "") for u in units}

            # #722: the orphan-rate guard (the #301 advisory's fire condition
            # as a decision input) — a mostly-orphan prune set is a call
            # graph missing its edges, so every orphan root and its forward
            # closure is retained instead of pruned. Core parity.
            _run_candidates = {u.get("id", "") for u in units} - set(self.reachable_units)
            _pre_guard_reachable = set(self.reachable_units)
            _guard_retain, _orphan_guard = orphan_root_retention(
                _run_candidates,
                call_graph, reverse_call_graph, reachable_ids=self.reachable_units)
            if _orphan_guard is not None:
                self.reachable_units = set(self.reachable_units) | _guard_retain
            # #722 / r3-F1: library mode ADDS seeds; the detector-only run's
            # retention rides along so the union can never shrink the kept set.
            if getattr(self, "library_mode", False) and _structural_eps and self.entry_points != _structural_eps:
                _det = ReachabilityAnalyzer(
                    functions=normalized_functions, reverse_call_graph=reverse_call_graph,
                    entry_points=_structural_eps).get_all_reachable()
                _lr, _lg = orphan_root_retention(
                    {u.get("id", "") for u in units} - set(_det), call_graph, reverse_call_graph,
                    reachable_ids=_det)
                if _lg is not None:
                    self.reachable_units = set(self.reachable_units) | _lr
                    if _orphan_guard is None:
                        # r5-F1: describe THIS run; the baseline's own numbers under baseline_record
                        _orphan_guard = borrowed_guard_record(
                            _run_candidates, _lr, "detector_only", _lg,
                            pre_guard_reachable=_pre_guard_reachable, call_graph=call_graph)
                    else:
                        # r6-F1: the outcome keys describe the RUN (own ∪ baseline retention);
                        # r7-F1: the own pass's retention is the UN-unioned one
                        _orphan_guard = merge_guard_record(
                            _orphan_guard, _run_candidates, _guard_retain, _lr,
                            {"detector_only": _lg["retained_units"]})
                    _guard_retain = _guard_retain | _lr   # the marker covers it (r4-F2)

            filtered_units = []
            for u in units:
                unit_id = u.get("id", "")
                if unit_id in self.reachable_units:
                    u["reachable"] = True
                    if unit_id in _guard_retain and unit_id not in _pre_guard_reachable:
                        u["orphan_guard_retained"] = True  # #722 (r5-F3: not a seed)
                    u["is_entry_point"] = unit_id in self.entry_points
                    if unit_id in self.entry_points:
                        u["entry_point_reason"] = detector.get_entry_point_reason(unit_id)
                    filtered_units.append(u)

            # Update dataset
            dataset["units"] = filtered_units
            dataset["metadata"] = dataset.get("metadata", {})
            # #768: the ONE record shape (the core path's contract: the
            # seed-class counts on BOTH branches + the keep-all warning),
            # built by the shared classifier so the pipeline sites cannot
            # drift from the core record.
            dataset["metadata"]["reachability_filter"] = reachability_filter_record(
                detector, original_count, len(self.entry_points),
                len(filtered_units), keep_all_why=_keep_all_why)
            if _orphan_guard is not None:
                dataset["metadata"]["reachability_filter"]["orphan_guard"] = _orphan_guard  # #722: present-only

            _blackout = blackout_warning(detector.entry_point_details, original_count,
                                         len(filtered_units),
                                         library_mode=getattr(self, "library_mode", False))
            if _blackout:
                dataset["metadata"]["reachability_filter"]["blackout_advisory"] = _blackout
                print(f"  [Warning] {_blackout}", file=sys.stderr)

            # Write filtered dataset
            write_json(self.dataset_file, dataset)

            elapsed = (datetime.now() - start_time).total_seconds()

            summary = {
                'original_units': original_count,
                'entry_points': len(self.entry_points),
                'reachable_units': len(filtered_units),
                'reduction_percentage': dataset["metadata"]["reachability_filter"]["reduction_percentage"]
            }

            result = {
                'success': True,
                'elapsed_seconds': elapsed,
                'output_file': self.dataset_file,
                'summary': summary
            }

            print(f"{SYM_OK} Success ({elapsed:.2f}s)")
            print(f"  Entry points detected: {len(self.entry_points)}")
            print(f"  Units: {original_count} {SYM_ARROW} {len(filtered_units)} ({summary['reduction_percentage']}% reduction)")
            print()

            self.results['stages']['reachability_filter'] = result
            return True

        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} Error: {e}")
            import traceback
            traceback.print_exc()
            result = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': str(e)
            }
            self.results['stages']['reachability_filter'] = result
            return False

    def run_codeql_analysis(self) -> bool:
        """
        Run CodeQL analysis on the repository.

        This is Stage 3.6 - runs CodeQL to identify potentially vulnerable code.
        Creates a CodeQL database, runs security queries, and parses SARIF output.

        Returns:
            True if analysis succeeded, False otherwise
        """
        print("=" * 60)
        print("STAGE: codeql_analysis")
        print("=" * 60)
        print()

        start_time = datetime.now()

        # Go language for CodeQL
        language = "go"
        print(f"Language: {language}")

        codeql_db_path = os.path.join(self.output_dir, 'codeql-db')
        sarif_output = os.path.join(self.output_dir, 'codeql-results.sarif')

        try:
            # Step 1: Create CodeQL database
            print("Creating CodeQL database...")
            create_db_cmd = [
                'codeql', 'database', 'create',
                codeql_db_path,
                f'--language={language}',
                f'--source-root={self.repo_path}',
                '--overwrite'
            ]

            result = run_utf8(
                create_db_cmd,
                capture_output=True,
                text=True,
                timeout=CODEQL_DB_CREATE_TIMEOUT_SECS
            )

            if result.returncode != 0:
                print(f"{SYM_FAIL} CodeQL database creation failed")
                print(f"  stderr: {result.stderr[:500] if result.stderr else 'none'}")
                elapsed = (datetime.now() - start_time).total_seconds()
                self.results['stages']['codeql_analysis'] = {
                    'success': False,
                    'elapsed_seconds': elapsed,
                    'error': 'Database creation failed',
                    'stderr': result.stderr
                }
                return False

            print("  Database created successfully")

            # Step 2: Run security queries
            print("Running security queries...")
            analyze_cmd = [
                'codeql', 'database', 'analyze',
                codeql_db_path,
                '--format=sarif-latest',
                f'--output={sarif_output}',
                f'codeql/{language}-queries:codeql-suites/{language}-security-extended.qls'
            ]

            result = run_utf8(
                analyze_cmd,
                capture_output=True,
                text=True,
                timeout=CODEQL_ANALYZE_TIMEOUT_SECS
            )

            if result.returncode != 0:
                print(f"{SYM_FAIL} CodeQL analysis failed")
                print(f"  stderr: {result.stderr[:500] if result.stderr else 'none'}")
                elapsed = (datetime.now() - start_time).total_seconds()
                self.results['stages']['codeql_analysis'] = {
                    'success': False,
                    'elapsed_seconds': elapsed,
                    'error': 'Analysis failed',
                    'stderr': result.stderr
                }
                return False

            print("  Analysis completed")

            # Step 3: Parse SARIF output
            print("Parsing results...")
            if not os.path.exists(sarif_output):
                print(f"{SYM_FAIL} SARIF output not found")
                elapsed = (datetime.now() - start_time).total_seconds()
                self.results['stages']['codeql_analysis'] = {
                    'success': False,
                    'elapsed_seconds': elapsed,
                    'error': 'SARIF output not found'
                }
                return False

            sarif_data = read_json(sarif_output)

            # Extract findings and map to file:line
            self.codeql_findings = []

            for run in sarif_data.get('runs', []):
                for result in run.get('results', []):
                    rule_id = result.get('ruleId', 'unknown')
                    message = result.get('message', {}).get('text', '')
                    level = result.get('level', 'warning')

                    for location in result.get('locations', []):
                        physical = location.get('physicalLocation', {})
                        artifact = physical.get('artifactLocation', {})
                        uri = artifact.get('uri', '')
                        region = physical.get('region', {})
                        start_line = region.get('startLine', 0)
                        end_line = region.get('endLine', start_line)

                        finding = {
                            'rule_id': rule_id,
                            'message': message,
                            'level': level,
                            'file': uri,
                            'start_line': start_line,
                            'end_line': end_line
                        }
                        self.codeql_findings.append(finding)

            elapsed = (datetime.now() - start_time).total_seconds()

            summary = {
                'total_findings': len(self.codeql_findings),
                'unique_files': len(set(f['file'] for f in self.codeql_findings)),
                'by_level': {},
                'by_rule': {}
            }

            for finding in self.codeql_findings:
                level = finding['level']
                rule = finding['rule_id']
                summary['by_level'][level] = summary['by_level'].get(level, 0) + 1
                summary['by_rule'][rule] = summary['by_rule'].get(rule, 0) + 1

            result_data = {
                'success': True,
                'elapsed_seconds': elapsed,
                'output_file': sarif_output,
                'summary': summary
            }

            print(f"{SYM_OK} Success ({elapsed:.2f}s)")
            print(f"  Total findings: {len(self.codeql_findings)}")
            print(f"  Unique files: {summary['unique_files']}")
            if summary['by_level']:
                print(f"  By level: {summary['by_level']}")
            print()

            self.results['stages']['codeql_analysis'] = result_data
            return True

        except FileNotFoundError:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} CodeQL not found. Please install CodeQL CLI.")
            print("  See: https://docs.github.com/en/code-security/codeql-cli")
            self.results['stages']['codeql_analysis'] = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': 'CodeQL CLI not installed'
            }
            return False

        except subprocess.TimeoutExpired:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} CodeQL analysis timed out")
            self.results['stages']['codeql_analysis'] = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': 'Timeout'
            }
            return False

        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} Error: {e}")
            import traceback
            traceback.print_exc()
            self.results['stages']['codeql_analysis'] = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': str(e)
            }
            return False

    def apply_codeql_filter(self) -> bool:
        """
        Filter dataset to only include units flagged by CodeQL.

        This is Stage 3.7 - applied after CodeQL analysis if processing_level >= CODEQL.
        Maps CodeQL findings (file:line) to function units based on line ranges.

        Returns:
            True if filtering succeeded, False otherwise
        """
        if not self.dataset_file or not os.path.exists(self.dataset_file):
            print("No dataset to filter")
            return False

        if not self.codeql_findings:
            print("No CodeQL findings to filter by")
            return False

        print("=" * 60)
        print("STAGE: codeql_filter")
        print("=" * 60)
        print()

        start_time = datetime.now()

        try:
            # Load dataset to get function line ranges
            dataset = read_json(self.dataset_file)

            # Build mapping of file -> [(start_line, end_line, func_id)]
            file_functions = {}
            for unit in dataset.get('units', []):
                unit_id = unit.get('id', '')
                origin = unit.get('code', {}).get('primary_origin', unit.get('code', {}).get('primaryOrigin', {}))
                file_path = origin.get('file_path', origin.get('filePath', ''))
                start_line = origin.get('start_line', origin.get('startLine', 0))
                end_line = origin.get('end_line', origin.get('endLine', start_line))

                if file_path:
                    if file_path not in file_functions:
                        file_functions[file_path] = []
                    file_functions[file_path].append((start_line, end_line, unit_id))

            # Map CodeQL findings to function units
            for finding in self.codeql_findings:
                file_uri = finding['file']
                finding_start = finding['start_line']
                finding_end = finding['end_line']

                # Try to match file path (CodeQL uses relative URIs)
                matched_file = None
                for file_path in file_functions.keys():
                    if file_path.endswith(file_uri) or file_uri.endswith(file_path) or file_path == file_uri:
                        matched_file = file_path
                        break

                if matched_file:
                    # Find functions that contain this finding
                    for start, end, func_id in file_functions[matched_file]:
                        if start <= finding_start <= end or start <= finding_end <= end:
                            self.codeql_flagged_units.add(func_id)

            units = dataset.get("units", [])
            original_count = len(units)

            # Filter to CodeQL-flagged units
            filtered_units = [u for u in units if u.get("id") in self.codeql_flagged_units]

            # Update dataset
            dataset["units"] = filtered_units
            dataset["metadata"] = dataset.get("metadata", {})
            dataset["metadata"]["codeql_filter"] = {
                "original_units": original_count,
                "codeql_findings": len(self.codeql_findings),
                "flagged_units": len(self.codeql_flagged_units),
                "filtered_units": len(filtered_units),
                "filtered_out": original_count - len(filtered_units),
                "reduction_percentage": round((1 - len(filtered_units) / original_count) * 100, 1) if original_count > 0 else 0
            }

            # Write filtered dataset
            write_json(self.dataset_file, dataset)

            elapsed = (datetime.now() - start_time).total_seconds()

            summary = {
                'original_units': original_count,
                'codeql_findings': len(self.codeql_findings),
                'flagged_units': len(self.codeql_flagged_units),
                'filtered_units': len(filtered_units),
                'reduction_percentage': dataset["metadata"]["codeql_filter"]["reduction_percentage"]
            }

            result = {
                'success': True,
                'elapsed_seconds': elapsed,
                'output_file': self.dataset_file,
                'summary': summary
            }

            print(f"{SYM_OK} Success ({elapsed:.2f}s)")
            print(f"  CodeQL findings: {len(self.codeql_findings)}")
            print(f"  Flagged function units: {len(self.codeql_flagged_units)}")
            print(f"  Units: {original_count} {SYM_ARROW} {len(filtered_units)} ({summary['reduction_percentage']}% reduction)")
            print()

            self.results['stages']['codeql_filter'] = result
            return True

        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} Error: {e}")
            import traceback
            traceback.print_exc()
            result = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': str(e)
            }
            self.results['stages']['codeql_filter'] = result
            return False

    def run_context_enhancer(self) -> bool:
        """Stage 4 (optional): Enhance dataset with LLM context."""
        if not self.dataset_file or not os.path.exists(self.dataset_file):
            print("No dataset to enhance")
            return False

        mode = "agentic" if self.agentic else "single-shot"
        print("=" * 60)
        print(f"STAGE: context_enhancer (Python, {mode} mode)")
        print("=" * 60)
        print()

        start_time = datetime.now()

        try:
            # Load dataset
            dataset = read_json(self.dataset_file)

            # Enhance with LLM. Build a phase registry from the default
            # llm-config (name=None) and hand the enhancer the
            # enhance-phase binding — mirrors core/enhancer.py. The bare
            # ContextEnhancer() form no longer works (binding required).
            from utilities.llm import (
                build_phase_registry,
                load_config_file,
                probe_registry_or_raise,
                resolve_llm_config,
            )

            cf = load_config_file()
            registry = build_phase_registry(cf, resolve_llm_config(cf, None))
            probe_registry_or_raise(registry)
            enhancer = ContextEnhancer(binding=registry.get("enhance"))

            if self.agentic:
                # Agentic mode - iterative tool use
                enhanced = enhancer.enhance_dataset_agentic(
                    dataset,
                    analyzer_output_path=self.analyzer_output_file,
                    repo_path=self.repo_path,
                    batch_size=5,
                    verbose=False
                )
                # Get agentic stats for summary
                agentic_stats = enhanced.get('metadata', {}).get('agentic_stats', {})
                summary = {
                    'mode': 'agentic',
                    'units_processed': agentic_stats.get('units_processed', 0),
                    'units_with_context': agentic_stats.get('units_with_context', 0),
                    'functions_added': agentic_stats.get('functions_added', 0),
                    'security_controls_found': agentic_stats.get('security_controls_found', 0),
                    'vulnerable_found': agentic_stats.get('vulnerable_found', 0),
                    'neutral_found': agentic_stats.get('neutral_found', 0)
                }
            else:
                # Single-shot mode (default)
                enhanced = enhancer.enhance_dataset(dataset)
                summary = {
                    'mode': 'single-shot',
                    'units_enhanced': enhancer.stats['units_enhanced'],
                    'dependencies_added': enhancer.stats['dependencies_added'],
                    'callers_added': enhancer.stats['callers_added'],
                    'data_flows_extracted': enhancer.stats['data_flows_extracted']
                }

            # Write back
            write_json(self.dataset_file, enhanced)

            elapsed = (datetime.now() - start_time).total_seconds()

            result = {
                'success': True,
                'elapsed_seconds': elapsed,
                'output_file': self.dataset_file,
                'summary': summary
            }

            print()
            print(f"{SYM_OK} Success ({elapsed:.2f}s)")

            self.results['stages']['context_enhancer'] = result
            return True

        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} Error: {e}")
            import traceback
            traceback.print_exc()
            result = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': str(e)
            }
            self.results['stages']['context_enhancer'] = result
            return False

    def apply_exploitable_filter(self) -> bool:
        """
        Filter dataset to only include units classified as 'exploitable'.

        This is Stage 4.5 - applied after ContextEnhancer if processing_level == EXPLOITABLE.
        Requires agentic mode to have classified units with security_classification.

        Returns:
            True if filtering succeeded, False otherwise
        """
        if not self.dataset_file or not os.path.exists(self.dataset_file):
            print("No dataset to filter")
            return False

        print("=" * 60)
        print("STAGE: exploitable_filter")
        print("=" * 60)
        print()

        start_time = datetime.now()

        try:
            dataset = read_json(self.dataset_file)

            units = dataset.get("units", [])
            original_count = len(units)

            # Filter to exploitable units only
            filtered_units = []
            classification_counts = {}

            for unit in units:
                agent_context = unit.get("agent_context", {})
                classification = agent_context.get("security_classification", "unknown")
                classification_counts[classification] = classification_counts.get(classification, 0) + 1

                if classification == "exploitable":
                    filtered_units.append(unit)

            # Update dataset
            dataset["units"] = filtered_units
            dataset["metadata"] = dataset.get("metadata", {})
            dataset["metadata"]["exploitable_filter"] = {
                "original_units": original_count,
                "exploitable_units": len(filtered_units),
                "filtered_out": original_count - len(filtered_units),
                "classification_counts": classification_counts,
                "reduction_percentage": round((1 - len(filtered_units) / original_count) * 100, 1) if original_count > 0 else 0
            }

            # Write filtered dataset
            write_json(self.dataset_file, dataset)

            elapsed = (datetime.now() - start_time).total_seconds()

            summary = {
                'original_units': original_count,
                'exploitable_units': len(filtered_units),
                'classification_counts': classification_counts,
                'reduction_percentage': dataset["metadata"]["exploitable_filter"]["reduction_percentage"]
            }

            result = {
                'success': True,
                'elapsed_seconds': elapsed,
                'output_file': self.dataset_file,
                'summary': summary
            }

            print(f"{SYM_OK} Success ({elapsed:.2f}s)")
            print(f"  Classification breakdown:")
            for cls, count in sorted(classification_counts.items()):
                marker = SYM_ARROW if cls == "exploitable" else " "
                print(f"    {marker} {cls}: {count}")
            print(f"  Units: {original_count} {SYM_ARROW} {len(filtered_units)} ({summary['reduction_percentage']}% reduction)")
            print()

            self.results['stages']['exploitable_filter'] = result
            return True

        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"{SYM_FAIL} Error: {e}")
            import traceback
            traceback.print_exc()
            result = {
                'success': False,
                'elapsed_seconds': elapsed,
                'error': str(e)
            }
            self.results['stages']['exploitable_filter'] = result
            return False

    def run_full_pipeline(self):
        """Run the complete pipeline."""
        print("=" * 60)
        print("GO PARSER PIPELINE TEST")
        print("=" * 60)
        print(f"Repository: {self.repo_path}")
        print(f"Processing Level: {self.processing_level.value}")
        print(f"Started: {self.results['test_time']}")
        print()

        if not self.setup():
            print("Pipeline stopped: Setup failed")
            return self.results

        # Stage 1-4: Run go_parser all command
        if not self.run_go_parser_all():
            print("Pipeline stopped: Go parser failed")
            return self.results

        # Stage 3.5 (optional): Reachability Filter
        # Applied if processing_level >= REACHABLE
        if self.processing_level in (ProcessingLevel.REACHABLE, ProcessingLevel.CODEQL, ProcessingLevel.EXPLOITABLE):
            if not self.apply_reachability_filter():
                print("Warning: Reachability filter failed, continuing with all units")

        # Stage 3.6-3.7 (optional): CodeQL Analysis and Filter
        # Applied if processing_level >= CODEQL
        if self.processing_level in (ProcessingLevel.CODEQL, ProcessingLevel.EXPLOITABLE):
            codeql_success = self.run_codeql_analysis()
            if codeql_success:
                if not self.apply_codeql_filter():
                    print("Warning: CodeQL filter failed, continuing with reachable units")
            else:
                print("Warning: CodeQL analysis failed, continuing with reachable units only")

        # Stage 4 (optional): Context Enhancer
        if self.enable_llm:
            if not self.run_context_enhancer():
                print("Warning: Context enhancer failed, continuing with static analysis only")

            # Stage 4.5 (optional): Exploitable Filter
            # Applied only if processing_level is EXPLOITABLE and agentic mode was used
            if self.processing_level == ProcessingLevel.EXPLOITABLE:
                if self.agentic:
                    if not self.apply_exploitable_filter():
                        print("Warning: Exploitable filter failed")
                else:
                    print()
                    print("Warning: Exploitable filter requires --agentic mode for classification")
                    print("Skipping exploitable filter")
        else:
            print()
            print("Skipping LLM enhancement (use --llm to enable)")
            if self.processing_level == ProcessingLevel.EXPLOITABLE:
                print("Warning: Exploitable level requires --llm --agentic for classification")

        # Summary
        print("=" * 60)
        print("PIPELINE SUMMARY")
        print("=" * 60)

        all_success = all(
            stage.get('success', False)
            for stage in self.results['stages'].values()
        )

        self.results['success'] = all_success

        if all_success:
            print(f"{SYM_OK} All stages completed successfully")
        else:
            print(f"{SYM_FAIL} Some stages failed")

        print()
        for stage_name, stage_result in self.results['stages'].items():
            status = SYM_OK if stage_result.get('success') else SYM_FAIL
            elapsed = stage_result.get('elapsed_seconds', 0)
            print(f"  {status} {stage_name}: {elapsed:.2f}s")

            if 'summary' in stage_result:
                summary = stage_result['summary']
                if 'total_files' in summary:
                    print(f"      Files: {summary['total_files']}")
                if 'total_functions' in summary:
                    print(f"      Functions: {summary['total_functions']}")
                    if 'by_unit_type' in summary:
                        for ut, count in summary['by_unit_type'].items():
                            print(f"        - {ut}: {count}")
                if 'total_units' in summary:
                    print(f"      Units: {summary['total_units']}")
                    edges = summary.get('call_graph_edges', 0)
                    avg_deg = summary.get('avg_out_degree', 0)
                    if edges:
                        print(f"      Call graph: {edges} edges, avg degree: {avg_deg:.2f}")
                if 'units_enhanced' in summary:
                    print(f"      Units enhanced: {summary['units_enhanced']}")
                    print(f"      Dependencies added: {summary.get('dependencies_added', 0)}")
                    print(f"      Callers added: {summary.get('callers_added', 0)}")
                    print(f"      Data flows extracted: {summary.get('data_flows_extracted', 0)}")

        print()
        print(f"Output files in: {self.output_dir}")

        # Save results summary
        results_file = os.path.join(self.output_dir, 'pipeline_results.json')
        with open_utf8(results_file, 'w') as f:
            # Remove stdout/stderr from saved results (too verbose)
            clean_results = {
                'repository': self.results['repository'],
                'test_time': self.results['test_time'],
                'processing_level': self.results.get('processing_level', 'all'),
                'success': self.results.get('success', False),
                'stages': {}
            }
            for stage_name, stage_result in self.results['stages'].items():
                clean_results['stages'][stage_name] = {
                    'success': stage_result.get('success', False),
                    'elapsed_seconds': stage_result.get('elapsed_seconds', 0),
                    'output_file': stage_result.get('output_file'),
                    'summary': stage_result.get('summary', {})
                }
            json.dump(clean_results, f, indent=2)

        print(f"Results summary: {results_file}")

        return self.results


def main():
    parser = argparse.ArgumentParser(
        description='Test the Go parser pipeline on a repository',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Processing Levels (cumulative filtering):
  all         Level 1: Process all units (no filtering, highest cost)
  reachable   Level 2: Filter to units reachable from entry points
  codeql      Level 3: Filter to reachable + CodeQL-flagged units (requires CodeQL CLI)
  exploitable Level 4: Filter to reachable + CodeQL-flagged + exploitable (requires --llm --agentic)

Examples:
  # Static analysis only (all units)
  python test_pipeline.py /path/to/repo

  # With reachability filtering only
  python test_pipeline.py /path/to/repo --processing-level reachable

  # With CodeQL pre-filter + agentic classification
  python test_pipeline.py /path/to/repo --llm --agentic --processing-level codeql

  # Maximum cost savings: only exploitable units
  python test_pipeline.py /path/to/repo --llm --agentic --processing-level exploitable
"""
    )
    parser.add_argument(
        'repo_path',
        help='Path to the Go repository to analyze'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output directory for pipeline artifacts',
        default=None
    )
    parser.add_argument(
        '--llm',
        action='store_true',
        help='Enable LLM context enhancement (uses Claude Sonnet)'
    )
    parser.add_argument(
        '--agentic',
        action='store_true',
        help='Use agentic mode with iterative tool use (more accurate, more expensive)'
    )
    parser.add_argument(
        '--processing-level',
        choices=['all', 'reachable', 'codeql', 'exploitable'],
        default='all',
        help='Processing level: all (L1), reachable (L2), codeql (L3), exploitable (L4)'
    )
    parser.add_argument(
        '--skip-tests',
        action='store_true',
        help='Skip test files (*_test.go)'
    )
    parser.add_argument(
        '--depth', '-d',
        type=int,
        default=3,
        help='Max dependency resolution depth (default: 3)'
    )
    parser.add_argument(
        '--max-enhanced-chars',
        type=int,
        default=DEFAULT_MAX_ENHANCED_CODE_CHARS,
        help='Per-unit code-point budget for assembled enhanced code (#721; 0 disables)'
    )
    parser.add_argument(
        '--name', '-n',
        default=None,
        help='Dataset name (default: derived from repo path)'
    )
    parser.add_argument(
        '--library-mode',
        action='store_true',
        help='Seed the exported public API as entry points (for libraries with no main/route/CLI)'
    )

    args = parser.parse_args()

    if not os.path.exists(args.repo_path):
        print(f"Error: Repository not found: {args.repo_path}")
        sys.exit(1)

    processing_level = ProcessingLevel(args.processing_level)

    # Validate processing level requirements
    if processing_level == ProcessingLevel.EXPLOITABLE and not (args.llm and args.agentic):
        print("Warning: --processing-level exploitable requires --llm --agentic for classification")
        print("Units will be filtered by reachability only, not by exploitability")

    pipeline = GoPipelineTest(
        args.repo_path,
        args.output,
        enable_llm=args.llm,
        agentic=args.agentic,
        processing_level=processing_level,
        skip_tests=args.skip_tests,
        depth=args.depth,
        max_enhanced_chars=args.max_enhanced_chars,
        name=args.name,
        library_mode=args.library_mode
    )
    results = pipeline.run_full_pipeline()

    sys.exit(0 if results.get('success', False) else 1)


if __name__ == '__main__':
    main()
