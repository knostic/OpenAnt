"""
Stage 4: Unit Generator for Rust

Creates self-contained analysis units with dependency context.
"""

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from utilities.file_io import write_json
from core.file_boundary import neutralize_boundaries


class UnitGenerator:
    """Generates analysis units from call graph data."""

    # File boundary marker using Rust comment syntax.
    FILE_BOUNDARY = "\n\n// ========== File Boundary ==========\n\n"

    def __init__(
        self,
        call_graph_output: Dict[str, Any],
        repo_path: str,
        dependency_depth: int = 3,
        max_enhanced_chars: int | None = None,
    ):
        self.functions = call_graph_output.get("functions", {})
        self.classes = call_graph_output.get("classes", {})
        self.call_graph = call_graph_output.get("call_graph", {})
        self.reverse_call_graph = call_graph_output.get("reverse_call_graph", {})
        self.repository = repo_path
        self.dependency_depth = dependency_depth
        # #721: the per-unit budget for the assembled enhanced code (0 or a
        # negative value disables it). The default is imported in-function (the
        # repository's deferred-import convention), so the assembler's budget
        # wiring is one hunk.
        from parsers.enhanced_code_budget import DEFAULT_MAX_ENHANCED_CODE_CHARS  # noqa: PLC0415

        self.max_enhanced_chars = (
            DEFAULT_MAX_ENHANCED_CODE_CHARS if max_enhanced_chars is None else max_enhanced_chars
        )

    def generate(self, name: Optional[str] = None) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Generate analysis units.

        Returns:
            (dataset.json, analyzer_output.json)
        """
        units = []
        dataset_name = name or Path(self.repository).name

        for func_id, func_info in self.functions.items():
            # Seed-only: a synthesized `fuzz_target!` harness seeds reachability
            # (its decode callees are kept and analyzed), but the harness itself
            # is instrumentation, not an analysis target — its lifted body is
            # synthetic (references the dropped closure param) and would ship
            # non-compiling code to Stage-1 and re-analyze the decoder. It stays
            # in analyzer_output below so the call graph remains symmetric.
            if func_info.get("synthetic_harness"):
                continue
            unit = self._generate_unit(func_id, func_info)
            units.append(unit)

        by_type: Dict[str, int] = {}
        units_with_upstream = 0
        units_with_downstream = 0
        total_upstream = 0
        total_downstream = 0

        for unit in units:
            unit_type = unit["unit_type"]
            by_type[unit_type] = by_type.get(unit_type, 0) + 1

            dep_meta = unit["code"]["dependency_metadata"]
            if dep_meta["total_upstream"] > 0:
                units_with_upstream += 1
                total_upstream += dep_meta["total_upstream"]
            if dep_meta["total_downstream"] > 0:
                units_with_downstream += 1
                total_downstream += dep_meta["total_downstream"]

        avg_upstream = total_upstream / len(units) if units else 0
        avg_downstream = total_downstream / len(units) if units else 0

        dataset = {
            "name": dataset_name,
            "repository": self.repository,
            "units": units,
            "statistics": {
                "total_units": len(units),
                "by_type": by_type,
                "units_with_upstream": units_with_upstream,
                "units_with_downstream": units_with_downstream,
                "units_enhanced": len(
                    [u for u in units if u["code"]["primary_origin"]["deps_inlined"]]
                ),
                "avg_upstream": round(avg_upstream, 2),
                "avg_downstream": round(avg_downstream, 2),
            },
            "metadata": {
                "generator": "rust_unit_generator.py",
                "generated_at": datetime.now().isoformat(),
                "dependency_depth": self.dependency_depth,
            },
        }

        analyzer_output = {
            "repository": self.repository,
            "functions": {
                func_id: {
                    "name": func_info["name"],
                    "unitType": func_info["unit_type"],
                    "code": func_info["code"],
                    "filePath": func_info["file_path"],
                    "startLine": func_info["start_line"],
                    "endLine": func_info["end_line"],
                    "isExported": func_info.get("is_exported", False),
                    "parameters": func_info.get("parameters", []),
                    "className": func_info.get("class_name"),
                }
                for func_id, func_info in self.functions.items()
            },
            "call_graph": self.call_graph,
            "reverse_call_graph": self.reverse_call_graph,
        }

        return dataset, analyzer_output

    def _generate_unit(self, func_id: str, func_info: Dict[str, Any]) -> Dict[str, Any]:
        upstream = self._get_dependencies(func_id, self.call_graph, self.dependency_depth)
        downstream = self._get_dependencies(func_id, self.reverse_call_graph, self.dependency_depth)

        direct_calls = self.call_graph.get(func_id, [])
        direct_callers = self.reverse_call_graph.get(func_id, [])

        primary_code, files_included, deps_inlined = self._build_enhanced_code(func_id, func_info, upstream)

        original_length = len(func_info.get("code", ""))
        enhanced_length = len(primary_code)

        return {
            "id": func_id,
            "unit_type": func_info["unit_type"],
            "code": {
                "primary_code": primary_code,
                "primary_origin": {
                    "file_path": func_info["file_path"],
                    "start_line": func_info["start_line"],
                    "end_line": func_info["end_line"],
                    "function_name": func_info["name"],
                    "class_name": func_info.get("class_name"),
                    "deps_inlined": deps_inlined,
                    "files_included": files_included,
                    "original_length": original_length,
                    "enhanced_length": enhanced_length,
                },
                "dependencies": [],
                "dependency_metadata": {
                    "depth": self.dependency_depth,
                    "total_upstream": len(upstream),
                    "total_downstream": len(downstream),
                    "direct_calls": len(direct_calls),
                    "direct_callers": len(direct_callers),
                },
            },
            "ground_truth": {
                "status": "UNKNOWN",
                "vulnerability_types": [],
                "issues": [],
                "annotation_source": None,
                "annotation_key": None,
                "notes": None,
            },
            "metadata": {
                "parameters": func_info.get("parameters", []),
                "generator": "rust_unit_generator.py",
                "direct_calls": direct_calls,
                "direct_callers": direct_callers,
                # Parity with the Swift parser's unit metadata: carry the function's
                # attributes/decorators onto dataset units.
                "decorators": func_info.get("decorators", []),
            },
        }

    def _get_dependencies(
        self, func_id: str, graph: Dict[str, List[str]], max_depth: int
    ) -> Set[str]:
        dependencies: Set[str] = set()
        current_level = {func_id}

        for _ in range(max_depth):
            next_level: Set[str] = set()
            for fid in current_level:
                for dep in graph.get(fid, []):
                    if dep not in dependencies and dep != func_id:
                        dependencies.add(dep)
                        next_level.add(dep)
            current_level = next_level
            if not current_level:
                break

        return dependencies

    def _build_enhanced_code(
        self, func_id: str, func_info: Dict[str, Any], upstream: Set[str]
    ) -> tuple[str, List[str], bool]:
        primary_code = func_info.get("code", "")
        files_included = [func_info["file_path"]]

        if not upstream:
            # #721: an oversized primary with no dependencies still meets the
            # budget below (the early return used to skip it); with nothing to
            # inline the loop adds no chunks and the selection sees the primary
            # alone (the neutralization of the primary happens in the chunk).
            pass

        deps_by_file: Dict[str, List[str]] = {}
        # #723 (T1 round-2 N3): sorted like swift's — set iteration order
        # is PYTHONHASHSEED-dependent; the emitted part order must not be.
        for dep_id in sorted(upstream):
            dep_info = self.functions.get(dep_id)
            if dep_info:
                file_path = dep_info["file_path"]
                deps_by_file.setdefault(file_path, []).append(dep_id)

        # Every string appended below is source from the scanned repository,
        # so each is neutralized before entering the blob (see
        # core/file_boundary.neutralize_boundaries): a file containing a
        # boundary-shaped line would otherwise split the unit and hide
        # everything after it from analysis.
        # #721: the parts are collected as (text, file_path) chunks so the
        # shared budget can select them and the file list can name only the
        # dependencies whose code is actually present.
        chunks: List[tuple[str, str]] = [(neutralize_boundaries(primary_code), func_info["file_path"])]

        for file_path, dep_ids in deps_by_file.items():
            if file_path == func_info["file_path"]:
                for dep_id in dep_ids:
                    dep_info = self.functions.get(dep_id)
                    if dep_info:
                        # #723: same-file dependencies need the boundary too —
                        # without it the helper's body lands inside the
                        # ">>> ANALYZE THIS FUNCTION ONLY <<<" target block
                        # (part[0]); the cross-file branch below already
                        # boundary-prefixes its parts.
                        dep_code = neutralize_boundaries(
                            dep_info.get("code", ""))
                        if dep_code.strip():
                            chunks.append(("\n\n" + self.FILE_BOUNDARY + dep_code, file_path))
            else:
                file_code = []
                for dep_id in dep_ids:
                    dep_info = self.functions.get(dep_id)
                    if dep_info:
                        file_code.append(neutralize_boundaries(dep_info.get("code", "")))
                joined = "\n".join(file_code)
                if joined.strip():
                    chunks.append(("\n\n" + self.FILE_BOUNDARY + joined, file_path))

        # the in-function import keeps the assembler's hunk self-contained (the
        # repository's deferred-import convention; the module-level constant is
        # imported above)
        from parsers.enhanced_code_budget import budget_chunks  # noqa: PLC0415

        result = budget_chunks(chunks, self.max_enhanced_chars, self.FILE_BOUNDARY)
        for _, file_path in result.included:
            if file_path not in files_included:
                files_included.append(file_path)
        # every non-primary chunk carries its own blank-line joiner, so the
        # join here is plain concatenation (byte-identical to the unbudgeted
        # render when everything fits)
        text = "".join(t for t, _ in result.included)
        if result.marker:
            text += "\n\n" + result.marker
        return text, files_included, len(result.included) > 1

    def save_results(
        self,
        output_dir: str,
        dataset: Dict[str, Any],
        analyzer_output: Dict[str, Any],
    ) -> None:
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        write_json(output_path / "dataset.json", dataset)
        write_json(output_path / "analyzer_output.json", analyzer_output)
