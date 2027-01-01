"""
Repository Index

Builds a searchable index of functions from TypeScript analyzer output.
Enables fast lookup by function name, file path, and pattern matching.

The index is used by Stage 2 verification to enable the model to explore
the codebase - searching for function usages, definitions, and callers.

Classes:
    RepositoryIndex: Main searchable index with functions, by_name, by_file lookups

Functions:
    load_index_from_file: Load index from analyzer_output.json file
"""

import os
import re
import stat
import threading
from pathlib import Path
from typing import Optional

from utilities.file_io import read_json, descriptor_matches_confined_path


# #731: the agent tool's section ceiling — the lines read for one
# read_file_section call are capped so a single huge line, or an end_line far
# past the file, never grows the read (the output side caps the tool result at
# 24,000 chars anyway); callers that read a patched file's exact source pass
# max_chars=None and read the section uncapped.
MAX_SECTION_CHARS = 64 * 1024


class RepositoryIndex:
    """
    Searchable index of all functions in a repository.
    Built from TypeScriptAnalyzer output.
    """

    def __init__(self, analyzer_output: dict, repo_path: str = None):
        """
        Initialize the index from analyzer output.

        Args:
            analyzer_output: Output from typescript_analyzer.js
            repo_path: Repository root path (for file reading)
        """
        self.repo_path = Path(repo_path) if repo_path else None
        # #731: why the last read_file_section refused a path (a non-regular
        # file), or None — the agent tool reports it instead of "may not exist".
        # Kept per THREAD (r8-F1): the enhance loop shares one index across
        # its worker pool, so a plain attribute would let one worker's read
        # attach another worker's reason to its own result.
        self._read_refusal = threading.local()
        self.functions = {}  # function_id -> function_data
        self.by_name = {}    # function_name -> [function_ids]
        self.by_file = {}    # file_path -> [function_ids]

        self._build_index(analyzer_output)

    @property
    def last_read_refusal(self) -> Optional[str]:
        """#731: the reason THIS thread's last read_file_section refused a path."""
        return getattr(self._read_refusal, "reason", None)

    @last_read_refusal.setter
    def last_read_refusal(self, reason: Optional[str]) -> None:
        self._read_refusal.reason = reason

    @property
    def last_read_status(self) -> str:
        """#920: the status of THIS thread's last read_file_section (per thread
        like the reason - the enhance loop shares one index across its pool)."""
        return getattr(self._read_refusal, "status", "no_repo")

    @last_read_status.setter
    def last_read_status(self, status: str) -> None:
        self._read_refusal.status = status

    def _build_index(self, analyzer_output: dict):
        """Build the searchable index from analyzer output."""
        functions = analyzer_output.get("functions", {})

        for func_id, func_data in functions.items():
            # Store full function data
            self.functions[func_id] = func_data

            # Index by function name
            func_name = func_data.get("name", "")
            if func_name:
                if func_name not in self.by_name:
                    self.by_name[func_name] = []
                self.by_name[func_name].append(func_id)

            # Index by file path (extract from func_id)
            # func_id format: "file/path.ts:functionName" or "file/path.ts:ClassName.methodName"
            colon_idx = func_id.rfind(":")
            if colon_idx > 0:
                file_path = func_id[:colon_idx]
                if file_path not in self.by_file:
                    self.by_file[file_path] = []
                self.by_file[file_path].append(func_id)

    def get_function(self, func_id: str) -> Optional[dict]:
        """
        Get function data by ID.

        Args:
            func_id: Function identifier (file:functionName)

        Returns:
            Function data dict or None if not found
        """
        return self.functions.get(func_id)

    def get_function_code(self, func_id: str) -> Optional[str]:
        """
        Get function code by ID.

        Args:
            func_id: Function identifier

        Returns:
            Function source code or None if not found
        """
        func = self.functions.get(func_id)
        return func.get("code") if func else None

    def search_by_name(self, name: str, exact: bool = False) -> list[dict]:
        """
        Search functions by name.

        Args:
            name: Function name to search for
            exact: If True, require exact match. If False, allow partial/pattern match.

        Returns:
            List of matching functions with their IDs
        """
        results = []

        if exact:
            # Exact match
            func_ids = self.by_name.get(name, [])
            for func_id in func_ids:
                func = self.functions[func_id]
                results.append({
                    "id": func_id,
                    "name": func.get("name"),
                    "code": func.get("code"),
                    "startLine": func.get("startLine"),
                    "endLine": func.get("endLine"),
                    "unitType": func.get("unitType"),
                    "className": func.get("className")
                })
        else:
            # Pattern match (case-insensitive)
            pattern = re.compile(re.escape(name), re.IGNORECASE)
            for func_id, func in self.functions.items():
                func_name = func.get("name", "")
                if pattern.search(func_name):
                    results.append({
                        "id": func_id,
                        "name": func.get("name"),
                        "code": func.get("code"),
                        "startLine": func.get("startLine"),
                        "endLine": func.get("endLine"),
                        "unitType": func.get("unitType"),
                        "className": func.get("className")
                    })

        return results

    def search_usages(self, function_name: str) -> list[dict]:
        """
        Search for usages of a function across the codebase.

        Args:
            function_name: Name of the function to find usages of

        Returns:
            List of functions that call the target function
        """
        results = []

        # Patterns to match function calls
        patterns = [
            re.compile(rf'\b{re.escape(function_name)}\s*\('),  # functionName(
            re.compile(rf'\.{re.escape(function_name)}\s*\('),   # .functionName(
            re.compile(rf'\bthis\.{re.escape(function_name)}\s*\('),  # this.functionName(
        ]

        for func_id, func in self.functions.items():
            code = func.get("code", "")
            for pattern in patterns:
                if pattern.search(code):
                    # Extract the matching line(s)
                    matches = []
                    for i, line in enumerate(code.split('\n')):
                        if pattern.search(line):
                            matches.append({
                                "line_offset": i,
                                "content": line.strip()
                            })

                    results.append({
                        "id": func_id,
                        "name": func.get("name"),
                        "file": func_id.rsplit(":", 1)[0] if ":" in func_id else "",
                        "matches": matches[:3]  # Limit to 3 matches per function
                    })
                    break  # Don't double-count same function

        return results

    def search_definitions(self, function_name: str) -> list[dict]:
        """
        Search for function definitions by name.

        Args:
            function_name: Name of the function to find

        Returns:
            List of function definitions
        """
        return self.search_by_name(function_name, exact=True)

    def list_functions_in_file(self, file_path: str) -> list[dict]:
        """
        List all functions in a file.

        Args:
            file_path: Path to the file (relative to repo root)

        Returns:
            List of functions in the file
        """
        func_ids = self.by_file.get(file_path, [])
        results = []

        for func_id in func_ids:
            func = self.functions[func_id]
            results.append({
                "id": func_id,
                "name": func.get("name"),
                "startLine": func.get("startLine"),
                "endLine": func.get("endLine"),
                "unitType": func.get("unitType"),
                "className": func.get("className")
            })

        return results

    def read_file_section(self, file_path: str, start_line: int, end_line: int,
                         *, max_chars: Optional[int] = None) -> Optional[str]:
        """
        Read a section of a file: bounded, regular files only.

        The compat shape: ``None`` for every failure, as the autopatcher's
        exact-source readers have always consumed it. #920: the reason is
        inspectable afterwards - ``last_read_status`` (``missing`` strictly
        means not found; ``outside_repo``, ``refused`` and ``unreadable`` mean
        the file exists but was not read) and ``last_read_refusal`` (the
        sentence; ``None`` only for ``missing``). ``read_file_section_status``
        returns the three together.
        """
        content, _status, _reason = self.read_file_section_status(
            file_path, start_line, end_line, max_chars=max_chars)
        return content

    def read_file_section_status(self, file_path: str, start_line: int, end_line: int,
                                *, max_chars: Optional[int] = None
                                ) -> tuple[Optional[str], str, Optional[str]]:
        """
        #920: ``read_file_section`` as ``(content, status, reason)``.

        status is ``ok`` when content is not None; otherwise one of
        ``no_repo`` (no repository path was set), ``outside_repo`` (the resolved
        path is not under the root), ``missing`` (the one legitimate "not found":
        reason is None), ``refused`` (a non-regular file, or - #919 - the opened
        file is not the confined one) and ``unreadable`` (the file exists but
        could not be read: permission, a decode error, an I/O error).
        """
        return self._read_section(file_path, start_line, end_line, max_chars)

    def _read_section(self, file_path: str, start_line: int, end_line: int,
                      max_chars: Optional[int]) -> tuple[Optional[str], str, Optional[str]]:
        """
        Read a section of a file: bounded, regular files only.

        Args:
            file_path: Path to file (relative to repo root)
            start_line: Start line (1-indexed)
            end_line: End line (1-indexed, inclusive)
            max_chars: The section ceiling of the agent tool's path
                (``MAX_SECTION_CHARS``): the text stops at the ceiling with a
                truncation marker. ``None`` (the default — the autopatcher's
                exact-source readers) reads the whole requested section.

        ``end_line`` is inclusive and 1-indexed; an ``end_line`` of 0 or less
        reads nothing (the base's accidental negative-slice tail is gone).

        Returns:
            ``(content, status, reason)``: the content with ``ok``, or ``None``
            with ``missing`` (not found), ``outside_repo``, ``no_repo``,
            ``refused`` (a non-regular file - a FIFO, a device, a directory - is
            refused through an ``fstat`` on the non-blockingly opened descriptor
            BEFORE any read, a FIFO would block the enhance step indefinitely; or
            the opened file is not the confined one, #919) or ``unreadable``.
            ``last_read_refusal`` carries the reason sentence (``None`` only for
            ``missing``) and ``last_read_status`` the status.

        #731: the whole file's line list used to be materialized before
        the slice — a 2-line request against a 10 MB file allocated the
        file's whole line list — and a FIFO inside the scanned tree blocked
        the call on ``open()``. The lines are now streamed up to the requested
        end (memory proportional to the section, never the file), with a
        regular-file check (``fstat``) on the non-blockingly opened
        descriptor before any read.
        """
        self.last_read_refusal = None
        self.last_read_status = "no_repo"
        if not self.repo_path:
            self.last_read_refusal = "the repository path is not set"
            return None, "no_repo", self.last_read_refusal

        # file_path is model-controlled (the agent's read_file_section tool
        # arg). Resolve and confine to the repo root so a ``..`` or absolute
        # path can't read arbitrary host files; resolve() also collapses
        # symlink escapes.
        repo_root = self.repo_path.resolve()
        full_path = (self.repo_path / file_path).resolve()
        if not full_path.is_relative_to(repo_root):
            self.last_read_status = "outside_repo"
            self.last_read_refusal = f"{full_path.name}: the path resolves outside the repository root"
            return None, "outside_repo", self.last_read_refusal
        # C731-01: the line arithmetic runs BEFORE any descriptor is
        # acquired — a raise here must not leave an open fd behind
        start_idx = max(0, start_line - 1)

        # r2-F1: the open is NON-BLOCKING and the regular-file check is an
        # fstat on the OPEN descriptor — a FIFO swapped in after any path
        # check would still block a plain open(); O_NONBLOCK returns at once
        # and fstat sees the file that was actually opened. Windows has no
        # O_NONBLOCK (and no FIFOs): the flag is absent there.
        try:
            fd = os.open(full_path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            # #920: the one legitimate "not found"
            self.last_read_status = "missing"
            return None, "missing", None
        except OSError as exc:
            self.last_read_status = "unreadable"
            self.last_read_refusal = f"{full_path.name}: could not be opened ({exc})"
            return None, "unreadable", self.last_read_refusal
        try:
            info = os.fstat(fd)
        except OSError as exc:
            os.close(fd)
            self.last_read_status = "unreadable"
            self.last_read_refusal = f"{full_path.name}: could not be inspected ({exc})"
            return None, "unreadable", self.last_read_refusal
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            self.last_read_refusal = (
                f"{full_path.name} is not a regular file (mode {info.st_mode:o}); "
                "a FIFO or device would block the enhance step indefinitely")
            self.last_read_status = "refused"
            return None, "refused", self.last_read_refusal
        # #919: verify what was OPENED, not what was checked. The confinement
        # check above ran over the resolved path and os.open then walked every
        # component again; a directory replaced by a symlink after the resolve
        # is followed at the open. The no-follow walk from the repo root must
        # reach the same inode, or the read is refused.
        swapped = descriptor_matches_confined_path(fd, full_path, repo_root)
        if swapped is not None:
            os.close(fd)
            self.last_read_refusal = f"{full_path.name}: {swapped}; refusing to read it"
            self.last_read_status = "refused"
            return None, "refused", self.last_read_refusal

        parts: list[str] = []
        used = 0
        truncated = False
        try:
            # C731-D02: ONE owner of the raw descriptor — this finally. The
            # text wrapper is built with closefd=False so neither its exit
            # nor CPython's partial-construction cleanup ever closes the fd
            # behind this owner's back (a constructor failure may already
            # have closed a half-built layer under closefd=True)
            with open(fd, "r", encoding="utf-8", closefd=False) as f:
                line_no = 0
                while line_no < end_line:
                    if max_chars is None:
                        line = f.readline()
                    else:
                        line = f.readline(max_chars + 1)
                        if len(line) == max_chars + 1 and not line.endswith("\n"):
                            # a line longer than the ceiling: before the start
                            # it is skipped in bounded chunks (the numbering
                            # must not shift); inside the section it ends the
                            # read at the ceiling
                            if line_no < start_idx:
                                while True:
                                    rest = f.readline(max_chars + 1)
                                    if not rest or rest.endswith("\n"):
                                        break
                                line_no += 1
                                continue
                            # r1-F1: cut to the REMAINING budget, not
                            # the whole ceiling (a short line read before it
                            # already spent part of the ceiling)
                            line = line[:max(0, max_chars - used)]
                            truncated = True
                    if not line:
                        break
                    line_no += 1
                    if line_no <= start_idx:
                        continue
                    if max_chars is not None and not truncated:
                        if used + len(line) > max_chars:
                            line = line[:max(0, max_chars - used)]
                            truncated = True
                    parts.append(line)
                    used += len(line)
                    if truncated:
                        break
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            self.last_read_status = "unreadable"
            self.last_read_refusal = f"{full_path.name}: exists but could not be read ({exc})"
            return None, "unreadable", self.last_read_refusal
        finally:
            os.close(fd)

        text = "".join(parts)
        if truncated:
            text += f"\n... [section truncated at {max_chars} chars (#731)]\n"
        self.last_read_status = "ok"
        return text, "ok", None

    def resolve_dependencies(self, dep_names: list[str]) -> list[dict]:
        """
        Resolve dependency names from static analysis to function entries.

        Handles both full function IDs (file:Class.method) and simple names.

        Args:
            dep_names: List of function IDs or names from static analysis

        Returns:
            List of {name, id, file, className} for each resolved dependency
        """
        results = []
        seen_ids = set()

        for name in dep_names:
            # First try as a direct function ID
            func = self.functions.get(name)
            if func and name not in seen_ids:
                seen_ids.add(name)
                results.append({
                    "name": name,
                    "id": name,
                    "file": name.rsplit(":", 1)[0] if ":" in name else "",
                    "className": func.get("className")
                })
                continue

            # Try exact name match
            matches = self.search_by_name(name, exact=True)
            if not matches:
                # Try just the method part (e.g., "Class.method" -> "method")
                parts = name.rsplit(".", 1)
                if len(parts) == 2:
                    matches = self.search_by_name(parts[1], exact=True)

            for m in matches:
                if m["id"] not in seen_ids:
                    seen_ids.add(m["id"])
                    results.append({
                        "name": name,
                        "id": m["id"],
                        "file": m["id"].rsplit(":", 1)[0] if ":" in m["id"] else "",
                        "className": m.get("className")
                    })

        return results

    def get_all_function_ids(self) -> list[str]:
        """
        Get list of all function IDs.

        Returns:
            List of function IDs
        """
        return list(self.functions.keys())

    def get_statistics(self) -> dict:
        """
        Get index statistics.

        Returns:
            Dict with counts and summary
        """
        return {
            "total_functions": len(self.functions),
            "total_files": len(self.by_file),
            "unique_names": len(self.by_name),
            "functions_per_file": {
                file: len(funcs) for file, funcs in self.by_file.items()
            }
        }


def load_index_from_file(analyzer_output_path: str, repo_path: str = None) -> RepositoryIndex:
    """
    Load repository index from analyzer output file.

    Args:
        analyzer_output_path: Path to analyzer_output.json
        repo_path: Repository root path

    Returns:
        RepositoryIndex instance
    """
    analyzer_output = read_json(analyzer_output_path)

    return RepositoryIndex(analyzer_output, repo_path)
