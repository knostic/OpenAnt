"""
Stage 1: Repository Scanner for Swift

Enumerates all Swift source files in a repository.
"""

from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

from core.repo_walk import ExcludedDirRecorder, walk_repository
from utilities.file_io import UnsafeRepoFile, read_repo_file, write_json
from utilities.path_filters import should_exclude_directory


class RepositoryScanner:
    """Scans a repository for Swift source files."""

    # Directories to exclude from scanning. Beyond the shared VCS/dep dirs, this
    # covers the Swift/Xcode build-output trees whose contents are generated, not
    # source: SwiftPM's `.build`, Xcode `DerivedData`/`xcuserdata`, CocoaPods
    # `Pods`, Carthage `Carthage`, and the `.swiftpm` metadata dir.
    EXCLUDE_DIRS = {
        ".git",
        "vendor",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "build",
        "dist",
        "target",
        # Swift / Xcode build + dependency output (generated, not source)
        ".build",
        ".swiftpm",
        "DerivedData",
        "xcuserdata",
        "Pods",
        "Carthage",
    }

    # Native Swift test conventions. Directory names are matched as whole path
    # segments; filenames are matched by anchored stem prefix/suffix. Matching a
    # bare "test"/"spec" as a substring (the naive behaviour) would misclassify
    # ordinary names like ``latest``/``contest``/``fastest.swift`` as tests. The
    # dominant Swift/XCTest conventions are a ``Tests``/``UITests`` directory and a
    # ``FooTests.swift`` / ``FooTest.swift`` / ``FooSpec.swift`` filename.
    # #734: the SwiftPM manifest at the scan root is a dependency manifest, not
    # application source — it became 64 units on one campaign run. Two facts
    # establish a manifest, never its name alone: the root position AND the
    # ``// swift-tools-version:`` comment on the first non-whitespace line,
    # matched case-insensitively as SwiftPM's own parser does (read through
    # the bounded reader — a manifest is never executed and a special file
    # never blocks). SwiftPM before 6.0 requires the comment there; a 6.0+
    # manifest may carry it on a later line and is then KEPT — like a file
    # with a manifest's name under a directory, or at the root without the
    # comment (ordinary source of a non-SwiftPM project), the over-seed
    # direction, never an under-scan; nested packages' manifests are kept too.
    # The executable build logic (``Plugins/*.swift``, ``Sources/*.swift``)
    # stays in scope — unlike a data manifest (package.json, go.mod), the
    # SwiftPM DSL is code, and this is a cost ruling on it, not a precedent for
    # build.rs/build.zig.
    MANIFEST_PREFIX = "swift-tools-version:"

    @classmethod
    def _is_manifest(cls, relative_path: str, entry) -> bool:
        """The scan root's ``Package.swift`` or version-specific manifest
        (``Package@swift-5.9.swift``, one to three numeric parts) whose first
        line carries the SwiftPM tools-version comment."""
        if "/" in relative_path:
            return False
        name = entry.name
        if name != "Package.swift":
            if not (name.startswith("Package@swift-") and name.endswith(".swift")):
                return False
            parts = name[len("Package@swift-"):-len(".swift")].split(".")
            if not (1 <= len(parts) <= 3 and all(part.isascii() and part.isdigit() for part in parts)):
                return False
        try:
            head = read_repo_file(entry, max_bytes=256, oversize="truncate")
        except (UnsafeRepoFile, OSError, UnicodeDecodeError):
            return False
        if head is None:
            return False
        stripped = head.lstrip()
        if not stripped.startswith("//"):
            return False
        after_marker = stripped[2:].lstrip().lower()
        if not after_marker.startswith(cls.MANIFEST_PREFIX):
            return False
        # the directive carries an ASCII ``major.minor`` tools version (``5.9``,
        # ``6.0``, ``6.0.1``), the shape SwiftPM's own version regex requires; a
        # bare, garbage or non-ASCII version is not a manifest SwiftPM would
        # load — kept, like every other ambiguous shape
        version = after_marker[len(cls.MANIFEST_PREFIX):].lstrip().split()
        if not version:
            return False
        parts = version[0].split(".")
        if len(parts) < 2:
            return False
        return all(p.isascii() and p.isdigit() for p in parts[:2])

    TEST_DIR_NAMES = {"test", "tests", "spec", "specs", "uitests", "unittests"}
    TEST_FILE_PREFIXES = ("test_", "spec_")
    # Underscore-anchored suffixes are matched case-INSENSITIVELY (the `_` is the
    # word boundary). The dominant XCTest convention `FooTests.swift` has NO
    # underscore, so it is matched case-SENSITIVELY on the CamelCase boundary:
    # matching a bare lowercase "test.swift" would wrongly flag ``latest.swift``
    # (the exact 'anchoring beats substring' hazard). `Greatest.swift` (lowercase
    # t) does not match `Test.swift`; `ContrastTest.swift` does.
    TEST_FILE_SUFFIXES_CI = ("_test.swift", "_tests.swift", "_spec.swift", "_specs.swift")
    TEST_FILE_SUFFIXES_CS = ("Tests.swift", "Test.swift", "Spec.swift", "Specs.swift")

    def __init__(
        self,
        repo_path: str,
        skip_tests: bool = False,
        exclude_patterns: Optional[List[str]] = None,
    ):
        self.repo_path = Path(repo_path).resolve()
        self.skip_tests = skip_tests
        self.exclude_patterns = exclude_patterns or []

    def scan(self) -> Dict[str, Any]:
        """
        Scan the repository for Swift files.

        Returns scan_results.json structure:
        {
            "repository": "/path/to/repo",
            "scan_time": "2025-01-15T10:30:00",
            "files": [{"path": "Sources/App/main.swift", "size": 1234}, ...],
            "statistics": {...}
        }
        """
        files: List[Dict[str, Any]] = []
        stats: dict = {}

        # Directory pruning: shared VCS/dep dirs + Swift/Xcode build output +
        # (optionally) test directories. Given a bare directory name.
        def _should_exclude(name: str) -> bool:
            return (
                name in self.EXCLUDE_DIRS
                or self._matches_exclude_pattern(name)
                or (self.skip_tests and self._is_test_directory(name))
            )

        # Called per regular file with a forward-slash (POSIX) relative path, so
        # unit IDs are stable across OSes.
        def _on_file(entry, relative_path: str) -> None:
            # Case-insensitive: filesystems (macOS/Windows) and users may spell
            # the extension .SWIFT/.Swift; skipping those silently loses files.
            if not entry.name.lower().endswith(".swift"):
                return
            if self._is_manifest(relative_path, entry):
                # #734: the manifest is excluded like a generated input, and
                # counted so the exclusion is never silent
                stats["manifests_skipped"] = stats.get("manifests_skipped", 0) + 1
                return
            if self.skip_tests and self._is_test_file(relative_path):
                return
            try:
                size = entry.stat().st_size
            except OSError:
                size = 0
            files.append({"path": relative_path, "size": size})

        # Traversal delegated to the shared core/repo_walk.py: an explicit
        # iterator stack that records unreadable/too-deep subtrees in `stats`
        # rather than silently dropping them (os.walk vanishes a path past
        # PATH_MAX), and bounds symlink cycles. Matches the other parsers.
        # #600: test-dir names belong to the EFFECTIVE exclusion set
        # whenever skip_tests prunes them (the pipeline default) —
        # reserved, never subject to the dynamic bound.
        _recorder = ExcludedDirRecorder(self.EXCLUDE_DIRS
                                        | set(self.exclude_patterns)
                                        | set(self.TEST_DIR_NAMES))
        walk_repository(
            self.repo_path,
            should_exclude_directory=_should_exclude,
            on_file=_on_file,
            stats=stats,
            note_excluded=_recorder.note,
        )
        _recorder.merge_into(stats)

        total_size = sum(f["size"] for f in files)

        return {
            "repository": str(self.repo_path),
            "scan_time": datetime.now().isoformat(),
            "files": files,
            "statistics": {
                "total_files": len(files),
                "total_size_bytes": total_size,
                "directories_scanned": stats.get("directories_scanned", 0),
                "directories_excluded": stats.get("directories_excluded", 0),
                "directories_unreadable": stats.get("directories_unreadable", 0),
                # #606: the walker's symlink telemetry, forwarded like
                # rust/zig — a refused symlink that leaves no trace is a
                # silent false negative; present-at-0 on a clean scan marks
                # the parser as coverage-instrumented.
                "symlinks_skipped": stats.get("symlinks_skipped", 0),
                "symlink_examples": stats.get("symlink_examples", []),
                "unreadable_examples": stats.get("unreadable_examples", []),
                # #600: the histogram must survive this hand-rebuilt
                # projection or the walker instrumentation disappears.
                "excluded_dir_names": stats.get("excluded_dir_names", {}),
                "excluded_dir_examples": stats.get("excluded_dir_examples", {}),
                "excluded_dir_names_overflow": stats.get("excluded_dir_names_overflow", 0),
                # #734: the manifests skipped as generated input, never silent
                "manifests_skipped": stats.get("manifests_skipped", 0),
            },
        }

    def _matches_exclude_pattern(self, name: str) -> bool:
        """Check if a name matches any exclude pattern (whole-segment match)."""
        return should_exclude_directory(name, self.exclude_patterns)

    def _is_test_directory(self, dirname: str) -> bool:
        """Check if a directory name indicates test code.

        Exact (whole-name) match so that ``latest``/``contest``/``attestation``
        are not misclassified as test directories.
        """
        return dirname.lower() in self.TEST_DIR_NAMES

    def _is_test_file(self, filepath: str) -> bool:
        """Check if a file path indicates test code.

        A file is a test iff one of its directory components is a test directory,
        or its filename is anchored (stem prefix ``test_``/``spec_`` or suffix
        ``Tests.swift``/``Test.swift``/``Spec.swift`` — matched case-insensitively).
        Anchoring stops ordinary names like ``Sources/fastest.swift`` or
        ``latest/main.swift`` from matching, while still catching the dominant
        XCTest ``FooTests.swift`` convention (which has no underscore).
        """
        p = Path(filepath)
        # Directory components: whole-segment, case-insensitive.
        if any(part.lower() in self.TEST_DIR_NAMES for part in p.parts[:-1]):
            return True
        name = p.name
        name_lower = name.lower()
        if name_lower.startswith(self.TEST_FILE_PREFIXES):
            return True
        if name_lower.endswith(self.TEST_FILE_SUFFIXES_CI):  # underscore-anchored, CI
            return True
        if name.endswith(self.TEST_FILE_SUFFIXES_CS):  # CamelCase XCTest, case-sensitive
            return True
        return False

    def save_results(self, output_path: str, results: Dict[str, Any]) -> None:
        """Save scan results to a JSON file."""
        write_json(output_path, results)
