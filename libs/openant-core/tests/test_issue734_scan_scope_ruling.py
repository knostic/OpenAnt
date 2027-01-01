"""#734: the scan-scope ruling for vendored and generated inputs.

The exclusion policy lived in name lists in several homes and no list named
Yarn's release cache: a bundled ``yarn-3.5.0.cjs`` became 2,410 llm-reachability
units plus 249 Stage-1 units on one campaign run, and a SwiftPM manifest
(``Package.swift``) was extracted as ordinary Swift units. The ruling: the
canonical single home (``config/languages.json`` ``skip_dirs``) names
``.yarn``; the Go scanner's name list agrees (its hidden-directory rule
already pruned it); the Swift scanner skips ``Package.swift`` as a manifest
and counts the skip. The JavaScript and Python scanners already excluded
every hidden directory by rule (the controls below).
"""
import json
import os
import pathlib
import re
import subprocess
import sys

import pytest


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))


def _require_fifo():
    """FIFOs exist on POSIX only: the Windows CI runner has no os.mkfifo, so
    the FIFO control skips there (the exclusion of a non-regular file is
    then unexercised on that platform; the ordinary files of the sibling
    control show only that regular files are walked)."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs do not exist on this platform")


def test_yarn_is_in_the_canonical_skip_dirs():
    """The single home names Yarn's release cache: the registry's skip_dirs
    (what the language walk prunes and the context stage unions in)."""
    from core.language_registry import skip_dirs
    assert ".yarn" in skip_dirs()
    config = json.loads((_CORE.parent.parent / "config" / "languages.json").read_text(encoding="utf-8"))
    assert ".yarn" in config["skip_dirs"]


def test_a_yarn_directory_is_pruned_by_the_language_walk(tmp_path):
    """A file under .yarn/ is never counted as application source by the
    language walk (the parser adapter prunes the canonical skip dirs)."""
    from core.parser_adapter import detect_languages
    yarn = tmp_path / ".yarn" / "releases" / "yarn-3.5.0.cjs"
    yarn.parent.mkdir(parents=True)
    yarn.write_text("// a bundled Yarn binary\n", encoding="utf-8")
    py = tmp_path / ".yarn" / "cache" / "tool.py"
    py.parent.mkdir(parents=True)
    py.write_text("def vendored():\n    return 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("def app():\n    return 1\n", encoding="utf-8")
    assert detect_languages(str(tmp_path)) == {"python": 1}


def test_the_go_scanner_name_list_names_yarn():
    """The Go scanner's exclusion map names .yarn (the extraction FINDS the
    map before claiming anything — the issue's fail-open lesson)."""
    src = (_CORE / "parsers" / "go" / "go_parser" / "scanner.go").read_text(encoding="utf-8")
    m = re.search(r"excludeDirs\s*:?=\s*map\[string\]bool\{(.*?)\}", src, re.S)
    assert m, "the Go exclusion map was not found"
    # only the TRUE entries exclude (a named-but-false entry prunes nothing)
    names = re.findall(r'"([^"]+)"\s*:\s*true', m.group(1))
    assert len(names) >= 13, names
    assert ".yarn" in names


def test_the_go_scanner_excludes_a_yarn_directory(tmp_path):
    """The built Go scanner does not list a Go file placed under .yarn/ (its
    hidden-directory rule pruned it before this fix; the test pins the
    behaviour at the binary)."""
    (tmp_path / "a.go").write_text("package main\n\nfunc a() int { return 1 }\n", encoding="utf-8")
    yarn = tmp_path / ".yarn" / "x" / "b.go"
    yarn.parent.mkdir(parents=True)
    yarn.write_text("package x\n\nfunc b() int { return 2 }\n", encoding="utf-8")
    binary = _CORE / "parsers" / "go" / "go_parser" / "go_parser"
    if not binary.exists():
        import pytest
        pytest.skip("the Go scanner binary is not built in this checkout")
    out = subprocess.run([str(binary), "scan", str(tmp_path)], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-400:]
    assert "a.go" in out.stdout and ".yarn" not in out.stdout, out.stdout[-400:]


def _swift(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


HEADER = "// swift-tools-version:5.9\n"


def test_the_swift_scanner_skips_the_package_manifest(tmp_path):
    """A SwiftPM manifest at the scan root - the name AND the tools-version
    header on its first line - is skipped and counted; a manifest-named file
    under a directory, or at the root WITHOUT the header, is ordinary source
    and kept (the over-seed direction, never an under-scan)."""
    from parsers.swift.repository_scanner import RepositoryScanner
    _swift(tmp_path, "Package.swift", HEADER + "import PackageDescription\n")
    _swift(tmp_path, "Package@swift-5.9.swift", HEADER + "import PackageDescription\n")
    _swift(tmp_path, "Package@swift-6.swift", HEADER + "import PackageDescription\n")
    _swift(tmp_path, "Sources/App/App.swift", "func a(){}\n")
    _swift(tmp_path, "Sources/Package.swift", HEADER + "import PackageDescription\n")   # nested: kept
    _swift(tmp_path, "PackageHelper.swift", "func h(){}\n")                               # not a manifest name
    scanner = RepositoryScanner(str(tmp_path), skip_tests=False)
    res = scanner.scan()
    paths = {f["path"] for f in res["files"]}
    assert paths == {"Sources/App/App.swift", "Sources/Package.swift", "PackageHelper.swift"}, paths
    assert res["statistics"]["manifests_skipped"] == 3, res["statistics"]
    # C734-02: the counter is per scan — the SAME scanner over a clean tree
    # reports zero, never the previous scan's count
    for name in ("Package.swift", "Package@swift-5.9.swift", "Package@swift-6.swift"):
        (tmp_path / name).unlink()
    again = scanner.scan()
    assert again["statistics"]["manifests_skipped"] == 0, again["statistics"]


def test_a_manifest_name_without_the_tools_version_header_is_ordinary_source(tmp_path):
    """The controls: a root Package.swift with no header (a non-SwiftPM
    project's ordinary source), a malformed version-specific name, a
    four-part version, and a lowercase name are all KEPT (the FIFO control
    has its own test: it needs os.mkfifo, which Windows lacks)."""
    from parsers.swift.repository_scanner import RepositoryScanner
    _swift(tmp_path, "Package.swift", "struct Package {}\n")
    _swift(tmp_path, "Package@swift-x.swift", HEADER + "import PackageDescription\n")
    _swift(tmp_path, "Package@swift-1.2.3.4.swift", HEADER + "x\n")
    _swift(tmp_path, "Package@swift-5.9.swift.bak", HEADER + "x\n")
    _swift(tmp_path, "MyPackage.swift", HEADER + "x\n")
    # a root manifest name whose first line is only an ordinary comment is
    # source (the tools-version LABEL is what establishes a manifest)
    _swift(tmp_path / "license", "Package.swift", "// Copyright 2024 Acme\nstruct Package {}\n")
    # SwiftPM matches the label case-insensitively; so does the rule
    _swift(tmp_path / "mixedcase", "Package.swift", "// Swift-Tools-Version:5.9\nimport PackageDescription\n")
    # a SwiftPM 6.0+ manifest may carry the comment on a later line: kept (over-seed)
    _swift(tmp_path / "later", "Package.swift", "// Copyright Acme\n// swift-tools-version: 6.0\nimport PackageDescription\n")
    # the directive must carry a numeric tools version: a bare or garbage one is kept
    _swift(tmp_path / "garbage", "Package.swift", "// swift-tools-version:banana\nimport PackageDescription\n")
    _swift(tmp_path / "bare", "Package.swift", "// swift-tools-version:\nimport PackageDescription\n")
    # a bare major (``4``) is a misspelt version in SwiftPM's own regex
    # (major.minor is required): kept, like the garbage forms
    _swift(tmp_path / "single", "Package.swift", "// swift-tools-version:4\nimport PackageDescription\n")
    # a non-ASCII digit is not a version either
    _swift(tmp_path / "unicode", "Package.swift", "// swift-tools-version:\u00b2\nimport PackageDescription\n")
    # the minor part must be a digit too (r9): 5.x, a non-digit major, and
    # dotted non-ASCII digits are all shapes SwiftPM's regex rejects — kept
    _swift(tmp_path / "minor", "Package.swift", "// swift-tools-version:5.x\nimport PackageDescription\n")
    _swift(tmp_path / "major", "Package.swift", "// swift-tools-version:x.5\nimport PackageDescription\n")
    _swift(tmp_path / "unicode2", "Package.swift", "// swift-tools-version:\u0665.\u0669\nimport PackageDescription\n")
    res = RepositoryScanner(str(tmp_path), skip_tests=False).scan()
    paths = {f["path"] for f in res["files"]}
    # every .swift file here is ordinary source: the name alone never
    # excludes, and a manifest-named file UNDER a directory (even with the
    # header) is kept — the over-seed direction
    assert paths == {"Package.swift", "MyPackage.swift",
                     "Package@swift-x.swift", "Package@swift-1.2.3.4.swift",
                     "license/Package.swift", "mixedcase/Package.swift", "later/Package.swift",
                     "garbage/Package.swift", "bare/Package.swift", "single/Package.swift",
                     "unicode/Package.swift", "minor/Package.swift", "major/Package.swift",
                     "unicode2/Package.swift"}, paths
    assert res["statistics"]["manifests_skipped"] == 0, res["statistics"]
    # the lowercase name is not a manifest even with the header (its own tree:
    # a case-insensitive filesystem would collide the two names)
    lower = tmp_path / "lower"
    lower.mkdir()
    _swift(lower, "package.swift", HEADER + "x\n")
    res = RepositoryScanner(str(lower), skip_tests=False).scan()
    assert [f["path"] for f in res["files"]] == ["package.swift"] and res["statistics"]["manifests_skipped"] == 0
    # the comment-first-line root file is KEPT; the mixed-case label and the
    # later-line 6.0+ comment are pinned in their own trees
    assert RepositoryScanner(str(tmp_path / "license"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0
    assert RepositoryScanner(str(tmp_path / "mixedcase"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 1
    assert RepositoryScanner(str(tmp_path / "later"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0
    assert RepositoryScanner(str(tmp_path / "garbage"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0
    assert RepositoryScanner(str(tmp_path / "bare"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0
    assert RepositoryScanner(str(tmp_path / "single"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0
    assert RepositoryScanner(str(tmp_path / "unicode"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0
    for tree in ("minor", "major", "unicode2"):
        assert RepositoryScanner(str(tmp_path / tree), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 0, tree
    # the three-part form is a manifest
    _swift(tmp_path / "threepart", "Package.swift", "// swift-tools-version:6.0.1\nimport PackageDescription\n")
    assert RepositoryScanner(str(tmp_path / "threepart"), skip_tests=False).scan()["statistics"]["manifests_skipped"] == 1


def test_a_root_manifest_shaped_fifo_is_never_handed_to_the_scanner(tmp_path):
    """A control: a FIFO named like a version-specific manifest at the root
    is not a regular file — the walker never hands it to the scanner and
    the scan continues past it without blocking (the bounded reader's
    refusal is defense in depth). The walker visits a directory's entries
    in name order, so the real manifest beside the FIFO is named to sort
    AFTER it: its being the one skip counted proves the walk reached past
    the FIFO (a manifest named to sort before it would count even if the
    walk stopped at the FIFO — the r11 finding). FIFOs exist on POSIX only,
    so this control skips on the Windows runner."""
    from parsers.swift.repository_scanner import RepositoryScanner
    _require_fifo()
    os.mkfifo(tmp_path / "Package@swift-7.swift")
    _swift(tmp_path, "Package@swift-8.swift", HEADER + "import PackageDescription\n")
    res = RepositoryScanner(str(tmp_path), skip_tests=False).scan()
    assert [f["path"] for f in res["files"]] == [], res["files"]
    assert res["statistics"]["manifests_skipped"] == 1, res["statistics"]


def test_the_javascript_scanner_excludes_a_yarn_directory(tmp_path):
    """A control: the JavaScript scanner already excluded every hidden
    directory by rule (#801), so a bundled Yarn release never reaches its
    file list."""
    yarn = tmp_path / ".yarn" / "releases" / "yarn-3.5.0.cjs"
    yarn.parent.mkdir(parents=True)
    yarn.write_text("module.exports = {};\n", encoding="utf-8")
    (tmp_path / "index.js").write_text("function app(){}\n", encoding="utf-8")
    scanner = _CORE / "parsers" / "javascript" / "repository_scanner.js"
    out = tmp_path / "scan.json"
    r = subprocess.run(["node", str(scanner), str(tmp_path), "--output", str(out)], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-300:]
    paths = {f["path"] for f in json.loads(out.read_text(encoding="utf-8"))["files"]}
    assert paths == {"index.js"}, paths
