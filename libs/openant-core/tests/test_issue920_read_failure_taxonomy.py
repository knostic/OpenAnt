"""#920: read_file_section's None carries a status.

Before: the reader returned None for a missing file, a path outside the
repository, a special file and an unreadable file alike, and the agent tool said
"file may not exist or repository path not set" for all of them - a file that
exists but cannot be read was reported as absent. None now strictly means not
found: ``read_file_section_status`` returns ``(content, status, reason)`` and the
tool's message names the status.
"""
import os
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import utilities.agentic_enhancer.repository_index as ri  # noqa: E402
from utilities.agentic_enhancer.tools import ToolExecutor  # noqa: E402


def _index(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("def f():\n    return 1\n")
    return ri.RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))


def test_an_ordinary_read_is_ok(tmp_path):
    idx = _index(tmp_path)
    assert idx.read_file_section_status("src/a.py", 1, 5) == ("def f():\n    return 1\n", "ok", None)
    assert idx.last_read_status == "ok" and idx.last_read_refusal is None


def test_a_missing_file_is_missing_and_nothing_else(tmp_path):
    """None strictly means not found: no reason, the one status with none."""
    idx = _index(tmp_path)
    assert idx.read_file_section_status("src/nope.py", 1, 5) == (None, "missing", None)
    assert idx.last_read_status == "missing" and idx.last_read_refusal is None


def test_a_path_outside_the_repository_is_outside_repo(tmp_path):
    idx = _index(tmp_path)
    content, status, reason = idx.read_file_section_status("../outside.py", 1, 5)
    assert (content, status) == (None, "outside_repo") and "outside the repository root" in reason


def test_a_special_file_is_refused_with_its_reason(tmp_path):
    pytest.importorskip("os")
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs do not exist on this platform")
    idx = _index(tmp_path)
    os.mkfifo(tmp_path / "src" / "pipe.py")
    content, status, reason = idx.read_file_section_status("src/pipe.py", 1, 5)
    assert (content, status) == (None, "refused") and "not a regular file" in reason


def test_an_existing_file_that_cannot_be_read_is_unreadable(tmp_path, monkeypatch):
    """The issue's case: the file exists, the read fails - reported as unreadable,
    not as absent."""
    idx = _index(tmp_path)
    real_open = open

    def failing_open(target, *args, **kwargs):
        if isinstance(target, int):
            raise OSError(5, "input/output error")
        return real_open(target, *args, **kwargs)

    monkeypatch.setitem(ri.__dict__, "open", failing_open)
    content, status, reason = idx.read_file_section_status("src/a.py", 1, 2)
    assert (content, status) == (None, "unreadable")
    assert "could not be read" in reason and "input/output error" in reason


def test_the_compat_reader_still_returns_none_for_every_failure(tmp_path):
    idx = _index(tmp_path)
    assert idx.read_file_section("src/nope.py", 1, 5) is None
    assert idx.read_file_section("../outside.py", 1, 5) is None
    assert idx.read_file_section("src/a.py", 1, 5) == "def f():\n    return 1\n"


def test_the_status_is_per_thread(tmp_path):
    """The reason is per thread since #731; the status rides the same local."""
    import threading
    idx = _index(tmp_path)
    seen = {}

    def worker():
        idx.read_file_section_status("src/nope.py", 1, 5)
        barrier.wait()
        seen["worker"] = idx.last_read_status

    barrier = threading.Barrier(2)

    def main():
        idx.read_file_section_status("src/a.py", 1, 5)
        barrier.wait()
        seen["main"] = idx.last_read_status

    t1 = threading.Thread(target=worker); t2 = threading.Thread(target=main)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert seen == {"worker": "missing", "main": "ok"}, seen


def test_the_tool_reports_unreadable_and_missing_differently(tmp_path):
    """A finding whose file cannot be read is reported as unreadable, not as
    'may not exist'."""
    idx = _index(tmp_path)
    ex = ToolExecutor(idx)
    missing = ex.execute("read_file_section", {"file_path": "src/nope.py", "start_line": 1, "end_line": 5})
    assert missing["found"] is False and missing["status"] == "missing"
    assert "was not found" in missing["message"] and "may not exist" not in missing["message"]
    outside = ex.execute("read_file_section", {"file_path": "../outside.py", "start_line": 1, "end_line": 5})
    assert outside["status"] == "outside_repo" and "outside the repository root" in outside["message"]
