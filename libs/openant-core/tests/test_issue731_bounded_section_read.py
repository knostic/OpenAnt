"""#731: the agent's ``read_file_section`` reads a bounded, regular file.

Before #731 ``RepositoryIndex.read_file_section`` opened the path and called
``readlines()`` on the WHOLE file before slicing — a 2-line request against a
10 MB file allocated the file's whole line list, and a FIFO or device inside
the scanned tree blocked the call (and the enhance step) indefinitely on
``open()``. The fix refuses non-regular files through ``fstat`` on the
non-blockingly opened descriptor before any read, streams the requested lines instead of materializing the file, and (on
the agent tool's path) caps the section so a single huge line or a huge
``end_line`` cannot grow the read.
"""
import os
import pathlib
import sys
import threading
import tracemalloc

import pytest


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from utilities.agentic_enhancer.repository_index import RepositoryIndex  # noqa: E402
from utilities.agentic_enhancer.tools import ToolExecutor  # noqa: E402


def _index(tmp_path):
    return RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))


def _write(tmp_path, name, lines):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.writelines(lines)
    return p


def _bounded(fn, seconds=2.0):
    """Run ``fn`` in a daemon thread; a call still alive after the window is
    a BLOCK (the base's FIFO behaviour), never a pass — a crashed thread
    carries its exception to the caller."""
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - the caller must see it
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        return "BLOCKED", None
    if "error" in box:
        raise box["error"]
    return "RETURNED", box["value"]


def _bounded_read(idx, path, start=1, end=5):
    """The bounded read with its refusal reason captured ON THE READING
    THREAD — the reason is kept per thread (r8-F1), so it must be read where
    the read happened, exactly as the tool handler does."""
    box = {}

    def run():
        box["value"] = idx.read_file_section(path, start, end)
        box["reason"] = idx.last_read_refusal

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(2.0)
    if t.is_alive():
        return "BLOCKED", None, None
    return "RETURNED", box["value"], box["reason"]


def _require_fifo():
    """FIFOs exist on POSIX only: the Windows CI runner has no os.mkfifo, so
    the FIFO witnesses skip there (the reader's Windows branch - O_NONBLOCK
    absent, a directory open refused - is covered by the ordinary-read and
    refusal-shape tests)."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs do not exist on this platform")


# --- the read side is bounded ------------------------------------------------

def test_a_fifo_inside_the_repo_does_not_block_the_read(tmp_path):
    """A FIFO inside the scanned tree is refused through fstat on the
    non-blockingly opened descriptor: the call returns within the window
    (the base blocks on open) and the refused descriptor is closed."""
    _require_fifo()
    fifo = tmp_path / "pipe.c"
    os.mkfifo(fifo)
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    idx = RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    before = set(os.listdir("/dev/fd")) if pathlib.Path("/dev/fd").is_dir() else set()
    state, value, reason = _bounded_read(idx, "pipe.c")
    assert state == "RETURNED", "the read blocked on the FIFO"
    assert value is None
    assert "not a regular file" in (reason or ""), reason
    # r3-F2: the refused descriptor is closed — the open-fd set is unchanged
    if before:
        assert set(os.listdir("/dev/fd")) == before, set(os.listdir("/dev/fd")) - before


def test_a_symlink_to_a_fifo_is_refused_too(tmp_path):
    """A symlink inside the tree pointing at a FIFO resolves to the FIFO and
    is refused as such (the base's exists() follows the link and blocks)."""
    _require_fifo()
    fifo = tmp_path / "pipe.c"
    os.mkfifo(fifo)
    link = tmp_path / "link.c"
    os.symlink("pipe.c", link)
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    idx = RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    state, value, reason = _bounded_read(idx, "link.c")
    assert state == "RETURNED"
    assert value is None and "not a regular file" in (reason or ""), reason


def test_a_fifo_swapped_in_before_the_open_is_refused_without_blocking(tmp_path, monkeypatch):
    """r2-F1: the open is non-blocking and the check is on the opened
    descriptor — a regular file replaced by a FIFO right before the open
    (after every path check) is still refused within the window."""
    _require_fifo()
    import os as _os
    real_open = _os.open
    victim = _write(tmp_path, "victim.c", ["int a = 1;\n"])

    def swapping_open(path, flags, *args, **kwargs):
        _os.unlink(victim)
        _os.mkfifo(victim)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(_os, "open", swapping_open)
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    idx = RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    box = {}

    def run():
        box["value"] = idx.read_file_section("victim.c", 1, 1, max_chars=1024)
        box["reason"] = idx.last_read_refusal

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(2.0)
    assert not t.is_alive(), "the open blocked on the swapped-in FIFO"
    assert box["value"] is None and "not a regular file" in (box["reason"] or "")


def test_a_two_line_request_does_not_allocate_the_file(tmp_path):
    """A 2-line request against a multi-megabyte file allocates the section,
    not the file: the peak allocation during the call stays far below the
    file's size (the base's readlines() list is several times the file)."""
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    big = _write(tmp_path, "big.c", (f"int line_{i} = {i};\n" for i in range(100_000)))
    size = big.stat().st_size
    assert size > 2_000_000, size
    idx = RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    tracemalloc.start()
    out = idx.read_file_section("big.c", 10, 11)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert out == "int line_9 = 9;\nint line_10 = 10;\n", out
    assert peak < size // 4, (peak, size)


def test_the_section_ceiling_bounds_a_huge_line_and_a_huge_end_line(tmp_path):
    """On the agent tool's path the section is capped: one 2 MB line, or an
    end_line far past the file's end, reads a bounded section and the text
    says it was cut."""
    from utilities.agentic_enhancer.repository_index import MAX_SECTION_CHARS
    idx = _index(tmp_path)
    _write(tmp_path, "min.js", ["x" * 2_000_000 + "\n"])
    tracemalloc.start()
    out = idx.read_file_section("min.js", 1, 1, max_chars=MAX_SECTION_CHARS)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(out) <= MAX_SECTION_CHARS + 80, len(out)
    assert "truncated" in out and "#731" in out
    assert peak < 1_000_000, peak  # the 2 MB line is never materialized
    _write(tmp_path, "many.c", (f"int line_{i} = {i};\n" for i in range(60_000)))
    tracemalloc.start()
    out = idx.read_file_section("many.c", 1, 10**9, max_chars=MAX_SECTION_CHARS)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert "truncated" in out and len(out) <= MAX_SECTION_CHARS + 80, len(out)
    assert peak < 2_000_000, peak


def test_an_overlong_line_after_a_short_one_cuts_to_the_remaining_budget(tmp_path):
    """r1-F1: a short line already read spends part of the ceiling — the
    over-long line that follows is cut to what REMAINS, never to the whole
    ceiling (the section total never passes the ceiling)."""
    from utilities.agentic_enhancer.repository_index import MAX_SECTION_CHARS
    # the first line spends almost the whole ceiling, so a cut to the WHOLE
    # ceiling on the second line would nearly double the section
    first = "a" * (MAX_SECTION_CHARS - 10) + "\n"
    _write(tmp_path, "pair.js", [first, "x" * 2_000_000 + "\n"])
    idx = _index(tmp_path)
    out = idx.read_file_section("pair.js", 1, 2, max_chars=MAX_SECTION_CHARS)
    assert out.startswith(first[:20]) and "truncated" in out
    assert len(out) <= MAX_SECTION_CHARS + 80, len(out)
    out = idx.read_file_section("pair.js", 2, 2, max_chars=MAX_SECTION_CHARS)
    assert len(out) <= MAX_SECTION_CHARS + 80 and "truncated" in out


def test_a_non_integer_line_argument_leaks_no_descriptor(tmp_path):
    """C731-01: the line arithmetic runs before any descriptor is acquired,
    so a garbage line slot raises without leaving an open fd behind."""
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    _write(tmp_path, "src/a.py", ["def f():\n", "    return 1\n"])
    idx = RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    before = set(os.listdir("/dev/fd")) if pathlib.Path("/dev/fd").is_dir() else set()
    with pytest.raises(TypeError):
        idx.read_file_section("src/a.py", "1", 2)
    if before:
        assert set(os.listdir("/dev/fd")) == before, set(os.listdir("/dev/fd")) - before


def test_a_constructor_failure_closes_the_descriptor(tmp_path, monkeypatch):
    """C731-D01: when the file object's constructor fails on the already
    opened descriptor, the raw descriptor is closed and the read reports
    None — never a leaked fd."""
    import utilities.agentic_enhancer.repository_index as ri
    _write(tmp_path, "src/a.py", ["def f():\n", "    return 1\n"])
    idx = ri.RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    real_open = open

    def failing_open(target, *args, **kwargs):
        if isinstance(target, int):  # the descriptor hand-off
            raise OSError(5, "input/output error")
        return real_open(target, *args, **kwargs)

    monkeypatch.setitem(ri.__dict__, "open", failing_open)
    before = set(os.listdir("/dev/fd")) if pathlib.Path("/dev/fd").is_dir() else set()
    assert idx.read_file_section("src/a.py", 1, 2) is None
    # #920: an I/O failure on an existing file is "unreadable", with the reason
    # kept - no longer the silent None of the base
    assert idx.last_read_status == "unreadable" and "could not be read" in (idx.last_read_refusal or "")
    if before:
        assert set(os.listdir("/dev/fd")) == before, set(os.listdir("/dev/fd")) - before


def test_the_refusal_reason_is_kept_per_thread(tmp_path):
    """r8-F1: the enhance loop shares one index across its worker pool — one
    worker's refusal reason must never attach to another worker's result."""
    _require_fifo()
    import threading
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    os.mkfifo(tmp_path / "pipe.c")
    _write(tmp_path, "ok.c", ["int a = 1;\n"])
    idx = RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))
    seen = {}
    ready = threading.Event()
    done = threading.Event()

    def refused_worker():
        assert idx.read_file_section("pipe.c", 1, 1) is None
        ready.set()
        done.wait(5)  # the ordinary read has reset ITS slot before this read
        seen["refused"] = idx.last_read_refusal

    def ordinary_worker():
        ready.wait(5)
        assert idx.read_file_section("ok.c", 1, 1) == "int a = 1;\n"
        seen["ordinary"] = idx.last_read_refusal
        done.set()

    a = threading.Thread(target=refused_worker, daemon=True)
    b = threading.Thread(target=ordinary_worker, daemon=True)
    a.start(); b.start(); a.join(10); b.join(10)
    assert "not a regular file" in (seen["refused"] or ""), seen
    assert seen["ordinary"] is None, seen
    # a fresh thread starts with no refusal
    assert RepositoryIndex({"functions": {}}, repo_path=str(tmp_path)).last_read_refusal is None


def test_the_tool_refuses_non_integer_line_arguments(tmp_path):
    """r1-F2: a model-sent string or null for the integer slots is refused
    as a shape error, never surfaced as a raw TypeError string."""
    _write(tmp_path, "src/a.py", ["def f():\n", "    return 1\n"])
    ex = ToolExecutor(_index(tmp_path))
    for bad in ({"start_line": "1"}, {"end_line": None}, {"start_line": True}):
        result = ex.execute("read_file_section", {"file_path": "src/a.py", "start_line": 1, "end_line": 2, **bad})
        assert result == {"error": "start_line and end_line must be integers"}, result
    ok = ex.execute("read_file_section", {"file_path": "src/a.py", "start_line": 2, "end_line": 2})
    assert ok["found"] is True and ok["content"] == "    return 1\n"


def test_the_slice_semantics_are_unchanged_on_ordinary_files(tmp_path):
    """A control: the streamed section equals the base's readlines() slice on
    every window of an ordinary file, at the boundaries and past the end."""
    lines = [f"line {i}\n" for i in range(1, 21)]
    _write(tmp_path, "src/a.py", lines)
    idx = _index(tmp_path)
    # r7-F1: the happy path's descriptor is closed too — the single owner
    # (the finally) is pinned here, not only on the constructor-failure path
    before = set(os.listdir("/dev/fd")) if pathlib.Path("/dev/fd").is_dir() else set()
    for start in (0, 1, 2, 20, 21, 100):
        for end in (0, 1, 2, 19, 20, 21, 100):
            expected = "".join(lines[max(0, start - 1):min(len(lines), end)])
            assert idx.read_file_section("src/a.py", start, end) == expected, (start, end)
    if before:
        assert set(os.listdir("/dev/fd")) == before, set(os.listdir("/dev/fd")) - before


def test_a_huge_line_before_the_start_does_not_shift_the_numbering(tmp_path):
    """A line longer than the ceiling BEFORE the requested start is skipped
    in bounded chunks — the requested lines are still the requested lines."""
    from utilities.agentic_enhancer.repository_index import MAX_SECTION_CHARS
    _write(tmp_path, "odd.js", ["z" * (2 * MAX_SECTION_CHARS) + "\n", "let a = 1;\n", "let b = 2;\n"])
    idx = _index(tmp_path)
    out = idx.read_file_section("odd.js", 2, 3, max_chars=MAX_SECTION_CHARS)
    assert out == "let a = 1;\nlet b = 2;\n", out


# --- the refusal reaches the agent ------------------------------------------

def test_the_agent_is_told_why_a_special_file_was_not_read(tmp_path):
    """The tool's result carries the refusal's reason instead of a generic
    'file may not exist' — the model learns the path is not a regular file."""
    _require_fifo()
    os.mkfifo(tmp_path / "pipe.c")
    ex = ToolExecutor(_index(tmp_path))
    state, result = _bounded(lambda: ex.execute("read_file_section", {"file_path": "pipe.c", "start_line": 1, "end_line": 5}))
    assert state == "RETURNED", "the tool blocked on the FIFO"
    assert result["found"] is False
    assert "not a regular file" in result["message"], result


def test_an_ordinary_read_through_the_tool_is_unchanged(tmp_path):
    """A control: an ordinary section through the tool reads as before."""
    _write(tmp_path, "src/a.py", ["def f():\n", "    return 1\n", "\n", "def g():\n", "    return 2\n"])
    ex = ToolExecutor(_index(tmp_path))
    result = ex.execute("read_file_section", {"file_path": "src/a.py", "start_line": 2, "end_line": 3})
    assert result == {"found": True, "file": "src/a.py", "start_line": 2, "end_line": 3, "content": "    return 1\n\n"}, result


def test_the_tool_result_carries_the_section_ceiling(tmp_path):
    """The agent tool's own path is the capped one: a 2 MB single line comes
    back cut at the ceiling with the marker, not as the whole line."""
    from utilities.agentic_enhancer.repository_index import MAX_SECTION_CHARS
    _write(tmp_path, "min.js", ["x" * 2_000_000 + "\n"])
    ex = ToolExecutor(_index(tmp_path))
    result = ex.execute("read_file_section", {"file_path": "min.js", "start_line": 1, "end_line": 1})
    assert result["found"] is True
    assert len(result["content"]) <= MAX_SECTION_CHARS + 80, len(result["content"])
    assert "truncated" in result["content"] and "#731" in result["content"]


def test_a_missing_file_still_reads_as_not_found(tmp_path):
    """A control: the pre-existing not-found contract; a fresh index carries
    no refusal before its first read (the attribute exists from __init__)."""
    idx = _index(tmp_path)
    assert idx.last_read_refusal is None
    assert idx.read_file_section("nope.c", 1, 5) is None
    assert idx.last_read_refusal is None


def test_the_read_side_no_longer_materializes_the_whole_file():
    """An absence-red witness: read_file_section no longer reads the whole
    file (readlines) and it fstats the non-blockingly opened descriptor before it reads."""
    import inspect
    from utilities.agentic_enhancer.repository_index import RepositoryIndex
    # #920 moved the body into _read_section (read_file_section is the compat
    # wrapper); the pins read the body
    src = inspect.getsource(RepositoryIndex._read_section)
    assert "readlines()" not in src, "the whole file is still materialized before the slice"
    import re
    # r3-F1: the CALLS, not the prose — a docstring can satisfy a bare token
    assert re.search(r"os\.fstat\(fd\)", src), "no regular-file check on the opened descriptor"
    assert "S_ISREG" in src, "no S_ISREG check"
    assert re.search(r'os\.O_RDONLY\s*\|\s*getattr\(os, "O_NONBLOCK"', src), "the open can still block on a special file"
    assert "os.lstat(" not in src, "a path check before the open is back"
    assert "max_chars" in src, "the agent tool's section ceiling is not a parameter of the reader"
