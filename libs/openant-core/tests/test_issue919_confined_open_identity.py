"""#919: read_file_section verifies what it opens, not what it checked.

Before: the confinement check ran over the resolved path and ``os.open`` then
walked every component of that path again, so a directory component replaced by a
symlink after the resolve was followed at the open and a file outside the repository
was read. The opened descriptor is now verified against a no-follow walk from the
repository root; read_repo_file judges the descriptor it opened instead of an
lstat of the path.
"""
import os
import pathlib
import sys

import pytest

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

import utilities.agentic_enhancer.repository_index as ri  # noqa: E402
from utilities.file_io import UnsafeRepoFile, read_repo_file  # noqa: E402


def _index(tmp_path):
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "target.py").write_text("INSIDE = 1\n")
    return ri.RepositoryIndex({"functions": {}}, repo_path=str(tmp_path))


def _swap_dir_for_symlink_after_check(tmp_path, monkeypatch, module):
    """Replace ``dir`` with a symlink to an outside directory holding a file of the
    same name, right before the production open of ``dir/target.py`` runs - the
    window between the resolve and the open."""
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir()
    (outside / "target.py").write_text("OUTSIDE = 'the file the check never saw'\n")
    real_open = os.open
    state = {"done": False}

    def hooked_open(path, *args, **kwargs):
        if not state["done"] and os.fspath(path).endswith("target.py"):
            state["done"] = True
            os.rename(tmp_path / "dir", tmp_path / "dir-moved")
            os.symlink(outside, tmp_path / "dir")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", hooked_open)
    return outside


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="the no-follow walk cannot run on this platform (Windows)")
def test_a_directory_swapped_for_a_symlink_after_the_check_is_refused(tmp_path, monkeypatch):
    index = _index(tmp_path)
    _swap_dir_for_symlink_after_check(tmp_path, monkeypatch, ri)
    content = index.read_file_section("dir/target.py", 1, 5)
    assert content is None or "OUTSIDE" not in content, content
    assert content is None, content
    assert index.last_read_refusal and "symlink" in index.last_read_refusal, index.last_read_refusal


def test_an_ordinary_nested_file_still_reads(tmp_path):
    index = _index(tmp_path)
    assert index.read_file_section("dir/target.py", 1, 5) == "INSIDE = 1\n"
    assert index.last_read_refusal is None


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW is absent on this platform (Windows): the leaf check stays the lstat shape")
def test_read_repo_file_judges_the_descriptor_it_opens(tmp_path, monkeypatch):
    """A leaf swapped for a symlink between the check and the open is refused
    instead of read through the link."""
    target = tmp_path / "leaf.txt"
    target.write_text("INSIDE\n")
    outside = tmp_path.parent / (tmp_path.name + "-leaf-outside")
    outside.mkdir()
    (outside / "leaf.txt").write_text("OUTSIDE\n")
    real_open = os.open
    state = {"done": False}

    def hooked_open(path, *args, **kwargs):
        if not state["done"] and os.fspath(path).endswith("leaf.txt"):
            state["done"] = True
            os.rename(target, tmp_path / "leaf-moved.txt")
            os.symlink(outside / "leaf.txt", target)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", hooked_open)
    with pytest.raises(UnsafeRepoFile):
        read_repo_file(target)


def test_read_repo_file_keeps_its_contract(tmp_path):
    regular = tmp_path / "a.txt"
    regular.write_text("hello\n")
    assert read_repo_file(regular) == "hello\n"
    assert read_repo_file(tmp_path / "missing.txt") is None
    link = tmp_path / "link.txt"
    link.symlink_to(regular)
    with pytest.raises(UnsafeRepoFile):
        read_repo_file(link)
    with pytest.raises(UnsafeRepoFile):
        read_repo_file(tmp_path)  # a directory
