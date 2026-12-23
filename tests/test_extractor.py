import itertools
import os
from pathlib import Path

import pytest

from unblob.extractor import (
    DIR_PERMISSION_MASK,
    FILE_PERMISSION_MASK,
    carve_unknown_chunk,
    fix_extracted_directory,
    fix_permission,
)
from unblob.models import File, UnknownChunk


def test_carve_unknown_chunk(tmp_path: Path):
    content = b"test file"
    test_file = File.from_bytes(content)
    chunk = UnknownChunk(start_offset=1, end_offset=8)
    carve_unknown_chunk(tmp_path, test_file, chunk)
    written_path = tmp_path / "1-8.unknown"
    assert list(tmp_path.iterdir()) == [written_path]
    assert written_path.read_bytes() == content[1:8]

    # carving the second time will fail, while not changing the file
    unchanged_content = b"content is unchanged"
    written_path.write_bytes(unchanged_content)

    with pytest.raises(FileExistsError):
        carve_unknown_chunk(tmp_path, test_file, chunk)

    assert written_path.read_bytes() == unchanged_content


@pytest.mark.skipif(os.geteuid() == 0, reason="root can access everything")
def test_fix_permission(tmp_path: Path):
    tmpdir = tmp_path / "dir"
    tmpfile = tmp_path / "file.txt"

    for user, group, others in itertools.product(range(8), repeat=3):
        permission = (user << 6) + (group << 3) + others
        tmpdir.mkdir()
        tmpfile.touch()
        tmpfile.chmod(permission)
        tmpdir.chmod(permission)
        fix_permission(tmpdir)
        fix_permission(tmpfile)
        assert (tmpdir.stat().st_mode & 0o777) == permission | DIR_PERMISSION_MASK
        assert (tmpfile.stat().st_mode & 0o777) == permission | FILE_PERMISSION_MASK
        tmpfile.unlink()
        tmpdir.rmdir()


def test_fix_extracted_directory(tmp_path: Path):
    subdir = tmp_path / "testdir2"
    subdir.mkdir()
    tmpfile = subdir / "file.txt"
    tmpfile.touch()

    tmpfile.chmod(0o200)
    subdir.chmod(0o200)
    tmp_path.chmod(0o200)

    fix_extracted_directory(tmp_path)
    assert os.access(tmp_path, os.R_OK | os.W_OK | os.X_OK)
    assert os.access(subdir, os.R_OK | os.W_OK | os.X_OK)
    assert os.access(tmpfile, os.R_OK)


@pytest.mark.usefixtures("setuid_allowed")
def test_fix_extracted_directory_keeps_modes(tmp_path: Path):
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    tmpfile = subdir / "file.txt"
    tmpfile.touch()

    tmpfile.chmod(0o4500)
    subdir.chmod(0o1700)
    tmp_path.chmod(0o750)

    fix_extracted_directory(tmp_path)
    assert (tmp_path.stat().st_mode & 0o7777) == 0o750
    assert (subdir.stat().st_mode & 0o7777) == 0o1700
    assert (tmpfile.stat().st_mode & 0o7777) == 0o4500


@pytest.mark.parametrize(
    "target",
    [
        "file",
        "./dir/../file",
        "missing",
        "link",
        "../../outside",
        "/etc/passwd",
        "/",
    ],
)
def test_symlink_targets_are_kept(target: str, tmp_path: Path):
    link_path = tmp_path / "dir" / "link"
    link_path.parent.mkdir()
    link_path.symlink_to(target)

    fix_extracted_directory(tmp_path)

    assert os.readlink(link_path) == target  # noqa: PTH115


@pytest.mark.parametrize("target", ["/bin/sh", "/"])
def test_symlink_target_moved_by_the_extractor_is_restored(target: str, tmp_path: Path):
    link_path = tmp_path / "dir" / "link"
    link_path.parent.mkdir()
    link_path.symlink_to(f"{tmp_path}{target}")

    fix_extracted_directory(tmp_path)

    assert os.readlink(link_path) == target  # noqa: PTH115
