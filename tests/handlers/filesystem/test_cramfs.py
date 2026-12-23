import os
import stat
import struct
import zlib
from pathlib import Path

import pytest

from unblob.file_utils import File, FileSystem, InvalidInputFormat
from unblob.handlers.filesystem.cramfs import CramFSExtractor, CramFSParser

ENDIANS = [pytest.param("<", id="little"), pytest.param(">", id="big")]

ZEROS = bytes(4096)
CONTENT = b"a" * 4096 + ZEROS + os.urandom(100)
NOT_UTF8 = os.fsdecode(b"caf\xe9")
# parents come first
FILES: dict[str, tuple[int, bytes]] = {
    "dev": (0o040755, b""),
    "dev/null": (0o020666, b""),
    "empty": (0o100600, b""),
    "readonly": (0o040555, b""),
    "readonly/setuid": (0o104755, CONTENT),
    "readonly/link": (0o120777, b"/etc/passwd"),
    "readonly/up": (0o120777, b"./../../up"),
    NOT_UTF8: (0o100644, b"content"),
    "tmp": (0o041777, b""),
}


def pack_inode(byte_order: str, mode: int, size: int, namelen: int, offset: int):
    if byte_order == ">":
        fields = size << 8 | 7, namelen << 26 | offset
    else:
        fields = size | 7 << 24, namelen | offset << 6
    return struct.pack(byte_order + "HHII", mode, 1000, *fields)


def build_image(  # noqa: C901
    byte_order: str, files: dict[str, tuple[int, bytes]]
) -> bytes:
    """Build an image with files, all of them owned by 1000:7."""
    image = bytearray(struct.pack(byte_order + "I", 0x28CD3D45).ljust(76, b"\x00"))

    def add(data: bytes) -> int:
        offset = len(image)
        image.extend(data + b"\x00" * (-len(data) % 4))
        return offset // 4

    def add_content(content: bytes) -> int:
        blocks = [content[i : i + 4096] for i in range(0, len(content), 4096)]
        data = [b"" if block == ZEROS else zlib.compress(block) for block in blocks]
        ends = []
        end = len(image) + 4 * len(blocks)
        for block in data:
            end += len(block)
            ends.append(end)
        return add(struct.pack(f"{byte_order}{len(ends)}I", *ends) + b"".join(data))

    def add_directory(directory: str) -> tuple[int, int]:
        entries = b""
        for path, (mode, content) in files.items():
            parent, _, name = path.rpartition("/")
            if parent != directory:
                continue
            padded_name = os.fsencode(name)
            padded_name += b"\x00" * (-len(padded_name) % 4)
            size = len(content)
            if stat.S_ISDIR(mode):
                size, offset = add_directory(path)
            elif stat.S_ISCHR(mode):
                size, offset = os.makedev(1, 3), 0
            else:
                offset = add_content(content)
            entries += pack_inode(byte_order, mode, size, len(padded_name) // 4, offset)
            entries += padded_name
        return len(entries), add(entries)

    image[64:76] = pack_inode(byte_order, 0o041755, *_root(add_directory("")))
    return bytes(image)


def _root(directory: tuple[int, int]) -> tuple[int, int, int]:
    size, offset = directory
    return size, 0, offset


@pytest.mark.parametrize("byte_order", ENDIANS)
@pytest.mark.usefixtures("setuid_allowed")
def test_everything_is_extracted(byte_order: str, tmp_path: Path, monkeypatch):
    nodes = {}
    owners = {}
    monkeypatch.setattr(
        FileSystem,
        "mknod",
        lambda _self, path, mode, device: nodes.update({str(path): (mode, device)}),
    )
    monkeypatch.setattr(
        FileSystem,
        "chown",
        lambda _self, path, uid, gid: owners.update({str(path): (uid, gid)}),
    )
    image = tmp_path / "image"
    image.write_bytes(build_image(byte_order, FILES))
    outdir = tmp_path / "out"
    outdir.mkdir()

    result = CramFSExtractor().extract(image, outdir)

    assert result is not None
    assert result.reports == []
    assert nodes == {"dev/null": (0o020666, os.makedev(1, 3))}
    assert owners == dict.fromkeys([".", *FILES], (1000, 7))
    assert outdir.stat().st_mode == 0o041755
    for name, (mode, content) in FILES.items():
        path = outdir / name
        if stat.S_ISLNK(mode):
            assert os.readlink(path) == content.decode()  # noqa: PTH115
        elif not stat.S_ISCHR(mode):
            assert path.stat().st_mode == mode
            assert path.is_dir() or path.read_bytes() == content


def test_directory_loop_is_rejected(tmp_path: Path):
    image = bytearray(build_image("<", {"loop": (0o040755, b"")}))
    parser = CramFSParser(File.from_bytes(image))
    root = parser.read_root()
    image[root.offset : root.offset + 12] = pack_inode(
        "<", 0o040755, root.size, 1, root.offset // 4
    )
    path = tmp_path / "image"
    path.write_bytes(image)

    outdir = tmp_path / "out"
    outdir.mkdir()

    with pytest.raises(InvalidInputFormat, match="loop"):
        CramFSExtractor().extract(path, outdir)


@pytest.mark.parametrize("size", [60, 70, 90])
def test_truncated_image_is_rejected(size: int, tmp_path: Path):
    image = tmp_path / "image"
    image.write_bytes(build_image("<", FILES)[:size])

    with pytest.raises(InvalidInputFormat):
        CramFSExtractor().extract(image, tmp_path / "out")
