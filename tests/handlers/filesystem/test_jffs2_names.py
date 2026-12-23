import binascii
import os
import struct

from unblob.handlers.filesystem.jffs2 import JFFS2Extractor

DIRENT = 0xE001
INODE = 0xE002


def _node(nodetype: int, body: bytes) -> bytes:
    header = struct.pack("<HHI", 0x1985, nodetype, 12 + len(body))
    crc = (binascii.crc32(header, -1) ^ -1) & 0xFFFFFFFF
    node = header + struct.pack("<I", crc) + body
    return node + b"\xff" * (-len(node) % 4)


def _dirent(pino: int, ino: int, name: bytes) -> bytes:
    fields = struct.pack("<IIIIBB2xII", pino, 1, ino, 0, len(name), 4, 0, 0)
    return _node(DIRENT, fields + name)


def _inode(ino: int, mode: int) -> bytes:
    return _node(INODE, struct.pack("<IIIHH", ino, 1, mode, 0, 0) + bytes(40))


def test_directory_modes_are_restored_below_non_utf8_names(tmp_path):
    image = tmp_path / "image.jffs2"
    image.write_bytes(
        _dirent(1, 2, b"caf\xe9")
        + _inode(2, 0o40700)
        + _dirent(2, 3, b"inner")
        + _inode(3, 0o41777)
    )
    outdir = tmp_path / "out"
    outer = outdir / os.fsdecode(b"caf\xe9")
    (outer / "inner").mkdir(parents=True)

    JFFS2Extractor()._restore_directory_modes(image, outdir)  # noqa: SLF001

    assert outer.stat().st_mode & 0o7777 == 0o700
    assert (outer / "inner").stat().st_mode & 0o7777 == 0o1777
