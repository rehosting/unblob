import binascii
import stat
import struct
import zlib
from pathlib import Path

import pytest

from unblob.file_utils import Endian, File
from unblob.handlers.filesystem.jffs2 import (
    JFFS2NewHandler,
    JFFS2OldHandler,
    read_directory_modes,
)
from unblob.testing import unhex

VALID_JFFS2_NEW_LE_HEADER_CONTENT = unhex(
    """\
00000000  85 19 03 20 0c 00 00 00  b1 b0 1e e4 85 19 01 e0  |... ............|
"""
)

VALID_JFFS2_NEW_BE_HEADER_CONTENT = unhex(
    """\
00000000  19 85 20 03 00 00 00 0c  f0 60 dc 98 19 85 e0 01  |.. ......`......|
"""
)

VALID_JFFS2_OLD_LE_HEADER_CONTENT = unhex(
    """\
00000000  84 19 03 20 0c 00 00 00  2f b0 b4 28 84 19 01 e0  |... ..../..(....|
"""
)

VALID_JFFS2_OLD_BE_HEADER_CONTENT = unhex(
    """\
00000000  19 84 20 03 00 00 00 0c  56 17 d7 2c 19 84 e0 01  |.. .....V..,....|
"""
)

new_handler = JFFS2NewHandler()
old_handler = JFFS2OldHandler()


def get_valid_jffs2_new_le_header():
    return new_handler.parse_header(
        File.from_bytes(VALID_JFFS2_NEW_LE_HEADER_CONTENT), Endian.LITTLE
    )


def get_valid_jffs2_new_be_header():
    return new_handler.parse_header(
        File.from_bytes(VALID_JFFS2_NEW_BE_HEADER_CONTENT), Endian.BIG
    )


def get_valid_jffs2_old_le_header():
    return old_handler.parse_header(
        File.from_bytes(VALID_JFFS2_OLD_LE_HEADER_CONTENT), Endian.LITTLE
    )


def get_valid_jffs2_old_be_header():
    return old_handler.parse_header(
        File.from_bytes(VALID_JFFS2_OLD_BE_HEADER_CONTENT), Endian.BIG
    )


def calculate_crc(header):
    return (binascii.crc32(header.dumps()[:-4], -1) ^ -1) & 0xFFFFFFFF


NODE_SIZE = 0x1000
JFFS2_NODE_ACCURATE = 0x2000
JFFS2_FEATURE_INCOMPAT = 0xC000
JFFS2_INVALID_NODE = 10
INVALID_NODETYPE = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | JFFS2_INVALID_NODE
INACURATE_DIRENT = JFFS2_FEATURE_INCOMPAT | 1


VALID_JFFS2_NEW_LE_HEADER = get_valid_jffs2_new_le_header()
VALID_JFFS2_NEW_BE_HEADER = get_valid_jffs2_new_be_header()
VALID_JFFS2_OLD_LE_HEADER = get_valid_jffs2_old_le_header()
VALID_JFFS2_OLD_BE_HEADER = get_valid_jffs2_old_be_header()

JFFS2_NEW_LE_HEADER_INVALID_NODE = get_valid_jffs2_new_le_header()
JFFS2_NEW_LE_HEADER_INVALID_NODE.nodetype = INVALID_NODETYPE
JFFS2_NEW_LE_HEADER_INACURATE_NODE = get_valid_jffs2_new_le_header()
JFFS2_NEW_LE_HEADER_INACURATE_NODE.nodetype = INACURATE_DIRENT
JFFS2_NEW_LE_HEADER_PAST_EOF = get_valid_jffs2_new_le_header()
JFFS2_NEW_LE_HEADER_PAST_EOF.totlen = NODE_SIZE + 1
JFFS2_NEW_LE_HEADER_HIGH_TOTLEN = get_valid_jffs2_new_le_header()
JFFS2_NEW_LE_HEADER_HIGH_TOTLEN.totlen = len(JFFS2_NEW_LE_HEADER_INVALID_NODE) - 1

JFFS2_NEW_BE_HEADER_INVALID_NODE = get_valid_jffs2_new_be_header()
JFFS2_NEW_BE_HEADER_INVALID_NODE.nodetype = INVALID_NODETYPE
JFFS2_NEW_BE_HEADER_INACURATE_NODE = get_valid_jffs2_new_be_header()
JFFS2_NEW_BE_HEADER_INACURATE_NODE.nodetype = INACURATE_DIRENT
JFFS2_NEW_BE_HEADER_PAST_EOF = get_valid_jffs2_new_be_header()
JFFS2_NEW_BE_HEADER_PAST_EOF.totlen = NODE_SIZE + 1
JFFS2_NEW_BE_HEADER_HIGH_TOTLEN = get_valid_jffs2_new_be_header()
JFFS2_NEW_BE_HEADER_HIGH_TOTLEN.totlen = len(JFFS2_NEW_BE_HEADER_HIGH_TOTLEN) - 1

JFFS2_OLD_LE_HEADER_INVALID_NODE = get_valid_jffs2_old_le_header()
JFFS2_OLD_LE_HEADER_INVALID_NODE.nodetype = INVALID_NODETYPE
JFFS2_OLD_LE_HEADER_INACURATE_NODE = get_valid_jffs2_old_le_header()
JFFS2_OLD_LE_HEADER_INACURATE_NODE.nodetype = INACURATE_DIRENT
JFFS2_OLD_LE_HEADER_PAST_EOF = get_valid_jffs2_old_le_header()
JFFS2_OLD_LE_HEADER_PAST_EOF.totlen = NODE_SIZE + 1
JFFS2_OLD_LE_HEADER_HIGH_TOTLEN = get_valid_jffs2_old_le_header()
JFFS2_OLD_LE_HEADER_HIGH_TOTLEN.totlen = len(JFFS2_OLD_LE_HEADER_HIGH_TOTLEN) - 1

JFFS2_OLD_BE_HEADER_INVALID_NODE = get_valid_jffs2_old_be_header()
JFFS2_OLD_BE_HEADER_INVALID_NODE.nodetype = INVALID_NODETYPE
JFFS2_OLD_BE_HEADER_INACURATE_NODE = get_valid_jffs2_old_be_header()
JFFS2_OLD_BE_HEADER_INACURATE_NODE.nodetype = INACURATE_DIRENT
JFFS2_OLD_BE_HEADER_PAST_EOF = get_valid_jffs2_old_be_header()
JFFS2_OLD_BE_HEADER_PAST_EOF.totlen = NODE_SIZE + 1
JFFS2_OLD_BE_HEADER_HIGH_TOTLEN = get_valid_jffs2_old_be_header()
JFFS2_OLD_BE_HEADER_HIGH_TOTLEN.totlen = len(JFFS2_OLD_BE_HEADER_HIGH_TOTLEN) - 1


@pytest.mark.parametrize(
    "header, node_start_offset, eof, expected",
    [
        pytest.param(
            VALID_JFFS2_NEW_LE_HEADER,
            0,
            NODE_SIZE,
            True,
            id="jffs2-new-le-valid-header",
        ),
        pytest.param(
            VALID_JFFS2_NEW_BE_HEADER,
            0,
            NODE_SIZE,
            True,
            id="jffs2-new-be-valid-header",
        ),
        pytest.param(
            JFFS2_NEW_LE_HEADER_INVALID_NODE,
            0,
            NODE_SIZE,
            False,
            id="jffs2-new-le-invalid-node",
        ),
        pytest.param(
            JFFS2_NEW_LE_HEADER_INACURATE_NODE,
            0,
            NODE_SIZE,
            True,
            id="jffs2-new-le-inacurate-header",
        ),
        pytest.param(
            JFFS2_NEW_LE_HEADER_PAST_EOF,
            0,
            NODE_SIZE,
            False,
            id="jffs2-new-le-past-eof",
        ),
        pytest.param(
            JFFS2_NEW_LE_HEADER_HIGH_TOTLEN,
            0,
            NODE_SIZE,
            False,
            id="jffs2-new-le-high-totlen",
        ),
        pytest.param(
            JFFS2_NEW_BE_HEADER_INVALID_NODE,
            0,
            NODE_SIZE,
            False,
            id="jffs2-new-be-invalid-node",
        ),
        pytest.param(
            JFFS2_NEW_BE_HEADER_INACURATE_NODE,
            0,
            NODE_SIZE,
            True,
            id="jffs2-new-be-inacurate-header",
        ),
        pytest.param(
            JFFS2_NEW_BE_HEADER_PAST_EOF,
            0,
            NODE_SIZE,
            False,
            id="jffs2-new-be-past-eof",
        ),
        pytest.param(
            JFFS2_NEW_BE_HEADER_HIGH_TOTLEN,
            0,
            NODE_SIZE,
            False,
            id="jffs2-new-be-high-totlen",
        ),
    ],
)
def test_valid_header_new(header, node_start_offset: int, eof: int, expected: bool):
    header.hdr_crc = calculate_crc(header)
    assert new_handler.valid_header(header, node_start_offset, eof) == expected


@pytest.mark.parametrize(
    "header, node_start_offset, eof, expected",
    [
        pytest.param(
            VALID_JFFS2_OLD_LE_HEADER,
            0,
            NODE_SIZE,
            True,
            id="jffs2-old-le-valid-header",
        ),
        pytest.param(
            VALID_JFFS2_OLD_BE_HEADER,
            0,
            NODE_SIZE,
            True,
            id="jffs2-old-be-valid-header",
        ),
        pytest.param(
            JFFS2_OLD_LE_HEADER_INVALID_NODE,
            0,
            NODE_SIZE,
            False,
            id="jffs2-old-le-invalid-node",
        ),
        pytest.param(
            JFFS2_OLD_LE_HEADER_INACURATE_NODE,
            0,
            NODE_SIZE,
            True,
            id="jffs2-old-le-inacurate-header",
        ),
        pytest.param(
            JFFS2_OLD_LE_HEADER_PAST_EOF,
            0,
            NODE_SIZE,
            False,
            id="jffs2-old-le-past-eof",
        ),
        pytest.param(
            JFFS2_OLD_LE_HEADER_HIGH_TOTLEN,
            0,
            NODE_SIZE,
            False,
            id="jffs2-old-le-high-totlen",
        ),
        pytest.param(
            JFFS2_OLD_BE_HEADER_INVALID_NODE,
            0,
            NODE_SIZE,
            False,
            id="jffs2-old-be-invalid-node",
        ),
        pytest.param(
            JFFS2_OLD_BE_HEADER_INACURATE_NODE,
            0,
            NODE_SIZE,
            True,
            id="jffs2-old-be-inacurate-header",
        ),
        pytest.param(
            JFFS2_OLD_BE_HEADER_PAST_EOF,
            0,
            NODE_SIZE,
            False,
            id="jffs2-old-be-past-eof",
        ),
        pytest.param(
            JFFS2_OLD_BE_HEADER_HIGH_TOTLEN,
            0,
            NODE_SIZE,
            False,
            id="jffs2-old-be-high-totlen",
        ),
    ],
)
def test_valid_header_old(header, node_start_offset: int, eof: int, expected: bool):
    header.hdr_crc = calculate_crc(header)
    assert old_handler.valid_header(header, node_start_offset, eof) == expected


@pytest.mark.parametrize(
    "header",
    [
        pytest.param(VALID_JFFS2_NEW_LE_HEADER, id="new LE"),
        pytest.param(VALID_JFFS2_NEW_BE_HEADER, id="new BE"),
        pytest.param(VALID_JFFS2_OLD_LE_HEADER, id="old LE"),
        pytest.param(VALID_JFFS2_OLD_BE_HEADER, id="old BE"),
    ],
)
def test_invalid_crc(header):
    header.hdr_crc += 1
    assert old_handler.valid_header(header, 0, NODE_SIZE) is False


@pytest.mark.parametrize("byte_order", ["<", ">"])
def test_directory_permissions_are_kept(byte_order: str, tmp_path: Path):
    def crc(data: bytes) -> int:
        return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF

    def pack(fmt: str, *values: int) -> bytes:
        return struct.pack(byte_order + fmt, *values)

    def node(node_type: int, fields: bytes, data: bytes) -> bytes:
        header = pack("HHI", 0x1985, node_type, 12 + len(fields) + 8 + len(data))
        fields = header + pack("I", crc(header)) + fields
        # the two checksums are in a different order, but one of them is always 0
        content = fields + pack("I", crc(fields)) + pack("I", crc(data)) + data
        return content + b"\xff" * (-len(content) % 4)

    def dirent(parent: int, version: int, inode: int, name: bytes) -> bytes:
        fields = pack("IIIIBBxx", parent, version, inode, 0, len(name), 4)
        return node(0xE001, fields, name)

    def inode(number: int, version: int, mode: int) -> bytes:
        fields = pack("IIIHH", number, version, mode, 0, 0) + bytes(32)
        return node(0xE002, fields, b"")

    image = tmp_path / "image.jffs2"
    image.write_bytes(
        dirent(1, 1, 2, b"readonly")
        + inode(2, 2, 0o040555)
        + inode(2, 1, 0o040700)
        + dirent(2, 1, 3, b"tmp")
        + inode(3, 1, 0o041777)
        # an inode without a name
        + inode(4, 1, 0o040700)
        # moved to a directory with lower versions
        + dirent(1, 9, 5, b"old")
        + dirent(3, 1, 5, b"moved")
        + dirent(1, 10, 0, b"old")
        + inode(5, 1, 0o040750)
        # deleted, and made again
        + dirent(1, 11, 6, b"again")
        + dirent(1, 12, 0, b"again")
        + dirent(1, 13, 7, b"again")
        + inode(7, 1, 0o040711)
        + inode(6, 1, 0o040700)
    )
    outdir = tmp_path / "out"
    outdir.mkdir()

    result = JFFS2NewHandler.EXTRACTOR.extract(image, outdir)

    assert result.reports == []
    assert stat.S_IMODE((outdir / "readonly").stat().st_mode) == 0o555
    assert stat.S_IMODE((outdir / "readonly/tmp").stat().st_mode) == 0o1777
    assert stat.S_IMODE((outdir / "again").stat().st_mode) == 0o711
    assert read_directory_modes(image.read_bytes())[Path("readonly/tmp/moved")] == (
        0o040750
    )
