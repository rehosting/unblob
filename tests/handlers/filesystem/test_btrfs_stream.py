from pathlib import Path

import pytest

from unblob.file_utils import (
    Endian,
    File,
    FileSystem,
    InvalidInputFormat,
    StructParser,
)
from unblob.handlers.filesystem.btrfs_stream import (
    C_DEFINITIONS,
    BTRFSParser,
    _StreamFileSystem,
)

STREAM_HEADER = b"btrfs-stream\x00" + (2).to_bytes(4, "little")


def tlv(tlv_type: int, value: bytes) -> bytes:
    return tlv_type.to_bytes(2, "little") + len(value).to_bytes(2, "little") + value


def test_encoded_write_rejects_data_len_underflow(tmp_path: Path):
    # cmd_header.data_len is smaller than the bytes the ENCODED_WRITE command
    # consumes, so `data_len` turns negative and File.read() would return the
    # whole rest of the mapping instead of the declared payload.
    encoded_write = (
        tlv(15, b"file")  # path
        + tlv(0, bytes(8))  # file_offset
        + tlv(0, bytes(8))  # unencoded_file_len
        + tlv(0, bytes(8))  # unencoded_len
        + tlv(0, bytes(8))  # unencoded_offset
        + tlv(0, bytes(4))  # compression (NONE)
        + tlv(0, bytes(4))  # encryption
        + (24).to_bytes(2, "little")  # DATA tlv type, no length in v2
    )
    cmd_header = (0).to_bytes(4, "little") + (25).to_bytes(2, "little") + bytes(4)
    file = File.from_bytes(STREAM_HEADER + cmd_header + encoded_write + b"\xff" * 4096)

    parser = BTRFSParser(file, 0)
    header = StructParser(C_DEFINITIONS).parse("cmd_header_t", file, Endian.LITTLE)
    with pytest.raises(InvalidInputFormat):
        parser.replay_encoded_write(FileSystem(tmp_path), header)


@pytest.mark.usefixtures("refuse_links")
def test_copied_hardlinks_have_the_final_content(tmp_path: Path):
    fs = _StreamFileSystem(tmp_path)

    # a stream links, moves and removes names before the content is there
    fs.write_bytes(Path("a/file"), b"")
    for name in ("b/link", "c/removed", "d/link"):
        fs.create_hardlink(Path("a/file"), Path(name))
    fs.unlink(Path("c/removed"))
    fs.rename(Path("d"), Path("e/d"))
    with fs.open(Path("a/file"), "rb+") as f:
        f.write(b"content")
    with fs.open(Path("b/link"), "rb+") as f:
        f.seek(7)
        f.write(b" more")
    fs.create_hardlink(Path("b/link"), Path("f/link"))
    fs.unlink(Path("a/file"))
    fs.chmod(Path("e/d/link"), 0o440)
    fs.utime(Path("f/link"), (1, 2))
    fs.finish()

    files = sorted(p for p in tmp_path.rglob("*") if not p.is_dir())
    assert files == [tmp_path / p for p in ("b/link", "e/d/link", "f/link")]
    for path in files:
        assert path.read_bytes() == b"content more"
        assert path.stat().st_mode & 0o777 == 0o440
        assert path.stat().st_mtime == 2
    assert fs.problems == []
