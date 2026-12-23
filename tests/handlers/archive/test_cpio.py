import os
import stat
from pathlib import Path

import pytest

from unblob.file_utils import File, FileSystem, InvalidInputFormat
from unblob.handlers.archive.cpio import (
    CPIOEntry,
    PortableASCIIHandler,
    PortableASCIIParser,
    PortableASCIIWithCRCParser,
    PortableOldASCIIParser,
    StrippedCPIOParser,
)
from unblob.testing import find_chunks


def old_ascii_entry(
    namesize: bytes = b"000002", filesize: bytes = b"00000000000"
) -> bytes:
    # old_ascii_header_t: magic6 dev6 ino6 mode6 uid6 gid6 nlink6 rdev6
    #                     mtime11 namesize6 filesize11
    return b"070707" + b"000000" * 7 + b"00000000000" + namesize + filesize


def new_ascii_entry(
    namesize: bytes = b"00000002", filesize: bytes = b"00000000"
) -> bytes:
    # new_ascii_header_t: magic6 then 13 char[8] fields, filesize is the 6th and
    # namesize the 12th
    return (
        b"070701"
        + b"00000000" * 6
        + filesize
        + b"00000000" * 4
        + namesize
        + b"00000000"
    )


def stripped_archive(payload: bytes, file_index: bytes = b"00000000") -> bytes:
    entry_padding = b"\x00" * (-len(payload) % 4)
    trailer = new_ascii_entry(namesize=b"0000000b") + b"TRAILER!!!\x00" + b"\x00" * 3
    return b"07070X" + file_index + b"\x00" * 2 + payload + entry_padding + trailer


@pytest.mark.parametrize(
    "parser, entry",
    [
        (PortableOldASCIIParser, old_ascii_entry(namesize=b"-00001")),
        (PortableASCIIParser, new_ascii_entry(namesize=b"-0000001")),
    ],
)
def test_parse_rejects_negative_namesize(parser, entry):
    # decode_int accepts a leading minus, so a negative c_namesize slips past the
    # size checks and File.read(c_namesize) returns the whole rest of the mapping.
    file = File.from_bytes(entry + b"A" * 4096 + b"\x00")

    reads = []
    original_read = file.read
    file.read = lambda n=None, *a: reads.append(n) or original_read(n, *a)

    with pytest.raises(InvalidInputFormat):
        parser(file, 0).parse()

    assert all(n is None or n >= 0 for n in reads)


@pytest.mark.parametrize(
    "parser, entry",
    [
        (PortableOldASCIIParser, old_ascii_entry(filesize=b"-0000000001")),
        (PortableASCIIParser, new_ascii_entry(filesize=b"-0000001")),
    ],
)
def test_parse_rejects_negative_filesize(parser, entry):
    # decode_int accepts a leading minus on c_filesize too, which would feed a
    # negative size into content padding and the carve length.
    file = File.from_bytes(entry + b"A" * 4096 + b"\x00")

    with pytest.raises(InvalidInputFormat):
        parser(file, 0).parse()


def test_stripped_parser_uses_rpm_symlink_metadata(tmp_path: Path) -> None:
    payload_target = b"target-from-payload"
    entry = CPIOEntry(
        header=None,
        size=len(payload_target),
        mode=stat.S_IFLNK | 0o777,
        rdev=0,
        path=Path("link"),
        link="target-from-header",
    )
    archive = stripped_archive(payload_target)
    parser = StrippedCPIOParser(File.from_bytes(archive), 0, [entry])

    parser.parse(FileSystem(tmp_path))

    assert (tmp_path / "link").readlink() == Path("target-from-header")
    assert parser.end_offset == len(archive)


def test_stripped_parser_rejects_out_of_range_file_index() -> None:
    parser = StrippedCPIOParser(
        File.from_bytes(stripped_archive(b"", file_index=b"00000001")), 0, []
    )

    with pytest.raises(InvalidInputFormat, match="file index"):
        parser.parse()


def ascii_member(
    name: bytes, mode: int, content: bytes = b"", magic: bytes = b"070701"
) -> bytes:
    checksum = sum(content) if magic == b"070702" else 0
    fields = [0, mode, 0, 0, 1, 0, len(content), 0, 0, 1, 3, len(name) + 1, checksum]
    member = magic + b"".join(b"%08x" % field for field in fields) + name + b"\x00"
    member += b"\x00" * (-len(member) % 4)
    return member + content + b"\x00" * (-len(content) % 4)


@pytest.mark.parametrize(
    "parser, magic",
    [(PortableASCIIParser, b"070701"), (PortableASCIIWithCRCParser, b"070702")],
)
@pytest.mark.usefixtures("setuid_allowed")
def test_permissions_are_kept(parser, magic: bytes, tmp_path: Path, monkeypatch):
    nodes = {}
    monkeypatch.setattr(
        FileSystem,
        "mknod",
        lambda _self, path, mode, device: nodes.update({path: (mode, device)}),
    )
    modes = {
        # a directory can deny writing, and it can come after its content
        "readonly": 0o040555,
        "readonly/setuid": 0o104755,
        "tmp/file": 0o100666,
        "tmp": 0o041777,
        "setgid": 0o042770,
    }
    archive = b"".join(
        ascii_member(name.encode(), mode, magic=magic) for name, mode in modes.items()
    )
    archive += ascii_member(b"null", 0o020666, magic=magic)
    archive += ascii_member(b"TRAILER!!!", 0, magic=magic)
    fs = FileSystem(tmp_path)

    parser(File.from_bytes(archive), 0).parse(fs)

    assert {name: stat.S_IMODE((tmp_path / name).stat().st_mode) for name in modes} == {
        name: stat.S_IMODE(mode) for name, mode in modes.items()
    }
    assert nodes == {Path("null"): (0o020666, os.makedev(1, 3))}
    assert fs.problems == []


@pytest.mark.parametrize(
    "parser, magic",
    [(PortableASCIIParser, b"070701"), (PortableASCIIWithCRCParser, b"070702")],
)
@pytest.mark.parametrize("target", ["./busybox", "/bin/busybox", "../../lib/"])
def test_symlink_targets_are_kept(parser, magic: bytes, target: str, tmp_path: Path):
    archive = ascii_member(b"sh", 0o120777, b"replaced", magic=magic)
    archive += ascii_member(b"sh", 0o120777, target.encode(), magic=magic)
    archive += ascii_member(b"TRAILER!!!", 0, magic=magic)

    parser(File.from_bytes(archive), 0).parse(FileSystem(tmp_path))

    assert os.readlink(tmp_path / "sh") == target  # noqa: PTH115


@pytest.mark.parametrize(
    "parser, magic",
    [(PortableASCIIParser, b"070701"), (PortableASCIIWithCRCParser, b"070702")],
)
def test_names_that_are_not_utf8_are_kept(parser, magic: bytes, tmp_path: Path):
    archive = b"".join(
        [
            ascii_member(b"before", 0o100644, b"1", magic=magic),
            ascii_member(b"caf\xe8", 0o100644, b"2", magic=magic),
            ascii_member(b"caf\xe9", 0o100644, b"3", magic=magic),
            ascii_member(b"link", 0o120777, b"caf\xe9", magic=magic),
            ascii_member(b"TRAILER!!!", 0, magic=magic),
        ]
    )

    parser(File.from_bytes(archive), 0).parse(FileSystem(tmp_path))

    assert sorted(os.fsencode(entry.name) for entry in tmp_path.iterdir()) == [
        b"before",
        b"caf\xe8",
        b"caf\xe9",
        b"link",
    ]
    assert (tmp_path / os.fsdecode(b"caf\xe9")).read_bytes() == b"3"
    assert (tmp_path / "link").readlink() == Path(os.fsdecode(b"caf\xe9"))


def test_name_that_is_not_utf8_is_part_of_the_chunk():
    archive = b"".join(
        [
            ascii_member(b"before", 0o100644, b"1"),
            ascii_member(b"caf\xe9", 0o100644, b"2"),
            ascii_member(b"TRAILER!!!", 0),
        ]
    )

    assert find_chunks(PortableASCIIHandler, archive) == [(0, len(archive))]
