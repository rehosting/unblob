import os
from pathlib import Path

import pytest

from unblob.file_utils import File, InvalidInputFormat
from unblob.handlers.archive.cpio import (
    PortableASCIIExtractor,
    PortableASCIIHandler,
    PortableASCIIParser,
    PortableOldASCIIParser,
)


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


def newc_member(name: bytes, mode: int, content: bytes = b"") -> bytes:
    fields = [0, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name) + 1, 0]
    header = b"070701" + b"".join(b"%08x" % field for field in fields)
    member = header + name + b"\x00"
    member += b"\x00" * (-len(member) % 4)
    return member + content + b"\x00" * (-len(content) % 4)


def test_names_that_are_not_utf8_are_kept(tmp_path):
    archive = tmp_path / "archive.cpio"
    archive.write_bytes(
        newc_member(b"before", 0o100644, b"1")
        + newc_member(b"caf\xe8", 0o100644, b"2")
        + newc_member(b"caf\xe9", 0o100755, b"3")
        + newc_member(b"link", 0o120777, b"caf\xe9")
        + newc_member(b"after", 0o100644, b"4")
        + newc_member(b"TRAILER!!!", 0)
    )
    outdir = tmp_path / "out"
    outdir.mkdir()

    PortableASCIIExtractor().extract(archive, outdir)

    assert sorted(os.fsencode(path.name) for path in outdir.iterdir()) == [
        b"after",
        b"before",
        b"caf\xe8",
        b"caf\xe9",
        b"link",
    ]
    assert (outdir / os.fsdecode(b"caf\xe9")).read_bytes() == b"3"
    assert (outdir / "link").readlink() == Path(os.fsdecode(b"caf\xe9"))


def test_archive_starts_at_its_first_member_before_a_non_utf8_name():
    content = (
        newc_member(b"before", 0o100644, b"1")
        + newc_member(b"caf\xe9", 0o100644, b"2")
        + newc_member(b"TRAILER!!!", 0)
    )
    chunk = PortableASCIIHandler().calculate_chunk(File.from_bytes(content), 0)

    assert chunk is not None
    assert (chunk.start_offset, chunk.end_offset) == (0, len(content))
