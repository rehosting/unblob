import binascii
import io
import os
import re
import stat
import struct
from pathlib import Path

from structlog import get_logger

from unblob.file_utils import (
    Endian,
    FileSystem,
    InvalidInputFormat,
    convert_int16,
    read_until_past,
    round_up,
)

from ...extractors import Command
from ...models import (
    ExtractResult,
    File,
    HandlerDoc,
    HandlerType,
    HexString,
    Reference,
    StructHandler,
    ValidChunk,
)

logger = get_logger()


BLOCK_ALIGNMENT = 4
JFFS2_MAGICS = [0x1985, 0x8519, 0x1984, 0x8419]

# Compatibility flags.
JFFS2_NODE_ACCURATE = 0x2000
JFFS2_FEATURE_INCOMPAT = 0xC000
JFFS2_FEATURE_RWCOMPAT_DELETE = 0x0000

DIRENT = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 1
INODE = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 2
CLEANMARKER = JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 3
PADDING = JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 4
SUMMARY = JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 6
XATTR = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 8
XREF = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 9

JFFS2_NODETYPES = {DIRENT, INODE, CLEANMARKER, PADDING, SUMMARY, XATTR, XREF}

NODE_HEADER_FORMAT = "HHII"  # magic, nodetype, totlen, hdr_crc
DIRENT_FORMAT = "IIIIB"  # pino, version, ino, mctime, nsize
DIRENT_NAME_OFFSET = 40
INODE_FORMAT = "III"  # ino, version, mode
NODE_HEADER_LEN = 12
MAX_PATH_DEPTH = 100


def calculate_crc(data: bytes) -> int:
    return (binascii.crc32(data, -1) ^ -1) & 0xFFFFFFFF


def iterate_nodes(content: bytes, byte_order: str):
    """Yield the type and content of each node after its header."""
    magics = [struct.pack(f"{byte_order}H", magic) for magic in (0x1985, 0x1984)]
    pattern = re.compile(b"|".join(map(re.escape, magics)))
    position = 0
    while match := pattern.search(content, position):
        start = match.start()
        header = content[start : start + NODE_HEADER_LEN]
        if len(header) < NODE_HEADER_LEN:
            return
        _, node_type, length, crc = struct.unpack(
            byte_order + NODE_HEADER_FORMAT, header
        )
        if length < NODE_HEADER_LEN or crc != calculate_crc(header[:-4]):
            position = start + 1
            continue
        yield node_type, content[start + NODE_HEADER_LEN : start + length]
        position = start + round_up(length, BLOCK_ALIGNMENT)


def resolve_path(names: dict[int, tuple[int, bytes]], inode: int) -> Path:
    parts = []
    while inode in names and len(parts) < MAX_PATH_DEPTH:
        inode, name = names[inode]
        parts.append(os.fsdecode(name))
    return Path(*reversed(parts))


def read_directory_modes(content: bytes) -> dict[Path, int]:
    is_little_endian = content[:2] in (b"\x85\x19", b"\x84\x19")
    byte_order = "<" if is_little_endian else ">"
    # The highest version of each name in a directory and of each inode number is the
    # current one. The inode number of a deleted name is 0.
    inodes: dict[tuple[int, bytes], tuple[int, int]] = {}  # version, inode
    modes: dict[int, tuple[int, int]] = {}  # version, mode
    versions: dict[int, int] = {}

    for node_type, node in iterate_nodes(content, byte_order):
        if node_type == DIRENT and len(node) >= DIRENT_NAME_OFFSET - NODE_HEADER_LEN:
            parent, version, inode, _, name_len = struct.unpack_from(
                byte_order + DIRENT_FORMAT, node
            )
            name_start = DIRENT_NAME_OFFSET - NODE_HEADER_LEN
            name = node[name_start : name_start + name_len]
            key = (parent, name)
            if key not in inodes or version > inodes[key][0]:
                inodes[key] = version, inode
        elif node_type == INODE and len(node) >= struct.calcsize(INODE_FORMAT):
            inode, version, mode = struct.unpack_from(byte_order + INODE_FORMAT, node)
            if inode not in modes or version > modes[inode][0]:
                modes[inode] = version, mode

    # a directory has one name, unless there are two file systems after each other
    names = {}
    for key, (version, inode) in inodes.items():
        if inode != 0 and (inode not in names or version > versions[inode]):
            names[inode] = key
            versions[inode] = version

    # the root directory has no name
    return {
        resolve_path(names, inode): mode
        for inode, (_, mode) in modes.items()
        if stat.S_ISDIR(mode) and inode in names
    }


class JFFS2Extractor(Command):
    """Set the permissions of directories, as jefferson does that only for files."""

    def extract(self, inpath: Path, outdir: Path):
        super().extract(inpath, outdir)
        fs = FileSystem(outdir)
        fs.restore_directory_modes(
            {
                path: mode
                for path, mode in read_directory_modes(inpath.read_bytes()).items()
                if (outdir / path).is_dir()
            }
        )
        return ExtractResult(reports=fs.problems)


class _JFFS2Base(StructHandler):
    C_DEFINITIONS = r"""
        typedef struct jffs2_unknown_node
        {
            uint16 magic;
            uint16 nodetype;
            uint32 totlen;
            uint32 hdr_crc;
        } jffs2_unknown_node_t;
    """

    HEADER_STRUCT = "jffs2_unknown_node_t"

    BIG_ENDIAN_MAGIC = 0x19_85

    EXTRACTOR = JFFS2Extractor("jefferson", "-v", "-f", "-d", "{outdir}", "{inpath}")

    def guess_endian(self, file: File) -> Endian:
        magic = convert_int16(file.read(2), Endian.BIG)
        endian = Endian.BIG if magic == self.BIG_ENDIAN_MAGIC else Endian.LITTLE
        file.seek(-2, io.SEEK_CUR)
        return endian

    def valid_header(self, header, node_start_offset: int, eof: int) -> bool:
        header_crc = calculate_crc(header.dumps()[:-4])
        check_crc = True

        if header.nodetype not in JFFS2_NODETYPES:
            if header.nodetype | JFFS2_NODE_ACCURATE not in JFFS2_NODETYPES:
                logger.debug(
                    "Invalid JFFS2 node type", node_type=header.nodetype, _verbosity=2
                )
                return False
            logger.debug(
                "Not accurate JFFS2 node type, ignore CRC",
                node_type=header.nodetype,
                _verbosity=2,
            )
            check_crc = False

        if check_crc and header_crc != header.hdr_crc:
            logger.debug("node header CRC missmatch", _verbosity=2)
            return False

        if node_start_offset + header.totlen > eof:
            logger.debug(
                "node length greater than total file size",
                node_len=header.totlen,
                file_size=eof,
                _verbosity=2,
            )
            return False

        if header.totlen < len(header):
            logger.debug(
                "node length greater than header size",
                node_len=header.totlen,
                _verbosity=2,
            )
            return False
        return True

    def calculate_chunk(self, file: File, start_offset: int) -> ValidChunk | None:
        file.seek(0, io.SEEK_END)
        eof = file.tell()
        file.seek(start_offset)

        endian = self.guess_endian(file)
        current_offset = start_offset

        while current_offset < eof:
            node_start_offset = current_offset
            file.seek(current_offset)
            try:
                header = self.parse_header(file, endian=endian)
            except EOFError:
                break

            if header.magic not in JFFS2_MAGICS:
                # JFFS2 allows padding at the end with 0xFF or 0x00, usually
                # to the size of an erase block.
                if header.magic in [0x0000, 0xFFFF]:
                    file.seek(-len(header), io.SEEK_CUR)
                    current_offset = read_until_past(file, b"\x00\xff")
                    continue

                logger.debug(
                    "unexpected header magic",
                    header_magic=header.magic,
                    _verbosity=2,
                )
                break

            if not self.valid_header(header, node_start_offset, eof):
                return None

            node_len = round_up(header.totlen, BLOCK_ALIGNMENT)
            current_offset += node_len

        if current_offset > eof:
            raise InvalidInputFormat("Corrupt file or last chunk isn't really JFFS2")

        return ValidChunk(
            start_offset=start_offset,
            end_offset=current_offset,
        )


class JFFS2OldHandler(_JFFS2Base):
    NAME = "jffs2_old"

    PATTERNS = [
        HexString("84 19 ( 01 | 02 | 03 | 04 | 06 | 08 | 09 ) ( e0 | 20 )"),  # LE
        HexString("19 84 ( e0 | 20 ) ( 01 | 02 | 03 | 04 | 06 | 08 | 09 )"),  # BE
    ]

    BIG_ENDIAN_MAGIC = 0x19_84

    DOC = HandlerDoc(
        name="JFFS2 (old)",
        description="JFFS2 (Journaling Flash File System version 2) is a log-structured file system for flash memory devices, using an older magic number to identify its nodes. It organizes data into nodes with headers containing metadata and CRC checks for integrity.",
        handler_type=HandlerType.FILESYSTEM,
        vendor=None,
        references=[
            Reference(
                title="JFFS2 Documentation",
                url="https://sourceware.org/jffs2/",
            ),
            Reference(
                title="JFFS2 Wikipedia",
                url="https://en.wikipedia.org/wiki/JFFS2",
            ),
        ],
        limitations=[],
    )


class JFFS2NewHandler(_JFFS2Base):
    NAME = "jffs2_new"

    PATTERNS = [
        HexString("85 19 ( 01 | 02 | 03 | 04 | 06 | 08 | 09 ) ( e0 | 20 )"),  # LE
        HexString("19 85 ( e0 | 20 ) ( 01 | 02 | 03 | 04 | 06 | 08 | 09 )"),  # BE
    ]

    BIG_ENDIAN_MAGIC = 0x19_85

    DOC = HandlerDoc(
        name="JFFS2 (new)",
        description="JFFS2 (Journaling Flash File System version 2) is a log-structured file system for flash memory devices, using an older magic number to identify its nodes. It organizes data into nodes with headers containing metadata and CRC checks for integrity.",
        handler_type=HandlerType.FILESYSTEM,
        vendor=None,
        references=[
            Reference(
                title="JFFS2 Documentation",
                url="https://sourceware.org/jffs2/",
            ),
            Reference(
                title="JFFS2 Wikipedia",
                url="https://en.wikipedia.org/wiki/JFFS2",
            ),
        ],
        limitations=[],
    )
