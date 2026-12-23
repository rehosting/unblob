import binascii
import io
import os
import stat
import struct
import zlib
from collections.abc import Iterator
from pathlib import Path

import attrs

from ...file_utils import (
    Endian,
    FileSystem,
    InvalidInputFormat,
    get_endian,
    iterate_file,
)
from ...models import (
    Extractor,
    ExtractResult,
    File,
    HandlerDoc,
    HandlerType,
    HexString,
    Reference,
    StructHandler,
    ValidChunk,
)

CRAMFS_FLAG_FSID_VERSION_2 = 0x00000001
BIG_ENDIAN_MAGIC = 0x28_CD_3D_45
FSID_CRC_OFFSET = 32
FSID_CRC_SIZE = 4
SUPERBLOCK_SIZE = 64
INODE_SIZE = 12
BLOCK_SIZE = 4096


def swap_int32(i):
    return struct.unpack("<I", struct.pack(">I", i))[0]


@attrs.define(frozen=True)
class CramFSInode:
    mode: int
    uid: int
    gid: int
    size: int  # device number in case of devices
    name: bytes
    offset: int


class CramFSParser:
    """Read the inodes and file contents of a CramFS image.

    An inode is made of C bitfields:

        mode:16, uid:16; size:24, gid:8; namelen:6, offset:26

    so in addition to the byte order of integers, the position of the fields also
    depends on the endianness. namelen and offset are counted in 32-bit words.
    """

    def __init__(self, file: File):
        self.file = file
        self.endian = get_endian(file, BIG_ENDIAN_MAGIC)
        self.byte_order = ">" if self.endian is Endian.BIG else "<"

    def _unpack(self, fmt: str, offset: int) -> tuple:
        try:
            return struct.unpack_from(self.byte_order + fmt, self.file, offset)
        except struct.error as e:
            raise InvalidInputFormat("CramFS data is out of the image") from e

    def read_inode(self, position: int) -> CramFSInode:
        mode, uid, size_gid, namelen_offset = self._unpack("HHII", position)
        if self.endian is Endian.BIG:
            size, gid = size_gid >> 8, size_gid & 0xFF
            namelen, offset = namelen_offset >> 26, namelen_offset & 0x3FF_FFFF
        else:
            size, gid = size_gid & 0xFF_FFFF, size_gid >> 24
            namelen, offset = namelen_offset & 0x3F, namelen_offset >> 6

        name_position = position + INODE_SIZE
        return CramFSInode(
            mode=mode,
            uid=uid,
            gid=gid,
            size=size,
            name=self.file[name_position : name_position + namelen * 4],
            offset=offset * 4,
        )

    def read_root(self) -> CramFSInode:
        return self.read_inode(SUPERBLOCK_SIZE)

    def read_directory(self, directory: CramFSInode) -> Iterator[CramFSInode]:
        position = directory.offset
        end = directory.offset + directory.size
        while position < end:
            inode = self.read_inode(position)
            if not inode.name:
                raise InvalidInputFormat("CramFS directory entry has no name")
            yield inode
            position += INODE_SIZE + len(inode.name)

    def read_content(self, inode: CramFSInode) -> Iterator[bytes]:
        """Yield the zlib compressed blocks of a file or symlink.

        They are preceded by the end offset of each block.
        """
        block_count = (inode.size + BLOCK_SIZE - 1) // BLOCK_SIZE
        block_ends = self._unpack(f"{block_count}I", inode.offset)
        start = inode.offset + block_count * 4
        remaining = inode.size

        for end in block_ends:
            block_size = min(remaining, BLOCK_SIZE)
            # nothing is stored for blocks which have only zeros
            content = bytes(block_size)
            if start != end:
                content = zlib.decompressobj().decompress(
                    self.file[start:end], block_size
                )
                if len(content) != block_size:
                    raise InvalidInputFormat("CramFS block is truncated")
            yield content
            remaining -= block_size
            start = end


class CramFSExtractor(Extractor):
    def extract(self, inpath: Path, outdir: Path) -> ExtractResult | None:
        fs = FileSystem(outdir)
        with File.from_path(inpath) as file:
            self._extract_all(CramFSParser(file), fs)
        return ExtractResult(reports=fs.problems)

    def _extract_all(self, parser: CramFSParser, fs: FileSystem):
        root = parser.read_root()
        fs.chown(Path(), root.uid, root.gid)
        directory_modes = {Path(): root.mode}
        seen_offsets: set[int] = set()
        directories = [(Path(), root)]
        while directories:
            parent, directory = directories.pop()
            if not directory.size:
                continue
            if directory.offset in seen_offsets:
                raise InvalidInputFormat("CramFS directories have a loop")
            seen_offsets.add(directory.offset)

            for inode in parser.read_directory(directory):
                path = parent / os.fsdecode(inode.name.rstrip(b"\x00"))
                self._extract_inode(parser, fs, inode, path)
                if stat.S_ISDIR(inode.mode):
                    directories.append((path, inode))
                    directory_modes[path] = inode.mode

        fs.restore_directory_modes(directory_modes)

    def _extract_inode(
        self, parser: CramFSParser, fs: FileSystem, inode: CramFSInode, path: Path
    ):
        if stat.S_ISDIR(inode.mode):
            fs.mkdir(path)
        elif stat.S_ISREG(inode.mode):
            fs.write_chunks(path, parser.read_content(inode))
        elif stat.S_ISLNK(inode.mode):
            fs.create_symlink(
                src=os.fsdecode(b"".join(parser.read_content(inode))), dst=path
            )
        elif stat.S_ISFIFO(inode.mode):
            fs.mkfifo(path)
        else:
            device = os.makedev(inode.size >> 8 & 0xFF, inode.size & 0xFF)
            fs.mknod(path, mode=inode.mode, device=device)

        fs.chown(path, inode.uid, inode.gid)
        if stat.S_ISREG(inode.mode) or stat.S_ISFIFO(inode.mode):
            # changing the owner clears setuid and setgid
            fs.chmod(path, inode.mode)


class CramFSHandler(StructHandler):
    NAME = "cramfs"

    PATTERNS = [
        HexString("28 CD 3D 45"),  # big endian
        HexString("45 3D CD 28"),  # little endian
    ]

    C_DEFINITIONS = r"""
        typedef struct cramfs_header {
            uint32 magic;
            uint32 fs_size;
            uint32 flags;
            uint32 future;
            char signature[16];
            uint32 fsid_crc;
            uint32 fsid_edition;
            uint32 fsid_blocks;
            uint32 fsid_files;
            char name[16];
        } cramfs_header_t;
    """
    HEADER_STRUCT = "cramfs_header_t"

    EXTRACTOR = CramFSExtractor()

    DOC = HandlerDoc(
        name="CramFS",
        description="CramFS is a lightweight, read-only file system format designed for simplicity and efficiency in embedded systems. It uses zlib compression for file data and stores metadata in a compact, contiguous structure.",
        handler_type=HandlerType.FILESYSTEM,
        vendor=None,
        references=[
            Reference(
                title="CramFS Documentation",
                url="https://web.archive.org/web/20160304053532/http://sourceforge.net/projects/cramfs/",
            ),
            Reference(
                title="CramFS Wikipedia",
                url="https://en.wikipedia.org/wiki/Cramfs",
            ),
        ],
        limitations=[],
    )

    def calculate_chunk(self, file: File, start_offset: int) -> ValidChunk | None:
        endian = get_endian(file, BIG_ENDIAN_MAGIC)
        header = self.parse_header(file, endian)
        valid_signature = header.signature == b"Compressed ROMFS"

        if valid_signature and self._is_crc_valid(file, start_offset, header):
            return ValidChunk(
                start_offset=start_offset,
                end_offset=start_offset + header.fs_size,
            )
        return None

    def _is_crc_valid(
        self,
        file: File,
        start_offset: int,
        header,
    ) -> bool:
        # old cramfs format do not support crc
        if not (header.flags & CRAMFS_FLAG_FSID_VERSION_2):
            return True

        file.seek(start_offset, io.SEEK_SET)
        header_bytes = bytearray(file.read(FSID_CRC_OFFSET + FSID_CRC_SIZE))
        header_bytes[FSID_CRC_OFFSET : FSID_CRC_OFFSET + FSID_CRC_SIZE] = (
            b"\x00\x00\x00\x00"
        )
        computed_crc = binascii.crc32(header_bytes)

        for chunk in iterate_file(
            file,
            start_offset + FSID_CRC_OFFSET + FSID_CRC_SIZE,
            header.fs_size - (FSID_CRC_OFFSET + FSID_CRC_SIZE),
        ):
            computed_crc = binascii.crc32(chunk, computed_crc)

        # some vendors like their CRC's swapped, don't ask why
        return header.fsid_crc == computed_crc or header.fsid_crc == swap_int32(
            computed_crc
        )
