import enum
import errno
import functools
import hashlib
import io
import math
import mmap
import os
import re
import shutil
import stat
import struct
import sys
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Literal, Protocol, overload

from dissect.cstruct import cstruct
from structlog import get_logger

from .logging import format_hex
from .report import (
    ExtendedAttributeExtractionProblem,
    ExtractionProblem,
    LinkExtractionProblem,
    PathTraversalProblem,
    Report,
    SpecialFileExtractionProblem,
)

# Copies in place of hard links take space that the image does not account for.
MAX_COPIED_LINK_SIZE = 4 * 1024**3
DEFAULT_BUFSIZE = shutil.COPY_BUFSIZE  # type: ignore
logger = get_logger()


def is_safe_path(basedir: Path, path: Path) -> bool:
    try:
        basedir.joinpath(path).resolve().relative_to(basedir.resolve())
    except ValueError:
        return False
    return True


class SeekError(ValueError):
    """Specific ValueError for File.seek."""


class File(mmap.mmap):
    access: int

    @classmethod
    def from_bytes(cls, content: bytes | bytearray):
        if not content:
            raise ValueError("Can't create File from empty bytes.")
        m = cls(-1, len(content))
        m.write(content)
        m.seek(0)
        m.access = mmap.ACCESS_WRITE
        m.madvise(mmap.MADV_SEQUENTIAL)
        return m

    @classmethod
    def from_path(cls, path: Path, access=mmap.ACCESS_READ):
        """Create File.

        Needs a valid non-empty file,
        raises ValueError on empty files.
        """
        mode = "r+b" if access == mmap.ACCESS_WRITE else "rb"
        with path.open(mode) as base_file:
            m = cls(base_file.fileno(), 0, access=access)
            m.access = access
            m.madvise(mmap.MADV_SEQUENTIAL)
            return m

    def seek(self, pos: int, whence: int = os.SEEK_SET) -> int:  # pyright: ignore[reportIncompatibleMethodOverride]
        try:
            super().seek(pos, whence)  # pyright: ignore[reportArgumentType]
        except ValueError as e:
            raise SeekError from e
        return self.tell()

    def size(self) -> int:
        return len(self)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def readable(self) -> bool:
        return self.access in (mmap.ACCESS_READ, mmap.ACCESS_COPY)

    def writable(self) -> bool:
        return self.access in (mmap.ACCESS_WRITE, mmap.ACCESS_COPY)

    if sys.version_info < (3, 13):

        def seekable(self) -> Literal[True]:
            return True  # Memory-mapped files are always seekable


class OffsetFile:
    def __init__(self, file: File, offset: int):
        self._file = file
        self._offset = offset
        self._file.seek(offset)

    def seek(self, pos: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            pos += self._offset
        self._file.seek(pos, whence)
        return self._file.tell() - self._offset

    def read(self, n=None):
        return self._file.read(n)

    def tell(self):
        return self._file.tell() - self._offset


class InvalidInputFormat(Exception):
    pass


class Endian(enum.Enum):
    LITTLE = "<"
    BIG = ">"


def iterbits(file: File) -> Iterator[int]:
    """bit-wise reading of file in little-endian mode."""
    while cur_bytes := file.read(DEFAULT_BUFSIZE):
        for b in cur_bytes:
            for i in range(7, -1, -1):
                yield (b >> i) & 1


def snull(content: bytes):
    """Strip null bytes from the end of the string."""
    return content.rstrip(b"\x00")


def round_down(size: int, alignment: int):
    """Round down size to the alignment boundary."""
    return alignment * math.floor(size / alignment)


def round_up(size: int, alignment: int):
    """Round up size to the alignment boundary."""
    return alignment * math.ceil(size / alignment)


def convert_int8(value: bytes, endian: Endian) -> int:
    """Convert 1 byte integer to a Python int."""
    try:
        return struct.unpack(f"{endian.value}B", value)[0]
    except struct.error as exc:
        raise InvalidInputFormat from exc


def convert_int16(value: bytes, endian: Endian) -> int:
    """Convert 2 byte integer to a Python int."""
    try:
        return struct.unpack(f"{endian.value}H", value)[0]
    except struct.error as exc:
        raise InvalidInputFormat from exc


def convert_int32(value: bytes, endian: Endian) -> int:
    """Convert 4 byte integer to a Python int."""
    try:
        return struct.unpack(f"{endian.value}I", value)[0]
    except struct.error as exc:
        raise InvalidInputFormat from exc


def convert_int64(value: bytes, endian: Endian) -> int:
    """Convert 8 byte integer to a Python int."""
    try:
        return struct.unpack(f"{endian.value}Q", value)[0]
    except struct.error as exc:
        raise InvalidInputFormat from exc


def decode_int(value, base: int) -> int:
    try:
        return int(value, base)
    except ValueError as exc:
        raise InvalidInputFormat from exc


def decode_multibyte_integer(data: bytes | bytearray) -> tuple[int, int]:
    """Decode multi-bytes integer into integer size and integer value.

    Multibyte integers of static length are stored in little endian byte order.

    When smaller values are more likely than bigger values (for example file sizes),
    multibyte integers are encoded in a variable-length representation:
        - Numbers in the range [0, 127] are copied as is, and take one byte of space.
        - Bigger numbers will occupy two or more bytes. All but the last byte of the multibyte
         representation have the highest (eighth) bit set.
    """
    value = 0
    for size, byte in enumerate(data):
        value |= (byte & 0x7F) << (size * 7)
        if not byte & 0x80:
            return (size + 1, value)
    raise InvalidInputFormat("Multibyte integer decoding failed.")


def iterate_patterns(
    file: File, pattern: bytes, chunk_size: int = 0x1000
) -> Iterator[int]:
    """Iterate on the file searching for pattern until all occurences has been found.

    Seek the file pointer to the next byte of where we found the pattern or
    seek back to the initial position when the iterator is exhausted.
    """
    if chunk_size < len(pattern):
        chunk_hex = format_hex(chunk_size)
        raise ValueError(
            f"Chunk size ({chunk_hex}) shouldn't be shorter than pattern's ({pattern}) length ({len(pattern)})!"
        )

    initial_position = file.tell()

    compensation = len(pattern) - 1
    try:
        while True:
            current_position = file.tell()

            # Prepend the padding from the last chunk, to make sure that we find the pattern,
            # even if it straddles the chunk boundary.
            data = file.read(chunk_size)
            if data == b"":
                # We've reached the end of the stream.
                return

            if len(data) < len(pattern):
                # The length that we read from the file is the same
                # length or less than as the pattern we're looking
                # for, and we didn't find the pattern in there.
                return

            marker = data.find(pattern)
            while marker != -1:
                found_pos = current_position + marker
                # Reset the file pointer so that calling code cannot
                # depend on the side-effect of this iterator advancing
                # it.
                file.seek(initial_position)
                yield found_pos
                # We want to seek past the found position to the next byte,
                # so we can call find_first again without extra seek
                # This might seek past the actual end of the file
                file.seek(found_pos + len(pattern))
                marker = data.find(pattern, marker + len(pattern))

            file.seek(-compensation, os.SEEK_CUR)
    finally:
        file.seek(initial_position)


class RandomReader(Protocol):
    # File implements this interface

    @overload
    def read(self) -> bytes: ...
    @overload
    def read(self, n: int, /) -> bytes: ...
    def seek(self, pos: int, /, whence: int = io.SEEK_SET) -> int: ...


def iterate_file(
    file: RandomReader,
    start_offset: int,
    size: int,
    # default buffer size in shutil for unix based systems
    buffer_size: int = DEFAULT_BUFSIZE,
) -> Iterator[bytes]:
    if buffer_size <= 0:
        raise ValueError(
            "The file needs to be read until a specific size, so buffer_size must be greater than 0"
        )

    read_bytes = 0
    file.seek(start_offset)
    file_read = file.read
    while read_bytes < size:
        remaining = size - read_bytes
        buffer_size = min(remaining, buffer_size)
        read_bytes += buffer_size
        data = file_read(buffer_size)

        if data == b"":
            # We've reached the end of the stream.
            break

        yield data


def carve(carve_path: Path, file: RandomReader, start_offset: int, size: int):
    """Extract part of a file."""
    carve_path.parent.mkdir(parents=True, exist_ok=True)

    with carve_path.open("xb") as f:
        for data in iterate_file(file, start_offset, size):
            f.write(data)


def stream_scan(scanner, file: File):
    """Scan the whole file by increment of DEFAULT_BUFSIZE using Hyperscan's streaming mode."""
    scanner.scan(file, DEFAULT_BUFSIZE)


class StructParser:
    """Wrapper for dissect.cstruct to handle different endianness parsing dynamically."""

    def __init__(self, definitions: str):
        self._definitions = definitions
        self.__cparser_le = None
        self.__cparser_be = None

    @property
    def cparser_le(self):
        if self.__cparser_le is None:
            # Default endianness is little
            self.__cparser_le = cstruct()
            self.__cparser_le.load(self._definitions)
        return self.__cparser_le

    @property
    def cparser_be(self):
        if self.__cparser_be is None:
            self.__cparser_be = cstruct(endian=">")
            self.__cparser_be.load(self._definitions)
        return self.__cparser_be

    def parse(
        self,
        struct_name: str,
        file: File | bytes,
        endian: Endian,
    ):
        cparser = self.cparser_le if endian is Endian.LITTLE else self.cparser_be
        struct_parser = getattr(cparser, struct_name)
        return struct_parser(file)


def get_endian(file: File, big_endian_magic: int) -> Endian:
    """Read a four bytes magic and derive endianness from it.

    It compares the read data with the big endian magic and then seeks back
    the amount of read bytes.
    """
    if big_endian_magic > 0xFF_FF_FF_FF:
        raise ValueError("big_endian_magic is larger than a 32 bit integer.")
    magic_bytes = file.read(4)
    file.seek(-len(magic_bytes), io.SEEK_CUR)
    magic = convert_int32(magic_bytes, Endian.BIG)
    return Endian.BIG if magic == big_endian_magic else Endian.LITTLE


def get_endian_short(file: File, big_endian_magic: int) -> Endian:
    """Read a two bytes magic and derive endianness from it.

    It compares the read data with the big endian magic and then seeks back
    the amount of read bytes.
    """
    if big_endian_magic > 0xFF_FF:
        raise ValueError("big_endian_magic is larger than a 16 bit integer.")
    magic_bytes = file.read(2)
    file.seek(-len(magic_bytes), io.SEEK_CUR)
    magic = convert_int16(magic_bytes, Endian.BIG)
    return Endian.BIG if magic == big_endian_magic else Endian.LITTLE


def get_endian_multi(file: File, big_endian_magics: list[int]) -> Endian:
    """Read a four bytes magic and derive endianness from it.

    It compares the read data with the big endian magic.  It reads
    four bytes and seeks back after that.
    """
    if any(big_endian_magic > 0xFF_FF_FF_FF for big_endian_magic in big_endian_magics):
        raise ValueError("big_endian_magic is larger than a 32 bit integer.")
    magic_bytes = file.read(4)
    file.seek(-len(magic_bytes), io.SEEK_CUR)
    magic = convert_int32(magic_bytes, Endian.BIG)
    return (
        Endian.BIG
        if any((magic == big_endian_magic) for big_endian_magic in big_endian_magics)
        else Endian.LITTLE
    )


def read_until_past(file: File, pattern: bytes):
    """Read until the bytes are not 0x00 or 0xff."""
    while True:
        next_byte = file.read(1)
        if next_byte == b"":
            # We've hit the EoF
            return file.tell()
        if next_byte not in pattern:
            return file.tell() - 1


def chop_root(path: Path):
    """Make absolute paths relative by chopping off the root."""
    if not path.is_absolute():
        return path

    relative_parts = list(path.parts[1:])
    return Path("/".join(relative_parts))


def make_lost_and_found_path(path: Path) -> Path:
    """Make a human readable, safe path."""
    dir_path = path.parent

    # . and .. would not be a valid filename, but they would lead to confusion
    filename = {".": "dot", "..": "dot-dot"}.get(path.name, path.name)
    dir_hash = hashlib.sha224(str(dir_path).encode(errors="ignore")).hexdigest()

    # adapted from https://stackoverflow.com/questions/5574042/string-slugification-in-python
    dir_slug = str(dir_path)
    dir_slug = unicodedata.normalize("NFKD", dir_slug)
    dir_slug = dir_slug.encode("ascii", "ignore").lower()
    dir_slug = re.sub(rb"[^a-z0-9]+", b"-", dir_slug).strip(b"-")
    dir_slug = re.sub(rb"[-]+", b"-", dir_slug).decode()

    return Path(f".unblob-lost+found/{dir_slug}_{dir_hash}/{filename}")


class _FSPath:
    def __init__(self, *, root: Path, path: Path) -> None:
        self.root = root
        self.relative_path = chop_root(path)
        absolute_path = root / self.relative_path
        self.is_safe = is_safe_path(root, absolute_path)

        if self.is_safe:
            self.safe_relative_path = self.relative_path
            self.absolute_path = absolute_path
        else:
            self.safe_relative_path = make_lost_and_found_path(path)
            self.absolute_path = root / self.safe_relative_path
            assert is_safe_path(root, self.absolute_path)


class _FSLink:
    def __init__(self, *, root: Path, src: Path, dst: Path) -> None:
        self.dst = _FSPath(root=root, path=dst)
        self.src = _FSPath(root=root, path=src)
        self.is_safe = self.dst.is_safe and self.src.is_safe

    def format_report(
        self, description, resolution="Skipped."
    ) -> LinkExtractionProblem:
        return LinkExtractionProblem(
            problem=description,
            resolution=resolution,
            path=str(self.dst.relative_path),
            link_path=str(self.src.relative_path),
        )


def copy_node(src: Path, dst: Path, src_stat: os.stat_result):
    """Copy a file that is not a directory, with its owner, mode and times.

    An existing regular file is overwritten in place.
    """
    mode = src_stat.st_mode
    if stat.S_ISREG(mode):
        unreadable = not os.access(src, os.R_OK)
        if unreadable:
            src.chmod(stat.S_IMODE(mode) | stat.S_IRUSR)
        try:
            shutil.copyfile(src, dst, follow_symlinks=False)
        finally:
            if unreadable:
                src.chmod(stat.S_IMODE(mode))
    elif stat.S_ISLNK(mode):
        dst.symlink_to(os.readlink(src))  # noqa: PTH115
    elif stat.S_ISFIFO(mode):
        dst.unlink(missing_ok=True)
        os.mkfifo(dst)
    else:
        # as for a link, only root gets here with a device, and nobody with a directory
        dst.unlink(missing_ok=True)
        os.mknod(dst, mode, src_stat.st_rdev)
    _copy_metadata(src, dst, src_stat)


def _copy_metadata(src: Path, dst: Path, src_stat: os.stat_result):
    if os.geteuid() == 0:
        # before the mode, as this clears setuid and setgid
        os.chown(dst, src_stat.st_uid, src_stat.st_gid, follow_symlinks=False)
    shutil.copystat(src, dst, follow_symlinks=False)
    # reading src has changed its access time
    os.utime(
        dst, ns=(src_stat.st_atime_ns, src_stat.st_mtime_ns), follow_symlinks=False
    )


def _move(src: Path, dst: Path):
    """Rename src, or copy it if the kernel refuses to rename between directories."""
    try:
        src.rename(dst)
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    else:
        return

    src_stat = src.lstat()
    if stat.S_ISDIR(src_stat.st_mode):
        # like rename, replace an empty directory
        if dst.is_dir() and not dst.is_symlink():
            dst.rmdir()
        dst.mkdir()
        for child in list(src.iterdir()):
            _move(child, dst / child.name)
        _copy_metadata(src, dst, src_stat)
        src.rmdir()
    else:
        dst.unlink(missing_ok=True)
        copy_node(src, dst, src_stat)
        src.unlink()


class FileSystem:
    """Restricts file system operations to a directory.

    Path traversal violations are collected as a list of :ExtractionProblem:-s
    and not reported immediately - violating operations looks like successful for the caller.

    All input paths are interpreted as relative to the root directory.
    Absolute paths are converted to relative paths by dropping the root /.
    There is one exception to this universal base: symlink targets,
    which are relative to the directory containing the symbolic link, because
    this is how symlinks work.
    """

    problems: list[Report]

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.problems = []
        self._copied_link_size = 0

    def record_problem(self, problem: ExtractionProblem):
        self.problems.append(problem)
        problem.log_with(logger)

    @functools.cached_property
    def has_root_permissions(self):
        return os.geteuid() == 0

    def _fs_path(self, path: Path) -> _FSPath:
        return _FSPath(root=self.root, path=path)

    def _ensure_parent_dir(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)

    def _get_extraction_path(self, path: Path, path_use_description: str) -> Path:
        fs_path = self._fs_path(path)

        if not fs_path.is_safe:
            report = PathTraversalProblem(
                path=str(fs_path.relative_path),
                extraction_path=str(fs_path.safe_relative_path),
                problem=f"Potential path traversal through {path_use_description}",
                resolution="Redirected.",
            )
            self.record_problem(report)

        return fs_path.absolute_path

    def write_bytes(self, path: Path, content: bytes):
        logger.debug("creating file", file_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "write_bytes")

        self._ensure_parent_dir(safe_path)
        safe_path.write_bytes(content)

    def write_chunks(
        self, path: Path, chunks: Iterable[bytes], *, mode: int | None = None
    ):
        """Create a file, with exactly the permission bits of mode if it is given."""
        logger.debug("creating file", file_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "write_chunks")

        self._ensure_parent_dir(safe_path)
        with safe_path.open("wb") as f:
            for chunk in chunks:
                f.write(chunk)
        if mode is not None:
            self.chmod(path, mode)

    def carve(self, path: Path, file: File, start_offset: int, size: int):
        logger.debug("carving file", path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "carve")

        self._ensure_parent_dir(safe_path)
        carve(safe_path, file, start_offset, size)

    def mkdir(self, path: Path, *, mode=0o777, parents=False, exist_ok=False):
        logger.debug("creating directory", dir_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "mkdir")

        # Directories with restrictive permission bits (e.g. 0o000) immediately
        # block creation of nested entries, so force owner rwx during extraction.
        safe_mode = mode | 0o700
        safe_path.mkdir(mode=safe_mode, parents=parents, exist_ok=exist_ok)

    def restore_directory_modes(self, modes: Mapping[Path, int]):
        """Set the final permission bits of directories, once their content exists.

        mkdir() can not do this: a directory that denies access to its owner could
        not be filled, and the umask and the kernel drop some of the bits.
        """
        # Deepest first, the parent may deny access to its children.
        for path in sorted(modes, key=lambda path: len(path.parts), reverse=True):
            self.chmod(path, modes[path])

    def mkfifo(self, path: Path, mode=0o666):
        logger.debug("creating fifo", path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "mkfifo")

        self._ensure_parent_dir(safe_path)
        os.mkfifo(safe_path, mode=mode)

    def mknod(self, path: Path, mode=0o600, device=0):
        logger.debug("creating special file", special_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "mknod")

        if self.has_root_permissions:
            self._ensure_parent_dir(safe_path)
            os.mknod(safe_path, mode=mode, device=device)
            # mknod applies the umask
            self.chmod(path, mode)
        else:
            problem = SpecialFileExtractionProblem(
                problem="Root privileges are required to create block and char devices.",
                resolution="Skipped.",
                path=str(path),
                mode=mode,
                device=device,
            )
            self.record_problem(problem)

    def _get_checked_link(self, src: Path, dst: Path) -> _FSLink | None:
        link = _FSLink(root=self.root, src=src, dst=dst)
        if link.is_safe:
            return link

        self.record_problem(link.format_report("Potential path traversal through link"))
        return None

    def _find_symlink(self, path: Path) -> Path | None:
        """Return the location of path, if there is a symlink with this name.

        The link itself is within the root, its target can be anywhere.
        """
        parent = self._fs_path(path.parent)
        location = parent.absolute_path / path.name
        return location if parent.is_safe and location.is_symlink() else None

    def create_symlink(self, src: Path | str, dst: Path):
        """Create a symlink dst with the link/content/target src.

        The target is stored as it is, even if it is absolute or it leads out of
        the root, as it is meant for the system the files were made for. All other
        operations resolve symlinks, and do not follow them out of the root.
        """
        logger.debug("creating symlink", file_path=dst, link_target=src, _verbosity=3)

        link = _FSLink(root=self.root, src=dst.parent / src, dst=dst)
        if not link.dst.is_safe:
            self.record_problem(
                link.format_report("Potential path traversal through link")
            )
            return

        output_path = link.dst.absolute_path
        self._ensure_parent_dir(output_path)
        output_path.symlink_to(src)

    def create_hardlink(self, src: Path, dst: Path):
        """Create a new hardlink dst to the existing file src."""
        logger.debug("creating hardlink", file_path=dst, link_target=src, _verbosity=3)

        if symlink := self._find_symlink(src):
            # another name for a symlink is the same as another symlink
            self.create_symlink(src=os.readlink(symlink), dst=dst)  # noqa: PTH115
            return

        safe_link = self._get_checked_link(src=src, dst=dst)

        if safe_link:
            try:
                src = safe_link.src.absolute_path
                dst = safe_link.dst.absolute_path
                self._ensure_parent_dir(dst)
                try:
                    dst.hardlink_to(src)
                except OSError as e:
                    if e.errno != errno.EXDEV:
                        raise
                    self._copy_link_target(safe_link)
            except FileNotFoundError:
                self.record_problem(
                    safe_link.format_report("Hard link target does not exist.")
                )
            except PermissionError:
                not_enough_privileges = (
                    "Not enough privileges to create hardlink to block/char device."
                )
                self.record_problem(safe_link.format_report(not_enough_privileges))

    def _copy_link_target(self, link: _FSLink) -> bool:
        """Copy the target of a hard link that the kernel refused with EXDEV.

        Before Linux 5.19 Landlock refuses every link and rename between two
        directories, whatever the sandbox allows.
        """
        src, dst = link.src.absolute_path, link.dst.absolute_path
        src_stat = src.lstat()
        if stat.S_ISREG(src_stat.st_mode):
            if self._copied_link_size + src_stat.st_size > MAX_COPIED_LINK_SIZE:
                self.record_problem(
                    link.format_report("Too much data in copies of hard links.")
                )
                return False
            self._copied_link_size += src_stat.st_size
        copy_node(src, dst, src_stat)
        return True

    def fill_hardlink(self, src: Path, dst: Path):
        """Turn the empty file dst, made in place of a hard link to src, into a copy.

        If that is not possible, dst is removed and the problem is recorded.
        """
        link = _FSLink(root=self.root, src=src, dst=dst)
        if not link.dst.is_safe:
            return
        parent = link.dst.absolute_path.parent
        parent_stat = parent.stat()
        locked = not os.access(parent, os.W_OK | os.X_OK)
        try:
            if locked:
                parent.chmod(stat.S_IMODE(parent_stat.st_mode) | stat.S_IRWXU)
            if not self._fill(link, self._find_symlink(src)):
                self.unlink(dst)
        except (FileNotFoundError, PermissionError) as e:
            self.record_problem(link.format_report(f"No copy: {e.strerror}."))
            self.unlink(dst)
        finally:
            if locked:
                parent.chmod(stat.S_IMODE(parent_stat.st_mode))
            os.utime(parent, ns=(parent_stat.st_atime_ns, parent_stat.st_mtime_ns))

    def _fill(self, link: _FSLink, symlink: Path | None) -> bool:
        dst = link.dst.absolute_path
        if symlink:
            dst.unlink()
            copy_node(symlink, dst, symlink.lstat())
            return True
        if not self._get_checked_link(link.src.relative_path, link.dst.relative_path):
            return False
        dst.chmod(0o600)
        return self._copy_link_target(link)

    def open(
        self, path, mode: Literal["wb+", "rb+", "xb+"] = "wb+"
    ) -> io.BufferedRandom:
        """Create/open binary file for random access read-writing.

        There is no intention in supporting anything other than binary files opened for random access.
        """
        logger.debug("create/open binary file for writing", file_path=path)
        safe_path = self._get_extraction_path(path, "open")

        self._ensure_parent_dir(safe_path)
        return safe_path.open(mode)

    def unlink(self, path):
        """Delete file within extraction path."""
        logger.debug("unlink file", file_path=path, _verbosity=3)
        safe_path = self._find_symlink(path) or self._get_extraction_path(
            path, "unlink"
        )

        safe_path.unlink(missing_ok=True)

    def rmdir(self, path: Path):
        """Remove an empty directory."""
        logger.debug("removing directory", dir_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "rmdir")
        try:
            safe_path.rmdir()
        except FileNotFoundError:
            self.record_problem(
                ExtractionProblem(
                    problem=f"{safe_path} not found", resolution="Skipped"
                )
            )

    def rename(self, src: Path, dst: Path):
        """Rename a file or directory."""
        logger.debug("renaming", src_path=src, dst_path=dst, _verbosity=3)
        safe_src = self._get_extraction_path(src, "rename src")
        safe_dst = self._get_extraction_path(dst, "rename dst")
        self._ensure_parent_dir(safe_dst)
        try:
            _move(safe_src, safe_dst)
        except FileNotFoundError:
            self.record_problem(
                ExtractionProblem(problem=f"{safe_dst} not found", resolution="Skipped")
            )

    def truncate(self, path: Path, size: int):
        """Truncate a file to the specified size."""
        logger.debug("Truncate file", dir_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "truncate")
        try:
            os.truncate(safe_path, size)
        except FileNotFoundError:
            self.record_problem(
                ExtractionProblem(
                    problem=f"{safe_path} not found", resolution="Skipped"
                )
            )

    def set_xattr(self, path: Path, attribute: str, data: bytes):
        """Set an extended attribute for a file."""
        logger.debug("set extented attribute", dir_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "set xattr")
        if not hasattr(os, "setxattr"):
            self.record_problem(
                ExtendedAttributeExtractionProblem(
                    problem="Extended attributes are not supported on this platform, only available on linux",
                    resolution="Skipped",
                    path=str(safe_path),
                    attribute=attribute,
                )
            )
            return
        try:
            os.setxattr(safe_path, attribute, data)
        except PermissionError:
            self.record_problem(
                ExtendedAttributeExtractionProblem(
                    problem="Extended attributes are blocked by unblob sandbox",
                    resolution="Skipped",
                    path=str(safe_path),
                    attribute=attribute,
                )
            )
        except OSError:
            self.record_problem(
                ExtendedAttributeExtractionProblem(
                    problem="This extended attribute is not supported on this filesystem",
                    resolution="Skipped",
                    path=str(safe_path),
                    attribute=attribute,
                )
            )

    def remove_xattr(self, path: Path, attribute: str):
        """Remove an extended attribute from a file."""
        logger.debug("remove extented attribute", dir_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "rm xattr")
        if not hasattr(os, "removexattr"):
            self.record_problem(
                ExtendedAttributeExtractionProblem(
                    problem="Extended attributes are not supported on this platform, only available on linux",
                    resolution="Skipped",
                    path=str(safe_path),
                    attribute=attribute,
                )
            )
            return
        try:
            os.removexattr(safe_path, attribute)
        except PermissionError:
            self.record_problem(
                ExtendedAttributeExtractionProblem(
                    problem="Extended attributes are blocked by unblob sandbox",
                    resolution="Skipped",
                    path=str(safe_path),
                    attribute=attribute,
                )
            )
        except FileNotFoundError:
            self.record_problem(
                ExtractionProblem(
                    problem=f"{safe_path} not found", resolution="Skipped"
                )
            )

    def utime(self, path: Path, times: tuple[float, float] | tuple[int, int]):
        """Set the access and modification times of a file."""
        logger.debug("time attribution", dir_path=path, _verbosity=3)
        safe_path = self._get_extraction_path(path, "utime")
        try:
            os.utime(safe_path, times)
        except FileNotFoundError:
            self.record_problem(
                ExtractionProblem(
                    problem=f"{safe_path} not found", resolution="Skipped"
                )
            )

    def chown(self, path: Path, uid: int, gid: int):
        """Set the owner of a file, or of a symlink itself.

        Only root can do this, for other users files keep their current owner.
        """
        logger.debug("change owner", path=path, uid=uid, gid=gid, _verbosity=3)
        if not self.has_root_permissions:
            return
        safe_path = self._find_symlink(path) or self._get_extraction_path(path, "chown")
        os.chown(safe_path, uid, gid, follow_symlinks=False)

    def chmod(self, path: Path, mode: int):
        """Set the right bits of a file."""
        logger.debug("change file mode bits")
        safe_path = self._get_extraction_path(path, "chmod")
        mode = stat.S_IMODE(mode)
        try:
            try:
                safe_path.chmod(mode)
            except PermissionError:
                # e.g. build sandboxes do not allow setuid and setgid
                safe_path.chmod(mode & ~(stat.S_ISUID | stat.S_ISGID))
                self.record_problem(
                    ExtractionProblem(
                        problem="Setting setuid or setgid is not permitted.",
                        resolution="Other permission bits are set.",
                        path=str(path),
                    )
                )
        except FileNotFoundError:
            self.record_problem(
                ExtractionProblem(
                    problem=f"{safe_path} not found", resolution="Skipped"
                )
            )
