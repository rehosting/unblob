"""File extraction related functions."""

import errno
import os
from pathlib import Path

from structlog import get_logger

from .file_utils import carve
from .models import Chunk, File, PaddingChunk, UnknownChunk, ValidChunk

logger = get_logger()

# Added to what the current user could not process otherwise
FILE_PERMISSION_MASK = 0o400
DIR_PERMISSION_MASK = 0o700


def carve_chunk_to_file(carve_path: Path, file: File, chunk: Chunk):
    """Extract valid chunk to a file, which we then pass to another tool to extract it."""
    logger.debug("Carving chunk", path=carve_path)
    carve(carve_path, file, chunk.start_offset, chunk.size)


def fix_permission(path: Path):
    """Give the owner access to path, if the current user can not process it.

    The modes are part of what was extracted, so they are kept otherwise. As root
    (including fakeroot) everything is accessible, and no mode is ever changed.
    """
    if path.is_symlink():
        return

    if path.is_file():
        needed_access, mask = os.R_OK, FILE_PERMISSION_MASK
    elif path.is_dir():
        needed_access, mask = os.R_OK | os.W_OK | os.X_OK, DIR_PERMISSION_MASK
    else:
        return

    if not os.access(path, needed_access):
        path.chmod(path.stat().st_mode | mask)


def fix_symlink(path: Path, outdir: Path):
    """Restore an absolute target that the extractor moved below outdir.

    7z does this. All other targets are kept, as they are part of what was
    extracted, and they are meant for the system the files were made for.
    """
    target = os.readlink(path)  # noqa: PTH115
    prefix = f"{outdir}/"
    if f"{target}/".startswith(prefix):
        path.unlink()
        path.symlink_to("/" + target[len(prefix) :])


def fix_extracted_directory(outdir: Path):
    def _fix_extracted_directory(directory: Path):
        if not directory.exists():
            return
        for path in directory.iterdir():
            try:
                fix_permission(path)
                if path.is_symlink():
                    fix_symlink(path, outdir)
                    continue
                if path.is_dir():
                    _fix_extracted_directory(path)
            except OSError as e:
                if e.errno == errno.ENAMETOOLONG:
                    continue
                raise e from None

    fix_permission(outdir)
    _fix_extracted_directory(outdir)


def carve_unknown_chunk(
    extract_dir: Path, file: File, chunk: UnknownChunk | PaddingChunk
) -> Path:
    extension = "unknown"
    if isinstance(chunk, PaddingChunk):
        extension = "padding"

    filename = f"{chunk.start_offset}-{chunk.end_offset}.{extension}"
    carve_path = extract_dir / filename
    logger.info("Extracting unknown chunk", path=carve_path, chunk=chunk)
    carve_chunk_to_file(carve_path, file, chunk)
    return carve_path


def carve_valid_chunk(extract_dir: Path, file: File, chunk: ValidChunk) -> Path:
    filename = f"{chunk.start_offset}-{chunk.end_offset}.{chunk.handler.NAME}"
    carve_path = extract_dir / filename
    logger.info("Extracting valid chunk", path=carve_path, chunk=chunk)
    carve_chunk_to_file(carve_path, file, chunk)
    return carve_path
