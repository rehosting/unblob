"""Hard links of external extractors, on kernels where the sandbox refuses them.

Before Linux 5.19, Landlock refuses hard links between two directories with EXDEV,
whatever the sandbox allows, and most extractors give up on the first one. There, the
library at UNBLOB_LINK_PRELOAD (see nix/link-placeholder.c) is loaded into them. For a
refused link it makes an empty file and reports both paths. The extractor may still be
writing the target at that time, so the files are filled after it has finished.
"""

import contextlib
import ctypes
import errno
import functools
import os
import stat
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

from unblob.file_utils import FileSystem
from unblob.report import ExtractionProblem, Report

# The same number on every architecture
_SYS_LANDLOCK_CREATE_RULESET = 444
_CREATE_RULESET_VERSION = 1


@functools.cache
def _links_are_refused() -> bool:
    """Landlock can allow links between directories since version 2 of its ABI."""
    if sys.platform != "linux":
        return False
    syscall = ctypes.CDLL(None).syscall
    version = syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        None,
        ctypes.c_size_t(0),
        ctypes.c_uint32(_CREATE_RULESET_VERSION),
    )
    return version == 1


class RefusedLinks:
    """The links that an extractor could not make."""

    def __init__(self, outdir: Path, log: int | None = None):
        self._outdir = outdir
        self._log = log
        self.run_args: dict = {}
        if log is not None:
            preload = [os.environ["UNBLOB_LINK_PRELOAD"], os.environ.get("LD_PRELOAD")]
            self.run_args = {
                "pass_fds": (log,),
                "env": {
                    **os.environ,
                    # before fakeroot, so that its functions are used from there
                    "LD_PRELOAD": ":".join(filter(None, preload)),
                    "UNBLOB_LINK_LOG": str(log),
                },
            }

    def _read(self) -> Iterator[tuple[int, Path, Path]]:
        if self._log is None:
            return
        os.lseek(self._log, 0, os.SEEK_SET)
        with os.fdopen(os.dup(self._log), "rb") as log:
            fields = log.read().split(b"\0")
        for inode, src, dst in zip(
            fields[::3], fields[1::3], fields[2::3], strict=False
        ):
            yield int(inode), Path(os.fsdecode(src)), Path(os.fsdecode(dst))

    def copy_targets(self, output: bytes = b"") -> list[Report]:
        """Fill the empty files, and report the links that are missing."""
        fs = FileSystem(self._outdir)

        def inside(path: Path) -> Path:
            for root in (self._outdir.absolute(), fs.root):
                if path.is_relative_to(root):
                    return path.relative_to(root)
            # FileSystem would take it as relative to the root
            return Path("..") / path.relative_to("/")

        for inode, src, dst in self._read():
            try:
                placeholder = dst.lstat()
            except OSError:
                continue
            if placeholder.st_ino == inode and stat.S_ISREG(placeholder.st_mode):
                fs.fill_hardlink(src=inside(src), dst=inside(dst))

        if self._log is None and os.strerror(errno.EXDEV).encode() in output:
            fs.record_problem(
                ExtractionProblem(
                    problem="The kernel refused hard links between directories.",
                    resolution="Skipped.",
                )
            )
        return fs.problems


@contextlib.contextmanager
def handle_refused_links(outdir: Path) -> Iterator[RefusedLinks]:
    if not os.environ.get("UNBLOB_LINK_PRELOAD") or not _links_are_refused():
        yield RefusedLinks(outdir)
        return
    log = os.memfd_create("links")
    try:
        links = RefusedLinks(outdir, log)
        try:
            yield links
        except subprocess.TimeoutExpired:
            # do not leave empty files behind
            links.copy_targets()
            raise
    finally:
        os.close(log)
