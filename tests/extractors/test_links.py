import ctypes
import os
import sys
from pathlib import Path

import pytest

from unblob.extractors import Command, links
from unblob.models import ExtractError
from unblob.report import ExtractionProblem, LinkExtractionProblem

needs_preload = pytest.mark.skipif(
    "UNBLOB_LINK_PRELOAD" not in os.environ,
    reason="needs UNBLOB_LINK_PRELOAD, set by the Nix package",
)

# Without the REFER right in the ruleset, every kernel refuses links between
# directories, as Linux does before 5.19.
RESTRICT = """
import ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
def syscall(*args):
    result = libc.syscall(*args)
    assert result >= 0, os.strerror(ctypes.get_errno())
    return result
attr = ctypes.create_string_buffer(struct.pack("Q", 1))  # only EXECUTE is handled
ruleset = syscall(444, attr, ctypes.c_size_t(8), 0)
libc.prctl(38, 1, 0, 0, 0)
syscall(446, ruleset, 0)
"""


@pytest.fixture
def refused_links(monkeypatch):
    if sys.platform != "linux":
        pytest.skip("Landlock is only available on Linux")
    if ctypes.CDLL(None).syscall(444, None, ctypes.c_size_t(0), 1) < 1:
        pytest.skip("Landlock is not available")
    monkeypatch.setattr(links, "_links_are_refused", lambda: True)


def run(outdir: Path, code: str) -> list:
    """Run code as an extractor whose links between directories are refused."""
    (outdir / "a").mkdir(parents=True)
    (outdir / "b").mkdir()
    # no str.format() in code, the arguments of Command are templates
    script = outdir.parent / "extractor.py"
    script.write_text(RESTRICT + code)
    result = Command(sys.executable, str(script), "{outdir}").extract(
        Path("unused"), outdir
    )
    assert result
    return result.reports


@needs_preload
@pytest.mark.usefixtures("refused_links")
def test_target_is_copied_after_the_extractor_finished(tmp_path):
    outdir = tmp_path / "out"
    reports = run(
        outdir,
        f"""
os.chdir({str(outdir)!r})
f = open("a/file", "w")
f.write("early ")
f.flush()
os.link("a/file", "b/link")
os.link("b/link", "a/chained")
assert os.path.exists("b/link")
f.write("late")
f.close()
os.chmod("a/file", 0o751)
os.utime("a/file", (1, 2))
os.utime("b", (3, 4))
os.chmod("b", 0o555)
""",
    )

    assert reports == []
    for name in ("a/file", "b/link", "a/chained"):
        path = outdir / name
        assert path.read_text() == "early late"
        assert path.stat().st_mode == (outdir / "a/file").stat().st_mode
        assert path.stat().st_mtime == 2
    assert (outdir / "b").stat().st_mode & 0o777 == 0o555
    assert (outdir / "b").stat().st_mtime == 4
    (outdir / "b").chmod(0o755)


@needs_preload
@pytest.mark.usefixtures("refused_links")
def test_target_is_a_symlink(tmp_path):
    outdir = tmp_path / "out"
    reports = run(
        outdir,
        f"""
os.symlink("/etc/passwd", {str(outdir / "a/link")!r})
os.link({str(outdir / "a/link")!r}, {str(outdir / "b/link")!r}, follow_symlinks=False)
""",
    )

    assert reports == []
    assert (outdir / "b/link").readlink() == Path("/etc/passwd")


@needs_preload
@pytest.mark.parametrize("through", ["path", "dots", "symlink"])
@pytest.mark.usefixtures("refused_links")
def test_target_outside_is_refused(tmp_path, through):
    outdir = tmp_path / "out"
    secret = tmp_path / "outside" / "secret"
    secret.parent.mkdir()
    secret.write_text("secret")
    target = {
        "path": secret,
        "dots": outdir / "a/../../outside/secret",
        "symlink": outdir / "escape/secret",
    }[through]
    reports = run(
        outdir,
        f"""
os.symlink({str(secret.parent)!r}, {str(outdir / "escape")!r})
os.link({str(target)!r}, {str(outdir / "b/link")!r})
""",
    )

    assert not os.path.lexists(outdir / "b/link")
    [report] = reports
    assert isinstance(report, LinkExtractionProblem)
    assert "path traversal" in report.problem


@needs_preload
@pytest.mark.usefixtures("refused_links")
def test_file_made_later_is_kept(tmp_path):
    outdir = tmp_path / "out"
    reports = run(
        outdir,
        f"""
os.chdir({str(outdir)!r})
open("a/file", "w").write("target")
os.link("a/file", "b/link")
open("b/new", "w").write("other")
os.rename("b/new", "b/link")
""",
    )

    assert reports == []
    assert (outdir / "b/link").read_text() == "other"


@pytest.mark.usefixtures("refused_links")
def test_lost_link_is_reported_without_the_library(tmp_path, monkeypatch):
    monkeypatch.delenv("UNBLOB_LINK_PRELOAD", raising=False)
    outdir = tmp_path / "out"
    reports = run(
        outdir,
        f"""
os.chdir({str(outdir)!r})
open("a/file", "w").write("target")
try:
    os.link("a/file", "b/link")
except OSError as e:
    print("Warn:", e)
""",
    )

    [report] = reports
    assert isinstance(report, ExtractionProblem)
    assert "hard links" in report.problem


@needs_preload
@pytest.mark.usefixtures("refused_links")
def test_copies_are_complete_after_a_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr("unblob.extractors.command.COMMAND_TIMEOUT", 2)
    outdir = tmp_path / "out"
    with pytest.raises(ExtractError):
        run(
            outdir,
            f"""
import time
os.chdir({str(outdir)!r})
open("a/file", "w").write("target")
os.link("a/file", "b/link")
time.sleep(60)
""",
        )

    assert (outdir / "b/link").read_text() == "target"
