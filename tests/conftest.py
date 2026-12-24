import errno
import os
from pathlib import Path

import pytest

from unblob.models import Task, TaskResult
from unblob.testing import (  # noqa: F401 (module imported but unused)
    configure_logging,
    extraction_config,
)


def pytest_addoption(parser):
    parser.addoption(
        "--with-e2e", action="store_true", default=False, help="run end-to-end tests"
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--with-e2e"):
        return
    skip_e2e = pytest.mark.skip(reason="need --e2e option to run")
    for item in items:
        if item.get_closest_marker("e2e"):
            item.add_marker(skip_e2e)


@pytest.fixture
def task_result():
    task = Task(path=Path("/nonexistent"), depth=0, blob_id="")
    return TaskResult(task=task)


@pytest.fixture
def setuid_allowed(tmp_path_factory):
    """Skip the test where setuid is not permitted, e.g. in the sandbox of Nix."""
    path = tmp_path_factory.mktemp("setuid") / "file"
    path.touch()
    try:
        path.chmod(0o4755)
    except OSError as e:
        if e.errno != errno.EPERM:
            raise
        pytest.skip("setuid is not permitted here")


@pytest.fixture
def refuse_links(monkeypatch):
    """Refuse links and renames between directories, as Landlock does before Linux 5.19."""
    rename = os.rename

    def refuse(function):
        def wrapper(src, dst, **kwargs):
            if (
                os.path.lexists(src)
                and (function is rename or not os.path.lexists(dst))
                and Path(src).parent != Path(dst).parent
            ):
                raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), src, None, dst)
            return function(src, dst, **kwargs)

        return wrapper

    monkeypatch.setattr(os, "link", refuse(os.link))
    monkeypatch.setattr(os, "rename", refuse(rename))
