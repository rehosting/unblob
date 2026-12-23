from pathlib import Path

from unblob.handlers.filesystem.ubi import UBIFSHandler


def test_ubifs_permissions_are_kept():
    # Only root can restore the owners, and the tool does not set permissions
    # without that, so the result can not be checked here.
    command = UBIFSHandler.EXTRACTOR._make_extract_command(  # noqa: SLF001
        Path("in"), Path("out")
    )

    assert "--keep-permissions" in command
