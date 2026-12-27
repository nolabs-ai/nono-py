"""The macOS build must ship a runnable supervisor inside the package."""

import subprocess
import sys
from pathlib import Path

import pytest

import nono_py


@pytest.mark.skipif(sys.platform != "darwin", reason="the supervisor is macOS-only")
def test_supervisor_ships_inside_the_package():
    binary = Path(nono_py.__file__).parent / "_bin" / "nono-py-supervisor"
    result = subprocess.run(  # noqa: S603
        [binary, "--version"], capture_output=True, text=True, check=False
    )
    assert (result.returncode, result.stdout) == (0, "nono-py-supervisor 1\n")
