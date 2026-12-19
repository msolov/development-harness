"""Trusted operating-system paths, independent of the operator's PATH."""
import os
from pathlib import Path


def system_path(*parts):
    return str(Path(os.sep, *parts))


SYSTEM_PATH = os.pathsep.join((system_path("usr", "bin"), system_path("bin")))
GIT = system_path("usr", "bin", "git")
SANDBOX_EXEC = system_path("usr", "bin", "sandbox-exec")
CAT = system_path("bin", "cat")
MKDIR = system_path("bin", "mkdir")
NC = system_path("usr", "bin", "nc")
