"""Bounded JSON reads and atomic local record writes."""
import os
import tempfile
from pathlib import Path

from .contracts import MAX_MESSAGE, decode


def load(path):
    with path.open("rb") as handle:
        return decode(handle.read(MAX_MESSAGE + 1))


def durable_write(path, data, *, sealed=False):
    fd, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            if sealed:
                os.fchmod(handle.fileno(), 0o400)
            os.fsync(handle.fileno())
        if sealed:
            # Link atomically and fail if this record already exists.
            os.link(temporary, path)
        else:
            temporary.replace(path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)
