"""Read and write the files that a server program depends on."""

import errno
import fcntl
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

__all__ = [
    "LEAST_ROOM",
    "sync",
    "FileRefused",
    "check_apart",
    "check_new",
    "check_place",
    "check_private",
    "not_apart",
    "read_dated",
    "read_private",
    "read_public",
    "write_private",
    "write_public",
]

# With less room than this on its disk, a program does no work.
LEAST_ROOM = 2**26
_LIMIT = 2**20
_OTHERS = stat.S_IRWXG | stat.S_IRWXO
_OTHERS_WRITE = stat.S_IWGRP | stat.S_IWOTH
# What macOS says if a disk, for example one in the network, does not know its own way.
_UNKNOWN_WAY = (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY)


class FileRefused(Exception):
    """The file is missing, unsafe or too large. The text names no content."""


def _check_directory(path, *, sticky=True):
    """Whoever can write the directory can exchange the file.

    In a ``sticky`` one, such as /tmp, only the owner of a file can. But anyone can
    make a file there that does not exist yet.
    """
    try:
        mode = path.parent.stat().st_mode
    except OSError as error:
        raise FileRefused(f"{path}: {error.strerror}") from None
    if mode & _OTHERS_WRITE and not (sticky and mode & stat.S_ISVTX):
        raise FileRefused(f"{path.parent}: other users can write this directory")


@contextmanager
def _opened(path, forbidden, *, own):
    path = Path(path)
    _check_directory(path, sticky=own)
    try:
        # Without O_NONBLOCK, opening a pipe would wait for a writer.
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise FileRefused(f"{path}: {error.strerror}") from None
    try:
        found = os.fstat(handle)
        if not stat.S_ISREG(found.st_mode):
            raise FileRefused(f"{path}: not a plain file")
        if found.st_mode & forbidden:
            raise FileRefused(f"{path}: other users have access to this file")
        if own and found.st_uid != os.geteuid():
            raise FileRefused(f"{path}: this file belongs to another user")
        yield handle
    finally:
        os.close(handle)


def _read(path, limit, forbidden, *, own):
    with _opened(path, forbidden, own=own) as handle:
        with open(handle, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise FileRefused(f"{path}: too large")
    return raw


def read_dated(path, *, limit=_LIMIT):
    """Return the content of a file that nobody else can write, and when it was written,
    in nanoseconds since 1970."""
    with _opened(path, _OTHERS_WRITE, own=False) as handle:
        before = os.fstat(handle)
        with open(handle, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(handle)
    if len(raw) > limit:
        raise FileRefused(f"{path}: too large")
    if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
        raise FileRefused(f"{path}: somebody is writing it")
    return raw, after.st_mtime_ns


def check_new(*paths):
    """Refuse, before anything is done, a place where no new file can be written."""
    for path in map(Path, paths):
        _check_directory(path)
        if os.path.lexists(path):
            raise FileRefused(f"{path}: this file exists already")
    if len({Path(path).parent.resolve() / Path(path).name for path in paths}) < len(
        paths
    ):
        raise FileRefused(f"{paths[0]}: this has to be two files")


def check_place(directory, *, secret=True):
    """Refuse a directory that is not there, or that another user can open. If what is in
    there is not ``secret``, others can open it, but not write there."""
    path = Path(directory)
    if not secret:
        if not path.is_dir():
            raise FileRefused(f"{path}: there is no such directory")
        _check_directory(path / "any", sticky=False)
        return
    try:
        found = path.lstat()
    except OSError as error:
        raise FileRefused(f"{path}: {error.strerror}") from None
    if not stat.S_ISDIR(found.st_mode):
        raise FileRefused(f"{path}: this is no directory")
    if found.st_uid != os.geteuid():
        raise FileRefused(f"{path}: this directory belongs to another user")
    if found.st_mode & _OTHERS:
        raise FileRefused(
            f"{path}: other users have access to this directory. Give it the mode 700"
        )


def not_apart(place, other):
    return (
        f"{place} has other files of the zone in it, or is among them. See {other}, and "
        "make a directory for this alone"
    )


def check_apart(place, *others):
    """Refuse a ``place`` for everybody that is one of the directories ``others``, inside
    of one or around it."""
    place = Path(place).resolve()
    for other in others:
        other = Path(other).resolve()
        for inside, around in ((place, other), (other, place)):
            for each in (inside, *inside.parents):
                # Two names can lead to one directory.
                if each.exists() and around.exists() and each.samefile(around):
                    raise FileRefused(not_apart(place, other))


def check_private(path):
    """Refuse a file that another user could open, or could have made."""
    with _opened(path, _OTHERS, own=True):
        pass


def read_private(path, *, limit=_LIMIT):
    """Return the content of a file that only this user can open."""
    return _read(path, limit, _OTHERS, own=True)


def read_public(path, *, limit=_LIMIT):
    """Return the content of a file that only its owner can change.

    The owner is another user as a rule: programs read what the operator wrote.
    """
    return _read(path, limit, _OTHERS_WRITE, own=False)


def sync(handle):
    """Wait until the disk has it. On macOS, fsync alone does not do that."""
    if hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(handle, fcntl.F_FULLFSYNC)
            return
        except OSError as error:
            if error.errno not in _UNKNOWN_WAY:
                raise
    os.fsync(handle)


def _write(path, content, mode, replace):
    path = Path(path)
    _check_directory(path)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".new-")
    try:
        with open(handle, "wb") as stream:
            os.fchmod(handle, mode)
            stream.write(content)
            stream.flush()
            sync(handle)
        if replace:
            os.replace(name, path)
        else:
            # Unlike a rename, a link never replaces a file that exists.
            os.link(name, path)
            os.unlink(name)
    except BaseException as error:
        os.unlink(name)
        if isinstance(error, FileExistsError):
            raise FileRefused(f"{path}: this file exists already") from None
        raise
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        sync(directory)
    finally:
        os.close(directory)


def write_private(path, content, *, replace=False):
    """Write a file that only this user can open. It is complete or not there."""
    _write(path, content, 0o600, replace)


def write_public(path, content, *, replace=False):
    """Write a file that every user can read. It is complete or not there."""
    _write(path, content, 0o644, replace)
