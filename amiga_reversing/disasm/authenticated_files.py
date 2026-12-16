"""Process-owned early input invalidation; never a content-authentication proof.

This guard never authenticates content. Install before a full byte digest or
canonical recovery, check afterwards, retain through use/publication. Events
and stat identity only accelerate invalidation. Existing writable mmap stores
can escape both; a successful check NEVER substitutes for current-byte hashing.
Unavailable watches require full portable authentication, never timestamps.
"""

import ctypes
import os
import stat
import struct
import sys
import threading
from pathlib import Path

from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE = LoadedSource(__file__)
# Linux UAPI <sys/inotify.h>. No polling/timestamp-only fallback.
_MODIFY, _ATTRIB, _CLOSE_WRITE = 0x2, 0x4, 0x8
_MOVED_FROM, _MOVED_TO, _CREATE, _DELETE = 0x40, 0x80, 0x100, 0x200
_DELETE_SELF, _MOVE_SELF = 0x400, 0x800
_UNMOUNT, _OVERFLOW, _IGNORED = 0x2000, 0x4000, 0x8000
_MASK = (
    _MODIFY
    | _ATTRIB
    | _CLOSE_WRITE
    | _MOVED_FROM
    | _MOVED_TO
    | _CREATE
    | _DELETE
    | _DELETE_SELF
    | _MOVE_SELF
)
_EVENT = struct.Struct("iIII")


def _identity(path):
    value = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(value.st_mode):
        raise ValueError("authenticated binding requires a regular, non-symlink file")
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
        value.st_nlink,
    )


class WatchUnavailable(ValueError):
    pass


def _supports_local_events(path):
    # Linux LP64 statfs f_type is the first native long (glibc bits/statfs.h).
    # Linux magic.h identifies local filesystems exercised/supported here.
    # Unknown/remote/unsupported ABIs retain full authentication, not a watch.
    if (
        not sys.platform.startswith("linux")
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(ctypes.c_long) != 8
    ):
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        function = libc.fstatfs
    except AttributeError:
        return False
    function.argtypes, function.restype = [ctypes.c_int, ctypes.c_void_p], ctypes.c_int
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        storage = (ctypes.c_long * 32)()
        if function(descriptor, ctypes.byref(storage)) != 0:
            return False
        return storage[0] in (0xEF53, 0x01021994, 0x794C7630)
    finally:
        os.close(descriptor)


class FileChangeGuard:
    """Continuous invalidation only; callers must authenticate bytes after installation."""

    def __init__(self, paths):
        LOADED_SOURCE.require_current()
        self.paths = {k: Path(v).absolute() for k, v in paths.items()}
        self.lock = threading.RLock()
        self.invalid = False
        self.fd = -1
        self.file_watches = set()
        self.directory_watches = {}
        if any(path.resolve() != path for path in self.paths.values()):
            raise WatchUnavailable(
                "symlink/indirect bindings require canonical authentication"
            )
        self.identities = {k: _identity(v) for k, v in self.paths.items()}
        if not all(_supports_local_events(path) for path in self.paths.values()):
            raise WatchUnavailable(
                "filesystem change events not qualified; use full authentication"
            )
        libc = ctypes.CDLL(None, use_errno=True)
        try:
            init = libc.inotify_init1
            add = libc.inotify_add_watch
        except AttributeError as exc:
            raise WatchUnavailable("kernel input change-watch unavailable") from exc
        init.argtypes, init.restype = [ctypes.c_int], ctypes.c_int
        add.argtypes, add.restype = (
            [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32],
            ctypes.c_int,
        )
        self.fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise WatchUnavailable("kernel input change-watch unavailable")
        try:
            for path in self.paths.values():
                directory = add(self.fd, os.fsencode(path.parent), _MASK)
                file = add(self.fd, os.fsencode(path), _MASK)
                if min(directory, file) < 0:
                    raise WatchUnavailable("kernel input change-watch unavailable")
                self.file_watches.add(file)
                self.directory_watches.setdefault(directory, set()).add(
                    os.fsencode(path.name)
                )
        except BaseException:
            self.close()
            raise

    def _events(self, data):
        offset = 0
        while offset < len(data):
            if len(data) - offset < _EVENT.size:
                self.invalid = True
                break
            watch, mask, _cookie, size = _EVENT.unpack_from(data, offset)
            offset += _EVENT.size
            if size > len(data) - offset:
                self.invalid = True
                break
            name = data[offset : offset + size].split(b"\0", 1)[0]
            offset += size
            if (
                watch not in self.file_watches
                and watch not in self.directory_watches
                or mask & (_OVERFLOW | _UNMOUNT | _IGNORED | _DELETE_SELF | _MOVE_SELF)
                or watch in self.file_watches
                or name in self.directory_watches.get(watch, ())
            ):
                self.invalid = True

    def check(self):
        LOADED_SOURCE.require_current()
        with self.lock:
            if self.fd < 0:
                raise ValueError(
                    "input authentication proof closed (watch lost); refresh before retry"
                )
            remaining = 1024 * 1024
            while not self.invalid:
                if remaining <= 0:
                    self.invalid = (
                        True  # Bound final-lock work; caller must reauthenticate.
                    )
                    break
                try:
                    data = os.read(self.fd, min(65536, remaining))
                except BlockingIOError:
                    break
                except OSError:
                    self.invalid = True
                    break
                if not data:
                    self.invalid = True
                    break
                remaining -= len(data)
                self._events(data)
            try:
                if any(
                    _identity(path) != self.identities[k]
                    for k, path in self.paths.items()
                ):
                    self.invalid = True
            except OSError:
                self.invalid = True
            if self.invalid:
                raise ValueError(
                    "authenticated file binding changed or watch lost; full authentication required"
                )

    def __del__(self):
        if getattr(self, "fd", -1) >= 0:
            self.close()

    def close(self):
        with self.lock:
            if self.fd >= 0:
                os.close(self.fd)
                self.fd = -1
