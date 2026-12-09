"""Process-owned authenticated input bytes, guarded by Linux change events.

Not a persisted authority or analysis cache: a fresh process authenticates the
complete originals through DiskSet.recover. A watcher is installed *before*
that read; any write, replacement, metadata change, lost watch or queue overflow
invalidates the proof. The consumed bytes remain immutable and bound to the
full recovery's hashes/input revision; events only accelerate invalidation.
Stat checks supplement events; timestamps alone never admit reuse. Without
watch support the canonical portable full-authentication path remains active. Dirty proofs refuse publication rather than rehash under its lock.
"""
import atexit
import ctypes
import os
import stat
import struct
import threading
import weakref
from collections import OrderedDict
from pathlib import Path
from types import MappingProxyType

from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE = LoadedSource(__file__)
# Linux UAPI <sys/inotify.h>. No polling/timestamp-only fallback.
_MODIFY, _ATTRIB, _CLOSE_WRITE = 0x2, 0x4, 0x8
_MOVED_FROM, _MOVED_TO, _CREATE, _DELETE = 0x40, 0x80, 0x100, 0x200
_DELETE_SELF, _MOVE_SELF = 0x400, 0x800
_UNMOUNT, _OVERFLOW, _IGNORED = 0x2000, 0x4000, 0x8000
_MASK = _MODIFY | _ATTRIB | _CLOSE_WRITE | _MOVED_FROM | _MOVED_TO | _CREATE | _DELETE | _DELETE_SELF | _MOVE_SELF
_EVENT = struct.Struct('iIII')


def _identity(path):
    value = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(value.st_mode):
        raise ValueError('private media must be a regular, non-symlink file')
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns, value.st_mode, value.st_nlink)


class WatchUnavailable(ValueError):
    pass


class PortableProof:
    """Portable correctness path: authenticate originals on every reuse."""
    def __init__(self, plan, paths):
        self.plan, self.paths = plan, dict(paths)
        self.input_revision = plan.revision
        values, _, _ = plan.recover(paths)
        self.values = MappingProxyType(values)

    def check(self):
        LOADED_SOURCE.require_current()
        values, _, _ = self.plan.recover(self.paths)
        if self.plan.revision != self.input_revision or values != self.values:
            raise ValueError('private disk-set media identity changed')
        return self.values

    def close(self):
        pass


class MediaProof:
    """One full recovery plus continuous invalidation, owned by one process."""
    def __init__(self, plan, paths):
        LOADED_SOURCE.require_current()
        if set(paths) != {m['id'] for m in plan.manifest['media']}:
            raise ValueError('supply exactly the declared private media bindings')
        self.paths = {k: Path(v).absolute() for k, v in paths.items()}
        self.lock = threading.RLock()
        self.invalid = False
        self.fd = -1
        self.file_watches = set()
        self.directory_watches = {}
        if any(path.resolve() != path for path in self.paths.values()):
            raise WatchUnavailable('symlink/indirect bindings require canonical authentication')
        self.input_revision = plan.revision
        self.media_identities = tuple((m['id'],m['size'],m['sha256']) for m in plan.manifest['media'])
        self.identities = {k: _identity(v) for k, v in self.paths.items()}
        libc = ctypes.CDLL(None, use_errno=True)
        try:
            init = libc.inotify_init1
            add = libc.inotify_add_watch
        except AttributeError as exc:
            raise WatchUnavailable('kernel input change-watch unavailable') from exc
        init.argtypes, init.restype = [ctypes.c_int], ctypes.c_int
        add.argtypes, add.restype = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32], ctypes.c_int
        self.fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise WatchUnavailable('kernel input change-watch unavailable')
        try:
            for path in self.paths.values():
                directory = add(self.fd, os.fsencode(path.parent), _MASK)
                file = add(self.fd, os.fsencode(path), _MASK)
                if min(directory, file) < 0:
                    raise WatchUnavailable('kernel input change-watch unavailable')
                self.file_watches.add(file)
                self.directory_watches.setdefault(directory, set()).add(os.fsencode(path.name))
            # Watch all original paths before recovery; races invalidate below.
            values, _, _ = plan.recover({k: str(v) for k, v in self.paths.items()})
            self.values = MappingProxyType(values)
            self.check()
        except BaseException:
            self.close()
            raise

    def _events(self, data):
        offset = 0
        while offset < len(data):
            if len(data)-offset < _EVENT.size:
                self.invalid = True
                break
            watch, mask, _cookie, size = _EVENT.unpack_from(data, offset)
            offset += _EVENT.size
            if size > len(data)-offset:
                self.invalid = True
                break
            name = data[offset:offset+size].split(b'\0', 1)[0]
            offset += size
            if (watch not in self.file_watches and watch not in self.directory_watches
                    or mask & (_OVERFLOW | _UNMOUNT | _IGNORED | _DELETE_SELF | _MOVE_SELF)
                    or watch in self.file_watches
                    or name in self.directory_watches.get(watch, ())):
                self.invalid = True

    def check(self):
        LOADED_SOURCE.require_current()
        with self.lock:
            if self.fd < 0:
                raise ValueError('input authentication proof closed (watch lost); refresh before retry')
            while not self.invalid:
                try:
                    data = os.read(self.fd, 65536)
                except BlockingIOError:
                    break
                except OSError:
                    self.invalid = True
                    break
                if not data:
                    self.invalid = True
                    break
                self._events(data)
            try:
                if any(_identity(path) != self.identities[k] for k, path in self.paths.items()):
                    self.invalid = True
            except OSError:
                self.invalid = True
            if self.invalid:
                raise ValueError('private disk-set media identity changed or watch lost; fresh authentication required')
            return self.values

    def __del__(self):
        if getattr(self, 'fd', -1) >= 0:
            self.close()

    def close(self):
        with self.lock:
            if self.fd >= 0:
                os.close(self.fd)
                self.fd = -1


_guard = threading.RLock()
_proofs = OrderedDict()
_active = weakref.WeakValueDictionary()
_slots = weakref.WeakValueDictionary()


class _RecoverySlot:
    def __init__(self):
        self.lock = threading.RLock()


def _remember(key, proof):
    # Bookkeeping only. Dropping the last reference (and fd cleanup) happens
    # outside the registry lock. Retained save callbacks own their proof too.
    evicted = []
    with _guard:
        _active[key] = proof
        _proofs[key] = proof
        _proofs.move_to_end(key)
        while len(_proofs) > 8:
            evicted.append(_proofs.popitem(last=False)[1])
    return evicted


def recover(plan, paths):
    """Serialize one input set only; unrelated recoveries never share I/O locks."""
    LOADED_SOURCE.require_current()
    key = (str(plan.root.resolve()), plan.revision, tuple(sorted((k, str(Path(v).absolute())) for k, v in paths.items())))
    with _guard:
        slot = _slots.get(key)
        if slot is None:
            slot = _RecoverySlot()
            _slots[key] = slot
    with slot.lock:
        with _guard:
            proof = _active.get(key)
        if proof is not None:
            try:
                proof.check()
            except ValueError:
                # A dirty proof remains dirty for a held writer. Removing its
                # registry entry must not close a separately retained object.
                with _guard:
                    if _active.get(key) is proof:
                        _active.pop(key, None)
                    if _proofs.get(key) is proof:
                        _proofs.pop(key, None)
            else:
                _remember(key, proof)
                return proof
        try:
            proof = MediaProof(plan, paths)
        except WatchUnavailable:
            proof = PortableProof(plan, paths)
        _remember(key, proof)
        return proof


@atexit.register
def close():
    with _guard:
        retained = list(_active.values())
        _active.clear()
        _proofs.clear()
    for proof in retained:
        proof.close()
