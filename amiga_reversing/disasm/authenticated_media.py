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
import threading
import weakref
from collections import OrderedDict
from pathlib import Path
from types import MappingProxyType

from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE = LoadedSource(__file__)
from amiga_reversing.disasm.authenticated_files import (
    _MODIFY as _MODIFY,
)
from amiga_reversing.disasm.authenticated_files import (
    _OVERFLOW as _OVERFLOW,
)
from amiga_reversing.disasm.authenticated_files import (
    FileChangeGuard,
    WatchUnavailable,
)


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
            raise ValueError("private disk-set media identity changed")
        return self.values

    def close(self):
        pass


class MediaProof(FileChangeGuard):
    """Full canonical recovery plus continuous invalidation of owned bytes."""

    def __init__(self, plan, paths):
        LOADED_SOURCE.require_current()
        if set(paths) != {m["id"] for m in plan.manifest["media"]}:
            raise ValueError("supply exactly the declared private media bindings")
        self.input_revision = plan.revision
        self.media_identities = tuple(
            (m["id"], m["size"], m["sha256"]) for m in plan.manifest["media"]
        )
        super().__init__(paths)
        try:
            values, _, _ = plan.recover({k: str(v) for k, v in self.paths.items()})
            self.values = MappingProxyType(values)
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        LOADED_SOURCE.require_current()
        try:
            super().check()
        except (ValueError, OSError) as error:
            raise ValueError(
                "private disk-set media identity changed or watch lost; fresh authentication required"
            ) from error
        return self.values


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
    key = (
        str(plan.root.resolve()),
        plan.revision,
        getattr(plan, "authentication_identity", plan.revision),
        tuple(sorted((k, str(Path(v).absolute())) for k, v in paths.items())),
    )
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
