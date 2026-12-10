"""Process-owned extracted bytes with canonical original authentication.

Fresh recovery authenticates and extracts the originals. Reuse hashes complete
original images through the same DiskSet reader, without repeating extraction.
Events supplement that byte proof and preserve dirty held-writer refusal; they
cannot authenticate existing writable mappings. Unsupported watches retain the
canonical portable recovery path. Full-media publication verification is separate.
"""

import atexit
import threading
import weakref
from collections import OrderedDict
from pathlib import Path
from types import MappingProxyType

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
from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.disasm.disk_set import DiskSet

LOADED_SOURCE = LoadedSource(__file__)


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
    """Canonical extraction, original-byte authentication and early invalidation."""

    def __init__(self, plan, paths):
        LOADED_SOURCE.require_current()
        if set(paths) != {m["id"] for m in plan.manifest["media"]}:
            raise ValueError("supply exactly the declared private media bindings")
        self.plan = plan
        self.input_revision = plan.revision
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
            if self.plan.revision != self.input_revision:
                raise ValueError("media input revision changed")
            # Consume/authenticate each image; don't re-extract unchanged members
            # or keep another persistent image copy. Both paths use this reader.
            for _media, _image in DiskSet._authenticated_media(self.plan, self.paths):
                pass
            super().check()
        except (ValueError, OSError) as error:
            self.invalid = True
            raise ValueError(
                "private disk-set media identity changed or watch lost; fresh authentication required"
            ) from error
        return self.values


_guard = threading.RLock()
_proofs = OrderedDict()
_active = weakref.WeakValueDictionary()
_slots = weakref.WeakValueDictionary()
PINNED_RETAINED_BYTES = 64*1024*1024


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
        while len(_proofs) > 8 or sum(getattr(p,"retained_capacity",0) for p in _proofs.values()) > PINNED_RETAINED_BYTES:
            evicted.append(_proofs.popitem(last=False)[1])
    return evicted


def recover(plan, paths, *, authority=None):
    """Serialize one input set only; unrelated recoveries never share I/O locks."""
    LOADED_SOURCE.require_current()
    key = (
        tuple(sorted(authority.items())) if authority is not None else None,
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
        if authority is not None:
            from amiga_reversing.disasm.sealed_media import SealedMediaProof
            proof = SealedMediaProof(plan, paths, authority)
        else:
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
