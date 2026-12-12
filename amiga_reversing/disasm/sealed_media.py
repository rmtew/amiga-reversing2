"""Explicit revision-pinned media, never mutable-path currency or tool proof.

Only metadata enters the checkpoint. Kernel-sealed images and decoded values
are disposable process ownership. Restart must authenticate the originals again.
"""

import hashlib
import os
from types import MappingProxyType

from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.disasm.disk_set import DiskSet

LOADED_SOURCE = LoadedSource(__file__)
from amiga_reversing.tools.definition_resources import retained_size

MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_IMAGES = 16


class SealedImage:
    def __init__(self, raw, *, size, sha256):
        self.fd = None
        self.size, self.sha256 = size, sha256
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != sha256:
            raise ValueError("original media bytes disagree with pin")
        try:
            import fcntl

            self._fcntl = fcntl
            self._required = 0x0001 | 0x0002 | 0x0004 | 0x0008
            fd = os.memfd_create(
                "restore-original-media", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
            )
            self.fd = fd
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(raw)
            fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), self._required)
            stat = os.fstat(fd)
            self.binding = (stat.st_dev, stat.st_ino, stat.st_size)
            # Independently authenticate the sealed object that will be used.
            digest = hashlib.sha256()
            for at in range(0, size, 1024 * 1024):
                digest.update(os.pread(fd, min(size - at, 1024 * 1024), at))
            if digest.hexdigest() != sha256:
                raise ValueError("sealed media authentication failed")
            self.check()
        except (AttributeError, ImportError, OSError) as error:
            self.close()
            raise ValueError(
                "kernel-sealed media unavailable; keep mutable authority"
            ) from error
        except BaseException:
            self.close()
            raise

    def check(self):
        if self.fd is None:
            raise ValueError("sealed media lease closed")
        try:
            stat = os.fstat(self.fd)
            actual = (stat.st_dev, stat.st_ino, stat.st_size)
            seals = self._fcntl.fcntl(
                self.fd, getattr(self._fcntl, "F_GET_SEALS", 1034)
            )
        except OSError as error:
            raise ValueError("sealed media binding lost") from error
        if actual != self.binding or seals & self._required != self._required:
            raise ValueError("sealed media binding or immutability changed")

    def read_bytes(self):
        self.check()
        raw = os.pread(self.fd, self.size, 0)
        if len(raw) != self.size:
            raise ValueError("short sealed media read")
        self.check()
        return raw

    def close(self):
        fd, self.fd = self.fd, None
        if fd is not None:
            try:
                stat = os.fstat(fd)
                binding = getattr(self, "binding", None)
                if (
                    binding is None
                    or (stat.st_dev, stat.st_ino, stat.st_size) == binding
                ):
                    os.close(fd)
            except OSError:
                pass

    def __del__(self):
        self.close()


class SealedMediaProof:
    def __init__(self, plan, paths, authority):
        self.plan, self.authority = plan, MappingProxyType(dict(authority))
        self.input_identity = getattr(plan, "authentication_identity", None)
        if (
            authority.get("kind") != "sealed_media_v1"
            or authority.get("input_revision") != plan.revision
            or authority.get("input_binding_sha256") != self.input_identity
        ):
            raise ValueError(
                "sealed media authority does not bind exact input definitions"
            )
        self.input_revision = plan.revision
        self.images = {}
        self.closed = False
        media = list(plan.manifest["media"])
        if len(media) > MAX_IMAGES:
            raise ValueError("sealed media descriptor limit exceeded")
        expected = sum(m["size"] for m in media)
        if expected > MAX_SNAPSHOT_BYTES:
            raise ValueError("sealed original images exceed explicit pin capacity")
        try:
            for media, raw in DiskSet._authenticated_media(plan, paths):
                self.images[media["id"]] = SealedImage(
                    raw, size=media["size"], sha256=media["sha256"]
                )
            self.paths = dict(self.images)
            # Canonical recovery consumes the sealed originals, not a separately
            # extracted mutable-path cache. Its member/hash checks remain intact.
            values, _, _ = plan.recover(self.paths)
            self.values = MappingProxyType(values)
            import sys

            metadata = {
                k: {n: v for n, v in image.__dict__.items() if n != "_fcntl"}
                for k, image in self.images.items()
            }
            self.retained_capacity = (
                expected
                + retained_size(values)
                + sys.getsizeof(self.values)
                + retained_size(dict(self.authority))
                + retained_size(metadata)
                + sum(sys.getsizeof(image) for image in self.images.values())
            )
            if self.retained_capacity > MAX_SNAPSHOT_BYTES:
                raise ValueError(
                    "sealed images and decoded ownership exceed pin capacity"
                )
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        LOADED_SOURCE.require_current()
        self.plan._require_input_definitions()
        if getattr(self.plan, "authentication_identity", None) != self.input_identity:
            raise ValueError("sealed input definition binding changed")
        if self.closed or self.plan.revision != self.input_revision:
            raise ValueError("sealed media input revision or lease changed")
        for image in self.images.values():
            image.check()
        return self.values

    def close(self):
        self.closed = True
        for image in getattr(self, "images", {}).values():
            image.close()

    def __del__(self):
        self.close()
