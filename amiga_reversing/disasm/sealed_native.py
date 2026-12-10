"""Explicit revision-bound authority for an actual sealed execution image.

Original paths remain the default authority. These capabilities are derived
process ownership; portable projects store only the exact image identity.
"""

import hashlib
import os
import contextlib
from pathlib import Path

from .behaviour_validation import LoadedSource
from .sealed_media import SealedImage

LOADED_SOURCE = LoadedSource(__file__)
MAX_IMAGE_BYTES = 128 * 1024 * 1024


class _ExecutableImage(SealedImage):
    purpose = 'assembly_tool'  # Ownership accounting, never an authority grant.


@contextlib.contextmanager
def captured_executable(path, *, require_immutable=True):
    """Execute the authenticated captured image, not a mutable path alias.

    The shared sealed-byte owner supplies lifetime/immutability only. The
    executable identity and the assembly inputs are recorded by the caller;
    this does not grant media authority or change the project's source mode.
    """
    implementation=LOADED_SOURCE.require_current()
    raw = Path(path).read_bytes()
    if not 0 < len(raw) <= MAX_IMAGE_BYTES:
        raise ValueError('assembly executable exceeds capture bounds')
    identity = {'sha256':hashlib.sha256(raw).hexdigest(), 'size':len(raw),
                'authority':'captured_executable_v1','capture_implementation_sha256':implementation}
    try:
        image = _ExecutableImage(raw, size=len(raw), sha256=identity['sha256'])
    except ValueError as error:
        if require_immutable or not str(error).startswith('kernel-sealed media unavailable'):
            raise
        # Preserve the established mutable-tool full-builder fallback. Its
        # pre/post checks are not proof of immutable execution, so this result
        # cannot be admitted as reusable component evidence.
        identity['authority']='mutable_path_checked_v1'
        def check_path():
            LOADED_SOURCE.require_current()
            if Path(path).read_bytes()!=raw:
                raise ValueError('mutable assembly executable changed during verification')
        check_path()
        try:yield str(Path(path).resolve()), (), identity, check_path
        finally:check_path()
        return
    def check():
        LOADED_SOURCE.require_current()
        image.check()
    try:
        yield '/proc/self/fd/'+str(image.fd), (image.fd,), identity, check
        check()
    finally:
        image.close()


def validate_descriptor(value):
    if (
        not isinstance(value, dict)
        or set(value) != {"kind", "sha256", "size"}
        or value["kind"] != "sealed_native_v1"
        or type(value["size"]) is not int
        or not 0 < value["size"] <= MAX_IMAGE_BYTES
        or not isinstance(value["sha256"], str)
        or len(value["sha256"]) != 64
        or any(c not in "0123456789abcdef" for c in value["sha256"])
    ):
        raise ValueError("invalid sealed native authority")


class SealedNative:
    def __init__(self, dll, descriptor):
        validate_descriptor(descriptor)
        self.dll, self.descriptor = dll, dict(descriptor)
        self.fd = getattr(dll, "_amiga_image_fd", None)
        if not getattr(dll, "_amiga_immutable_image", False) or self.fd is None:
            raise ValueError(
                "sealed native authority unavailable; keep mutable authority"
            )
        stat = os.fstat(self.fd)
        self.binding = (stat.st_dev, stat.st_ino, stat.st_size)
        self.check()
        digest = hashlib.sha256()
        for at in range(0, descriptor["size"], 1024 * 1024):
            digest.update(
                os.pread(self.fd, min(1024 * 1024, descriptor["size"] - at), at)
            )
        if digest.hexdigest() != descriptor["sha256"]:
            raise ValueError("executed sealed native image identity differs")
        self.check()

    def check(self):
        LOADED_SOURCE.require_current()
        from .c_backend import _validate_native_binding

        identity = _validate_native_binding(self.dll)
        if (
            identity["sha256"] != self.descriptor["sha256"]
            or self.dll._amiga_image_fd != self.fd
        ):
            raise ValueError("sealed native authority changed")
        try:
            import fcntl

            stat = os.fstat(self.fd)
            seals = fcntl.fcntl(self.fd, getattr(fcntl, "F_GET_SEALS", 1034))
        except (ImportError, OSError) as error:
            raise ValueError("sealed native binding unavailable") from error
        if (
            (stat.st_dev, stat.st_ino, stat.st_size) != self.binding
            or stat.st_size != self.descriptor["size"]
            or seals & 15 != 15
        ):
            raise ValueError("executed native image binding or immutability changed")
        return identity


def admit(dll, descriptor):
    validate_descriptor(descriptor)
    existing = getattr(dll, "_amiga_sealed_authority", None)
    if existing is not None:
        if existing.descriptor != descriptor:
            raise ValueError("sealed native identity differs from revision")
        existing.check()
        return existing
    proof = SealedNative(dll, descriptor)
    dll._amiga_sealed_authority = proof
    return proof
