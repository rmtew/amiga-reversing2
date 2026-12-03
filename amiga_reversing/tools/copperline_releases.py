"""Exact known runtime fingerprints; unknown builds retain the legacy 1.0 gate."""

import hashlib
import json
from pathlib import Path

MANIFEST = Path(__file__).resolve().parents[2] / "runtime/copperline/releases.json"


def releases():
    return json.loads(MANIFEST.read_bytes())


def file_sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def identify(binary):
    """Only an actual byte-bearing known executable selects a newer handshake."""
    if binary is None:
        return "1.0.0", {"protocol": 1, "arm_reverse_on_connect": False}
    path = Path(binary)
    if path.is_file():
        digest = file_sha256(path)
        for version, spec in releases()["releases"].items():
            if digest in {spec["executable_sha256"], spec["asset_sha256"]}:
                return version, spec
    return "1.0.0", {"protocol": 1, "arm_reverse_on_connect": False}


def default_cache():
    return MANIFEST.parents[1].parent / ".runtime-state/toolchains/copperline"


def installed_default():
    version = releases()["default_release"]
    path = default_cache() / version / "squashfs-root/usr/bin/copperline"
    if (
        path.is_file()
        and file_sha256(path) == releases()["releases"][version]["executable_sha256"]
    ):
        return path
    return None


def qualify_hello(binary, hello):
    version, spec = identify(binary)
    if (
        not isinstance(hello, dict)
        or type(hello.get("proto")) is not int
        or hello["proto"] != spec["protocol"]
        or hello.get("emulator") != f"copperline {version}"
        or hello.get("authed") is not True
    ):
        raise ValueError(
            f"Expected authenticated Copperline {version} protocol {spec['protocol']}"
        )
    return version, spec
