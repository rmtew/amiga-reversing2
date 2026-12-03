"""Version selection and installation never accept a version string as identity."""

import hashlib
from pathlib import Path

import pytest

from amiga_reversing.tools import copperline_install as install
from amiga_reversing.tools import copperline_releases as releases


def fixture(tmp_path, monkeypatch):
    archive = tmp_path / "official.AppImage"
    archive.write_bytes(b"pinned archive")
    executable = b"pinned executable"
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(releases.file_sha256(archive) + "  official.AppImage\n")
    spec = {
        "asset": archive.name,
        "asset_size": archive.stat().st_size,
        "asset_sha256": releases.file_sha256(archive),
        "sums_sha256": releases.file_sha256(sums),
        "executable_sha256": hashlib.sha256(executable).hexdigest(),
        "protocol": 1,
        "arm_reverse_on_connect": True,
    }
    manifest = {"default_release": "1.3.0", "releases": {"1.3.0": spec}}
    monkeypatch.setattr(install, "releases", lambda: manifest)
    monkeypatch.setattr(releases, "releases", lambda: manifest)
    calls = []

    def extract(args, *, cwd, **kwargs):
        assert releases.file_sha256(args[0]) == spec["asset_sha256"]
        calls.append(args)
        out = Path(cwd) / "squashfs-root/usr/bin/copperline"
        out.parent.mkdir(parents=True)
        out.write_bytes(executable)

    monkeypatch.setattr(install.subprocess, "run", extract)
    return archive, sums, manifest, calls


def test_verified_install_and_cache_reuse(tmp_path, monkeypatch):
    archive, sums, _, calls = fixture(tmp_path, monkeypatch)
    first = install.install("1.3.0", tmp_path / "cache", archive=archive, sums=sums)
    assert install.install("1.3.0", tmp_path / "cache") == first and len(calls) == 1
    assert releases.identify(first)[0] == "1.3.0"
    assert releases.identify(archive)[0] == "1.3.0"


@pytest.mark.parametrize("damage", ["archive", "sums"])
def test_wrong_same_size_input_fails_before_execution(tmp_path, monkeypatch, damage):
    archive, sums, _, calls = fixture(tmp_path, monkeypatch)
    path = archive if damage == "archive" else sums
    path.write_bytes(b"x" * path.stat().st_size)
    with pytest.raises(ValueError, match="nothing executed"):
        install.install("1.3.0", tmp_path / "cache", archive=archive, sums=sums)
    assert not calls and not (tmp_path / "cache/1.3.0").exists()


@pytest.mark.parametrize("damage", ["executable", "archive", "receipt"])
def test_changed_cache_is_not_blessed_or_overwritten(tmp_path, monkeypatch, damage):
    archive, sums, _, calls = fixture(tmp_path, monkeypatch)
    binary = install.install("1.3.0", tmp_path / "cache", archive=archive, sums=sums)
    path = {
        "executable": binary,
        "archive": tmp_path / "cache/1.3.0" / archive.name,
        "receipt": tmp_path / "cache/1.3.0/installation.json",
    }[damage]
    if damage == "receipt":
        path.write_text("{}")
    else:
        path.write_bytes(b"x" * path.stat().st_size)
    with pytest.raises(ValueError, match="Existing release cache differs"):
        install.install("1.3.0", tmp_path / "cache")
    assert len(calls) == 1


def test_unknown_executable_keeps_strict_legacy_gate(tmp_path, monkeypatch):
    fixture(tmp_path, monkeypatch)
    other = tmp_path / "claims-1.3.0"
    other.write_bytes(b"unverified same version")
    version, spec = releases.identify(other)
    assert version == "1.0.0" and not spec["arm_reverse_on_connect"]
    with pytest.raises(ValueError, match="no reviewed"):
        install.install("arbitrary-latest", tmp_path / "cache")


def test_cross_version_checkpoint_binding_refused_before_load(tmp_path):
    from amiga_reversing.tools import copperline_checkpoint as cp
    from tests.test_copperline_checkpoint import fixture as checkpoint_fixture

    c, s, p, root, ctx, r, identify, path = checkpoint_fixture(tmp_path)
    ctx["emulator_sha256"] = (
        "e92e5d527369ae7565e8d8b16f978da7c6868f41aa4b0d8e01a9e7f4956eea3c"
    )
    cp.save(
        c,
        path,
        ctx,
        s,
        r,
        root["handoff"],
        root["reverse_boundary"],
        identify=identify,
        payload_path=Path("unused"),
    )
    expected = {
        **ctx,
        "emulator_sha256": "5020fe4c72fea47020964605622ff8cf4c423a54117ab850783968a0c03512b5",
    }
    with pytest.raises(cp.CopperlineError, match="identity, context"):
        cp.read_checkpoint(path, expected)
    assert c.calls == ["state.save"]


def test_unsupported_host_refused_before_unpacking(tmp_path, monkeypatch):
    archive, sums, _, calls = fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(install.platform, "machine", lambda: "arm64")
    with pytest.raises(ValueError, match="Linux x86_64"):
        install.install("1.3.0", tmp_path / "cache", archive=archive, sums=sums)
    assert not calls and not (tmp_path / "cache").exists()


@pytest.mark.parametrize(
    "damage",
    ["version", "protocol", "bool_protocol", "authentication", "unknown_binary"],
)
def test_exact_hash_selected_hello_rejects_mismatches(tmp_path, monkeypatch, damage):
    archive, _, _, _ = fixture(tmp_path, monkeypatch)
    hello = {"proto": 1, "emulator": "copperline 1.3.0", "authed": True}
    assert releases.qualify_hello(archive, hello)[0] == "1.3.0"
    binary = archive
    if damage == "version":
        hello["emulator"] = "copperline 1.0.0"
    elif damage == "protocol":
        hello["proto"] = 2
    elif damage == "bool_protocol":
        hello["proto"] = True
    elif damage == "authentication":
        hello["authed"] = False
    else:
        binary = tmp_path / "unreviewed"
        binary.write_bytes(b"same claimed version, wrong bytes")
    with pytest.raises(ValueError, match="Expected authenticated"):
        releases.qualify_hello(binary, hello)
