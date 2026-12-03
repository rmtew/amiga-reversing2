"""Provision a reviewed official release side by side; never fetch latest implicitly."""

import argparse
import json
import platform
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from .copperline_releases import default_cache, file_sha256, releases


def _fetch(url, path):
    with urllib.request.urlopen(url, timeout=60) as src, path.open("wb") as dest:
        shutil.copyfileobj(src, dest)


def install(version, cache, *, archive=None, sums=None):
    declaration = releases()
    if version not in declaration["releases"]:
        raise ValueError("Release has no reviewed provenance declaration")
    spec = declaration["releases"][version]
    if (platform.system(), platform.machine().lower()) not in {
        ("Linux", "x86_64"),
        ("Linux", "amd64"),
    }:
        raise ValueError("Reviewed installer artifacts require Linux x86_64")
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    destination = cache / version
    executable = destination / "squashfs-root/usr/bin/copperline"
    if destination.exists():
        if (
            not executable.is_file()
            or file_sha256(executable) != spec["executable_sha256"]
            or not (destination / spec["asset"]).is_file()
            or file_sha256(destination / spec["asset"]) != spec["asset_sha256"]
            or not (destination / f"Copperline-{version}-SHA256SUMS.txt").is_file()
            or file_sha256(destination / f"Copperline-{version}-SHA256SUMS.txt")
            != spec["sums_sha256"]
            or not (destination / "installation.json").is_file()
            or {
                k: v
                for k, v in json.loads(
                    (destination / "installation.json").read_bytes()
                ).items()
                if k != "status"
            }
            != {k: v for k, v in {"release": version, **spec}.items() if k != "status"}
        ):
            raise ValueError(
                "Existing release cache differs; preserve it for inspection"
            )
        return executable.resolve()
    with tempfile.TemporaryDirectory(prefix="copperline-stage-", dir=cache) as temp:
        stage = Path(temp)
        image = stage / spec["asset"]
        checksum_file = stage / f"Copperline-{version}-SHA256SUMS.txt"
        base = (
            f"https://github.com/CopperlineHQ/Copperline/releases/download/v{version}/"
        )
        for local, out in ((archive, image), (sums, checksum_file)):
            if local is None:
                _fetch(base + out.name, out)
            else:
                shutil.copyfile(local, out)
        if (
            image.stat().st_size != spec["asset_size"]
            or file_sha256(image) != spec["asset_sha256"]
            or file_sha256(checksum_file) != spec["sums_sha256"]
        ):
            raise ValueError(
                "Official artifact or SHA256SUMS identity differs; nothing executed"
            )
        pairs = [line.split() for line in checksum_file.read_text().splitlines()]
        matches = [h for h, name in pairs if name.lstrip("*") == image.name]
        if matches != [spec["asset_sha256"]]:
            raise ValueError(
                "Upstream checksum file does not uniquely bind this artifact"
            )
        image.chmod(0o755)
        subprocess.run(
            [str(image.resolve()), "--appimage-extract"],
            cwd=stage,
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=60,
        )
        unpacked = stage / "squashfs-root/usr/bin/copperline"
        if not unpacked.is_file() or file_sha256(unpacked) != spec["executable_sha256"]:
            raise ValueError("Extracted executable differs from the reviewed release")
        (stage / "installation.json").write_text(
            json.dumps({"release": version, **spec}, indent=2) + "\n"
        )
        stage.rename(destination)
    return executable.resolve()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--release",
        default=releases()["default_release"],
        choices=sorted(releases()["releases"]),
    )
    parser.add_argument("--cache", type=Path, default=default_cache())
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sums", type=Path)
    parser.add_argument(
        "--configure",
        action="store_true",
        help="Record the verified executable in this checkout's existing local tool registry",
    )
    args = parser.parse_args()
    binary = install(args.release, args.cache, archive=args.archive, sums=args.sums)
    if args.configure:
        from amiga_reversing.disasm.tool_graph import set_tool_artifact_path

        set_tool_artifact_path("runtime", "copperline", str(binary))
    print(binary)


if __name__ == "__main__":
    main()
