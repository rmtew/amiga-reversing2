"""Test-pipe native ownership observation; user work stays on normal Restore."""

import os
import threading


def snapshot():
    from amiga_reversing.disasm import c_backend
    from amiga_reversing.tools import definition_resources as resources

    with c_backend._NATIVE_IMAGE_LOCK:
        images = list(c_backend._OWNED_NATIVE_IMAGES.values())
    rows = []
    for dll in images:
        fd = dll._amiga_image_fd
        stat = os.fstat(fd) if fd is not None else None
        rows.append(
            {
                "sha256": dll._amiga_loaded_identity[1],
                "handle": dll._handle,
                "fd": fd,
                "binding": (stat.st_dev, stat.st_ino, stat.st_size) if stat else None,
            }
        )
    unique = {r["binding"]: r["binding"][2] for r in rows if r["binding"] is not None}
    frame = resources.current()
    leases = (
        [
            {
                "handle": b.dll._handle,
                "fd": b.dll._amiga_image_fd,
                "pinned": b.pin is not None,
            }
            for b in frame.tools.values()
        ]
        if frame
        else []
    )
    observed = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            if "memfd:restore-native-image" not in os.readlink("/proc/self/fd/" + name):
                continue
            stat = os.fstat(int(name))
            observed[(stat.st_dev, stat.st_ino, stat.st_size)] = stat.st_size
        except OSError:
            pass
    return {
        "images": rows,
        "unique_owned_bytes": sum(unique.values()),
        "observed_native_bytes": sum(observed.values()),
        "observed_native_images": len(observed),
        "authority": dict(frame.tool_authority)
        if frame and frame.tool_authority
        else None,
        "unique_fds": len({r["fd"] for r in rows if r["fd"] is not None}),
        "unique_handles": len({r["handle"] for r in rows}),
        "frame_leases": leases,
    }


class ColdLoads:
    def __init__(self):
        from amiga_reversing.disasm import c_backend

        if c_backend._OWNED_NATIVE_IMAGES:
            raise ValueError("cold native witness requires a fresh unadmitted process")
        import _ctypes

        self.closed_handles = []
        self.original_close = _ctypes.dlclose

        def close(handle):
            result = self.original_close(handle)
            self.closed_handles.append(handle)
            return result

        _ctypes.dlclose = close
        self.original = c_backend.CDLL
        self.entered, self.release = threading.Event(), threading.Event()
        self.lock = threading.Lock()
        self.candidates = []

        def load(path, *args, **kwargs):
            dll = self.original(path, *args, **kwargs)
            if str(path).startswith("/proc/self/fd/"):
                fd = int(str(path).rsplit("/", 1)[1])
                stat = os.fstat(fd)
                with self.lock:
                    gated = len(self.candidates) < 2
                    if gated:
                        self.candidates.append(
                            {
                                "thread": threading.get_ident(),
                                "fd": fd,
                                "handle": dll._handle,
                                "binding": (stat.st_dev, stat.st_ino, stat.st_size),
                            }
                        )
                        if len(self.candidates) == 2:
                            self.entered.set()
                if gated and not self.release.wait(30):
                    raise AssertionError("native cold gate watchdog")
            return dll

        c_backend.CDLL = load

    def wait(self):
        if not self.entered.wait(30):
            raise AssertionError("two real native constructors did not arrive")
        assert len({c["thread"] for c in self.candidates}) == 2
        assert len({c["fd"] for c in self.candidates}) == 2
        return {
            "candidates": self.candidates,
            "unique_candidate_bytes": sum(c["binding"][2] for c in self.candidates),
        }

    def finish(self):
        import _ctypes

        from amiga_reversing.disasm import c_backend

        self.release.set()
        c_backend.CDLL = self.original
        _ctypes.dlclose = self.original_close
        rows = []
        for row in self.candidates:
            try:
                stat = os.fstat(row["fd"])
                alive = (stat.st_dev, stat.st_ino, stat.st_size) == row["binding"]
            except OSError:
                alive = False
            rows.append({**row, "alive": alive})
        return {"candidates": rows, "closed_handles": self.closed_handles, **snapshot()}
