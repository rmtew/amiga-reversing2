"""Deterministic controls at the actual final check and HEAD replacement."""

import os
import threading
from pathlib import Path

from amiga_reversing.tools import definition_resources as resources


class PublicationControl:
    def __init__(self, directory, stage, portable=False):
        if stage not in ("before_check", "at_replace"):
            raise ValueError("unknown publication test stage")
        self.entered, self.release = threading.Event(), threading.Event()
        self.checks = 0
        self.frame = None
        self.original_factory = resources._make_tool_guard
        if portable:

            def unavailable(dll):
                from amiga_reversing.disasm.authenticated_files import WatchUnavailable

                raise WatchUnavailable("forced portable test path")

            resources._make_tool_guard = unavailable
        self.original_root = os.environ.get("AMIGA_C_BACKEND_DLL_ROOT")
        self.original_check, self.original_replace = (
            resources.before_publish,
            os.replace,
        )
        self.head = Path(directory) / ".restore-current" / "HEAD"

        def stop():
            self.entered.set()
            if not self.release.wait(30):
                raise AssertionError("publication test gate watchdog")

        def checked():
            self.frame = resources.current()
            if stage == "before_check":
                stop()
            self.original_check()
            self.checks += 1

        def replaced(source, destination, *args, **kwargs):
            if Path(destination) == self.head and stage == "at_replace":
                stop()
            return self.original_replace(source, destination, *args, **kwargs)

        resources.before_publish, os.replace = checked, replaced

    def wait(self):
        if not self.entered.wait(30):
            raise AssertionError("publication boundary not reached")
        return {"checks_completed": self.checks, "head": self.head.read_text().strip()}

    def invalidate(self, mode):
        from amiga_reversing.disasm.authenticated_files import _EVENT, _OVERFLOW

        guards = [
            tool.guard for tool in self.frame.tools.values() if tool.guard is not None
        ]
        if not guards:
            raise ValueError("no active watched tool binding")
        for guard in guards:
            if mode == "overflow":
                guard._events(_EVENT.pack(-1, _OVERFLOW, 0, 0))
            elif mode == "close":
                guard.close()
            else:
                raise ValueError("unknown tool binding invalidation")
        return {"invalidated": len(guards)}

    def rebind(self, root):
        os.environ["AMIGA_C_BACKEND_DLL_ROOT"] = root
        return {"rebound": True}

    def close(self):
        self.release.set()
        resources.before_publish, os.replace = (
            self.original_check,
            self.original_replace,
        )
        resources._make_tool_guard = self.original_factory
        if self.original_root is None:
            os.environ.pop("AMIGA_C_BACKEND_DLL_ROOT", None)
        else:
            os.environ["AMIGA_C_BACKEND_DLL_ROOT"] = self.original_root
