"""Private test-pipe controls for resource lifetimes in an isolated server.

User operations still use normal CLI/HTTP. These controls only hold/release a
real source-program lease, evict idle resources, and observe process memory.
"""

import contextlib
import hashlib
import os
from pathlib import Path

from amiga_reversing.tools import definition_resources as resources


class ResourceControl:
    def __init__(self):
        self.stack = None
        self.artifact = None

    def sample(self):
        from amiga_reversing.disasm import c_backend, restoration_current_semantics

        return {
            "pid": os.getpid(),
            "threads": len(__import__("threading").enumerate()),
            "memory": resources.memory_status(),
            "resources": resources.POOL.counters(),
            "owned_native_images": len(c_backend._OWNED_NATIVE_IMAGES),
            "semantic_jobs": restoration_current_semantics.retained_job_resources(),
            "held_native_allocation": (
                self.artifact._definition_profile.get("native_allocation")
                if self.artifact is not None
                else None
            ),
        }

    def call(self, body):
        method = body["method"]
        if method == "collect":
            # Diagnostic only: never used to make ordinary-work budgets pass.
            import gc

            collected = gc.collect()
            return {**self.sample(), "diagnostic_collected_objects": collected}
        if method == "sample":
            return self.sample()
        if method == "evict":
            resources.POOL.clear()
            return self.sample()
        if method == "hold":
            from amiga_reversing.disasm import restoration_current_disk as disk
            from amiga_reversing.tools.source_definition_records import source_resource

            if self.stack is not None:
                raise ValueError("resource reader already held")
            stack = contextlib.ExitStack()
            try:
                stack.enter_context(resources.operation())
                project, values, _ = disk._open(
                    Path(body["directory"]),
                    {"media_paths": body["media_paths"]},
                    Path(body["project_root"]),
                    revision=body["revision"],
                )
                current, _, _, _ = disk._selected(
                    project, values, {"member_id": "main"}
                )
                artifact = stack.enter_context(
                    source_resource(current, current.original)
                )
            except BaseException:
                stack.close()
                raise
            self.stack, self.artifact = stack, artifact
            return {
                **self.sample(),
                "revision": project.revision,
                "sha256": self.render(),
            }
        if method == "render":
            return {**self.sample(), "sha256": self.render()}
        if method == "release":
            artifact = self.artifact
            self.close()
            return {
                **self.sample(),
                "held_native_handle_closed": not artifact._handle.value,
            }
        raise ValueError("unknown resource fixture control")

    def render(self):
        if self.artifact is None:
            raise ValueError("no resource reader held")
        text = self.artifact.source_package_payload(256)["source_text"]
        from amiga_reversing.disasm.source_export import _join_header_and_source

        text = _join_header_and_source("", text, assembler_profile="vasm")
        return hashlib.sha256(text.encode()).hexdigest()

    def close(self):
        if self.stack is not None:
            self.stack.close()
        self.stack = self.artifact = None
