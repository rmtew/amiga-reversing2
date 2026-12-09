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
        self.publication = None

    def source_programs(self):
        # Test-only observation. Pin each real resource without holding the
        # bookkeeping lock across a native query; never inspect freed handles.
        with resources.POOL.lock:
            entries=[(key,e[1],e[2]) for key,e in resources.POOL.live.items()
                     if key[0]=='source-dto']
        rows=[]
        def retired():
            raise ValueError('sampled source resource retired; retry observation')
        for key,charge,active in entries:
            with resources.POOL.lease(key,retired) as (artifact,lock):
                with lock:
                    method=getattr(artifact,'owned_capacity_payload',None)
                    capacity=method() if method is not None else None
                    rows.append({'charge':charge,'active_before_observation':active,
                                 'capacity':capacity})
        return rows

    def sample(self):
        from amiga_reversing.disasm import c_backend, restoration_current_semantics

        return {
            "pid": os.getpid(),
            "threads": len(__import__("threading").enumerate()),
            "open_fds": len(os.listdir("/proc/self/fd"))
            if Path("/proc/self/fd").is_dir()
            else None,
            "memory": resources.memory_status(),
            "resources": resources.POOL.counters(),
            "source_programs": self.source_programs(),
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
        if method == "publication_arm":
            from tests.restore_workflow.publication_control import PublicationControl

            if self.publication is not None:
                raise ValueError("publication gate already armed")
            self.publication = PublicationControl(
                body["directory"], body["stage"]
            )
            return {"armed": True}
        if method == "publication_wait":
            return self.publication.wait()
        if method == "publication_rebind":
            return self.publication.rebind(body["root"])
        if method == "publication_release":
            self.publication.release.set()
            return {"released": True}
        if method == "publication_disarm":
            self.publication.close()
            self.publication = None
            return {"disarmed": True}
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
        if self.publication is not None:
            self.publication.close()
            self.publication = None
        if self.stack is not None:
            self.stack.close()
        self.stack = self.artifact = None
