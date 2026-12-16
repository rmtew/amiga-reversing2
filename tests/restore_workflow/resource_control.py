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
        self.native_cold = None
        self.native_build = None
        self.pressure = None
        self.pressure_trim = None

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
                    rows.append({'identity':key[2],'charge':charge,'active_before_observation':active,
                                 'capacity':capacity})
        return rows

    def arm_pressure(self):
        if self.pressure is not None:
            raise ValueError("pressure observer already armed")
        pool = resources.POOL
        self.pressure = {"limit": pool.limit, "entry_limit": pool.max_entries,
                         "idle_demand": {}, "events": []}
        self.pressure_trim = pool._trim_locked
        def trim():
            # Observe existing measured ownership, not another native read while
            # the bookkeeping lock is held. Never retain a native object here.
            programs = [(key, entry) for key, entry in pool.live.items()
                        if key[0] == 'source-dto']
            handles = [entry[0][0]._handle.value for _, entry in programs]
            row = {"charged": pool.bytes, "entries": len(pool.live),
                   "idle_charge": sum(e[1] for e in pool.idle.values()),
                   "active_charge": sum(e[1] for e in pool.live.values() if e[2]),
                   "source_idle_native": 0, "source_active_native": 0,
                   "unique_native_ownership": len(set(handles)) == len(handles)}
            for key, entry in programs:
                cap = entry[0][0]._definition_profile['native_owned_capacity']
                assert cap['available']
                lane = 'source_active_native' if entry[2] else 'source_idle_native'
                row[lane] += cap['owned_requested_bytes']
                if not entry[2]:
                    self.pressure['idle_demand'][key[2]] = {
                        'charge':entry[1], 'native':cap['owned_requested_bytes']}
            expired = self.pressure_trim()
            row.update(expired=len(expired), source_native_evicted=sum(
                e[0][0]._definition_profile['native_owned_capacity']['owned_requested_bytes']
                for e in expired if isinstance(e[0],tuple) and e[0] and
                hasattr(e[0][0],'_definition_profile') and
                'native_owned_capacity' in e[0][0]._definition_profile), retained_charge=pool.bytes,
                       byte_pressure=row['charged'] > pool.limit,
                       entry_pressure=row['entries'] > pool.max_entries)
            if expired or row['byte_pressure']:
                self.pressure['events'].append(row)
            return expired
        pool._trim_locked = trim
        return {"armed": True, "limit": pool.limit, "entry_limit": pool.max_entries}

    def stop_pressure(self):
        if self.pressure_trim is not None:
            resources.POOL._trim_locked = self.pressure_trim
        result = self.pressure
        self.pressure = self.pressure_trim = None
        return result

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
        if method == 'native_cold_arm':
            from tests.restore_workflow.native_images import ColdLoads
            if self.native_cold is not None:raise ValueError('native cold witness already armed')
            self.native_cold=ColdLoads()
            return {'armed':True}
        if method == 'native_cold_wait':return self.native_cold.wait()
        if method == 'native_cold_release':
            self.native_cold.release.set();return {'released':True}
        if method == 'native_cold_finish':
            result=self.native_cold.finish();self.native_cold=None
            return result
        if method == 'native_build_arm':
            from amiga_reversing.disasm.disk_set import DiskSet
            from tests.restore_workflow.native_images import snapshot
            if self.native_build is not None:raise ValueError('native build observer already armed')
            real=DiskSet._assemble_members;rows=[]
            def observed(*args,**kwargs):
                before=snapshot();result=real(*args,**kwargs);rows.append({'before':before,'after':snapshot()})
                return result
            self.native_build=(real,rows);DiskSet._assemble_members=observed
            return {'armed':True}
        if method == 'native_build_finish':
            from amiga_reversing.disasm.disk_set import DiskSet
            real,rows=self.native_build;DiskSet._assemble_members=real;self.native_build=None
            return {'frames':rows}
        if method == 'native_images':
            from tests.restore_workflow.native_images import snapshot
            return snapshot()
        if method == "pressure_arm":
            return self.arm_pressure()
        if method == "pressure_stop":
            return self.stop_pressure()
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
        if self.native_build is not None:
            from amiga_reversing.disasm.disk_set import DiskSet
            DiskSet._assemble_members=self.native_build[0];self.native_build=None
        if self.native_cold is not None:
            self.native_cold.finish();self.native_cold=None
        self.stop_pressure()
        if self.publication is not None:
            self.publication.close()
            self.publication = None
        if self.stack is not None:
            self.stack.close()
        self.stack = self.artifact = None
