"""Review-only immutable revision reads over current definition checkpoints.

A reader is explicitly for a revision, never a mutable-path/latest-state view.
Readers resolve the atomically published HEAD; only the writer protocol moves it.
Publication/admission is separate.
This is disposable working coordination, not an audit log: each file is a full
standalone current checkpoint; Git remains the durable edit history.
"""

import atexit
import contextlib
import ctypes as C
import fcntl
import os
import re
import threading
from pathlib import Path

from amiga_reversing.tools import definition_checkpoint as dc

# Linux UAPI linux/fcntl.h; some Python builds omit these exports even though
# the kernel supports sealed memfds. No mutable-decoder fallback is accepted.
F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1024 + 9)
F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1024 + 10)
F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)

_REVISION = re.compile(r"[0-9a-f]{64}\Z")


_decoder_owner = None
_decoder_lock = threading.Lock()


def _pin_decoder(expected_identity):
    """Own one sealed tool image for this process, never analysis results.

    Keep its fd alive for the library lifetime: reusing a closed /proc fd name
    can otherwise make dlopen return an earlier library with that name.
    Changing engine identity requires a new reader process, as in the backend.
    """
    global _decoder_owner
    identity = dc.cb.native_backend_identity(dc.ROOT)
    if identity["sha256"] != expected_identity:
        raise ValueError("decoder identity disagrees with immutable revision")
    loaded=dc.cb._platform_file_dll(dc.ROOT)
    if getattr(loaded,'_amiga_immutable_image',False):
        # Share the same process-owned sealed executable image with ordinary
        # native calls; do not allocate a second complete library per reader.
        return loaded,loaded._amiga_image_fd
    with _decoder_lock:
        if _decoder_owner is not None:
            if _decoder_owner[0] != expected_identity:
                raise ValueError("decoder identity changed; restart the reader owner")
            return _decoder_owner[1:]
        decoder_bytes = Path(identity["path"]).read_bytes()
        if dc.sha(decoder_bytes) != expected_identity:
            raise ValueError("decoder changed while pinning immutable revision")
        fd = os.memfd_create(
            "restore-definition-decoder", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        try:
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(decoder_bytes)
            fcntl.fcntl(
                fd,
                F_ADD_SEALS,
                F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL,
            )
            decoder = C.CDLL("/proc/self/fd/" + str(fd))
            decoder.platform_file_free_text.argtypes = [C.c_void_p]
            decoder.platform_file_free_text.restype = None
        except BaseException:
            os.close(fd)
            raise
        _decoder_owner = (expected_identity, decoder, fd)
        atexit.register(os.close, fd)
        return decoder, fd


class RevisionStore:
    def __init__(self, root):
        self.root = Path(root)

    @contextlib.contextmanager
    def _lock(self, *, exclusive):
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.root / "writer.lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield

    def _head_unlocked(self):
        head = self.root / "HEAD"
        if not head.exists():
            return None
        value = head.read_text().strip()
        if value.startswith('{'):
            from .definition_root_selection import current
            return current(self.root).revision
        if not _REVISION.fullmatch(value):
            raise ValueError("invalid definition HEAD")
        return value

    def resolve_head(self):
        """Read one complete published identity, without joining the writer queue.

        Every normal publisher makes objects and manifest durable before atomic
        HEAD replacement. Readers may therefore pin either complete revision;
        they never consume the pending head or staged objects. Authentication
        and schema/identity validation still happen when that revision opens.
        This is not a currency lease: mutations must compare dependencies under
        the exclusive writer lock, and final proof checks keep their own locks.
        """
        return self._head_unlocked()

    def current_root(self):
        from .definition_root_selection import indexed,current
        return current(self.root) if indexed(self.root) else self.resolve_head()

    @staticmethod
    def check_revision(revision):
        if not isinstance(revision,str) or not _REVISION.fullmatch(revision):raise ValueError('invalid definition revision ID')

    def path(self, revision):
        from . import definition_root_selection as selection
        if selection.indexed(self.root):
            return selection.snapshot_path(self.root,selection.RootSelection(self.root).resolve(revision))
        self.check_revision(revision)
        return self.root/(revision+'.json')

    # Flat revisions remain migration/read inputs. Ordinary writes use the
    # component publisher; there is no second flat exact-parent writer.
    def import_current(self, document, original, *, expected_parent, capture_type_inputs=False, owned_bodies=None):
        from amiga_reversing.tools.definition_components import import_current

        return import_current(self, document, original, expected_parent=expected_parent, capture_type_inputs=capture_type_inputs,owned_bodies=owned_bodies)

    def read_root(self,revision):
        """Resolve committed selection once; a staging filename is not authority."""
        from . import definition_root_selection as selection
        if selection.indexed(self.root):
            pin,raw=selection.read_committed(self.root,revision)
            return raw,pin
        from .definition_resources import read
        if isinstance(revision,selection.RootPin):raise ValueError('legacy store has no physical pin archive')
        return read(self.path(revision),category='component-root'),None

    def open_current(self, original, *, revision):
        from amiga_reversing.tools.definition_components import CurrentDefinitions

        return CurrentDefinitions.open(self, original, revision=revision)

    def open_view(self, original, *, revision):
        """Authenticate once and own immutable bytes/definitions in this reader.

        It does not promise that mutable original/backend/HEAD paths remain
        current. A fresh writer/export always authenticates those paths again.
        """
        from . import definition_root_selection as selection
        if selection.indexed(self.root):
            # This retained helper is the old FLAT checkpoint reader. It must
            # not expose uncommitted files from a component store by filename.
            self.read_root(revision)
            raise ValueError('flat open_view is legacy-only; indexed components require open_current')
        path = self.path(revision)
        view = ImmutableDefinitionView.open(path, original)
        if view.revision != revision:
            raise ValueError("revision filename disagrees with current definitions")
        view.decoder_identity = view._document["backend_sha256"]
        view._pinned_decoder, view._decoder_fd = _pin_decoder(view.decoder_identity)
        view._closed = False
        view.input_identity = dict(view._document["input"])
        view._source_units = {
            u["source_offset"]: u for u in view._document.get("source_selections", [])
        }
        view._source_scopes = []
        scope = ""
        for label in sorted(
            view._document.get("source_globals", {}).get("labels", []),
            key=lambda v: v.get("source_offset", 0),
        ):
            name = label.get("name", "")
            if name and not name.startswith(".") and "\\" not in name:
                scope = name[:63]
                view._source_scopes.append((label.get("source_offset", 0), scope))
        return view


class ImmutableDefinitionView(dc.DefinitionView):
    def close(self):
        # The process owns executable tooling; the view owns only its data.
        self._closed = True
        self._pinned_decoder = None
        self._decoder_fd = None

    def _fresh(self, expected_revision):
        if getattr(self, "_closed", True):
            raise ValueError("immutable definition view is closed")
        if expected_revision != self.revision:
            raise ValueError("immutable reads require their exact revision ID")

    def _decode_instruction(self, span):
        from amiga_reversing.disasm.app_access_audit import _decode_retained_instruction

        return _decode_retained_instruction(
            self._pinned_decoder,
            self._raw[span["offset"] : span["offset"] + span["size"]],
        )

    def query(self, offset, *, expected_revision, rendered=False):
        import time
        from bisect import bisect_right

        started = time.perf_counter()
        result = super().query(offset, expected_revision=expected_revision)
        if rendered:
            from amiga_reversing.tools.source_definition_records import (
                render_instruction,
            )

            span = result["accepted_instruction_span"]
            unit = self._source_units.get(span["offset"]) if span else None
            if not unit or not unit.get("instruction_definition"):
                raise ValueError(
                    "no accepted rendered instruction at this source position"
                )
            index = (
                bisect_right(self._source_scopes, (span["offset"], chr(0x10FFFF))) - 1
            )
            scope = self._source_scopes[index][1] if index >= 0 else ""
            result["rendered_instruction"] = render_instruction(
                self._pinned_decoder,
                self._raw,
                unit["instruction_definition"],
                lexical_scope=scope,
            )
            result["rendered_source_span"] = {
                "offset": span["offset"],
                "size": span["size"],
            }
            result["render_rows_built"] = 1
            result["rendered_line_number"] = None
            result["unavailable"] = [
                "native edit catalog contexts",
                "full listing line number",
            ]
        result["query_seconds"] = time.perf_counter() - started
        result.update(
            scope="immutable_revision_definition_view",
            latest_head_claimed=False,
            decoder_sha256=self.decoder_identity,
            input_identity=self.input_identity,
        )
        return result
