"""Real native ownership survives released module globals and held old leases."""

import pytest
from amiga_reversing.disasm import c_backend as cb
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.source_definition_records import _create_source_artifact
from tests.test_definition_components import current


def test_native_old_and_new_lease_teardown_owns_destructor_inputs(current, monkeypatch):
    original, _, base = current
    changed = base.replace_comment(
        offset=0, text="New owned revision.", expected_revision=base.revision
    )
    dll = cb._platform_file_dll(cb.PROJECT_ROOT)
    destroy = dll.platform_file_facts_v2_listing_artifact_destroy
    calls = []

    def counted(handle):
        calls.append(handle.value)
        return destroy(handle)

    monkeypatch.setattr(dll, "platform_file_facts_v2_listing_artifact_destroy", counted)
    pool = resources.ResourcePool()
    artifacts = []
    leases = []

    def build(subject):
        artifact = _create_source_artifact(subject, original)
        artifacts.append(artifact)
        return artifact, 1, lambda value: value.close()

    for name, subject in [("old", base), ("new", changed)]:
        lease = pool.lease(name, lambda subject=subject: build(subject))
        leases.append(lease)
        lease.__enter__()
    old, new = artifacts
    assert "New owned revision." not in old.inline_source_text_with_profile()[0]
    assert "New owned revision." in new.inline_source_text_with_profile()[0]
    pool.clear()
    assert old._handle.value and new._handle.value and not calls
    assert "New owned revision." not in old.inline_source_text_with_profile()[0]
    constructor = cb.c_void_p
    error = None
    try:
        # Deterministic model of CPython module-global clearing, using real
        # native handles and pool disposal after the final old lease release.
        # No arbitrary dummy handle or mocked destructor stands in for it.
        monkeypatch.setattr(cb, "c_void_p", None)
        try:
            leases[0].__exit__(None, None, None)
        except BaseException as exc:
            error = exc
    finally:
        # A pre-fix close frees native memory before failing to construct NULL.
        # Avoid test-cleanup double free; this is not a production workaround.
        if calls and old._handle.value:
            old._handle = constructor()
        monkeypatch.setattr(cb, "c_void_p", constructor)
        leases[1].__exit__(None, None, None)
    assert error is None, repr(error)
    old.close()
    new.close()
    assert len(calls) == 2 and len(set(calls)) == 2
    assert not old._handle.value and not new._handle.value
    assert pool.bytes == 0 and not pool.live
