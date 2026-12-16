"""Real native ownership survives released module globals and held old leases."""

from amiga_reversing.disasm import c_backend as cb
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.source_definition_records import _create_source_artifact
from tests.test_definition_components import current as current


def test_native_old_and_new_lease_teardown_owns_destructor_inputs(current, monkeypatch):
    original, _, base = current
    changed = base.replace_comment(
        offset=0, text="New owned revision.", expected_revision=base.revision
    )
    dll = cb._platform_file_dll(cb.PROJECT_ROOT)
    destroy = dll.platform_file_facts_v2_listing_artifact_destroy
    calls = []

    def counted(handle):
        calls.append(getattr(handle, "value", handle))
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


def test_native_leases_release_at_real_interpreter_exit(tmp_path):
    import subprocess
    import sys
    from tests.restore_workflow.fixture import ROOT

    program = r"""
import atexit,json,sys
from pathlib import Path
from amiga_reversing.disasm import c_backend as cb
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.source_definition_records import _create_source_artifact
from tests.test_definition_components import current
original,_,base=current.__wrapped__(Path(sys.argv[1]))
new=base.replace_comment(offset=0,text='Held new reader.',expected_revision=base.revision)
pool=resources.ResourcePool();leases=[];artifacts=[]
def build(subject):
    a=_create_source_artifact(subject,original);artifacts.append(a)
    return a,1,lambda value:value.close()
for key,subject in [('old',base),('new',new)]:
    lease=pool.lease(key,lambda subject=subject:build(subject));leases.append(lease);lease.__enter__()
assert 'Held new reader.' not in artifacts[0].inline_source_text_with_profile()[0]
assert 'Held new reader.' in artifacts[1].inline_source_text_with_profile()[0]
pool.clear()
assert all(a._handle.value for a in artifacts)
def finish():
    cb.c_void_p=None
    for lease in reversed(leases):lease.__exit__(None,None,None)
    assert not pool.live and pool.bytes==0
    assert all(not a._handle.value for a in artifacts)
    print(json.dumps({'old_new_exact':True,'native_owners_released':2}))
atexit.register(finish)
"""
    result = subprocess.run(
        [sys.executable, "-c", program, str(tmp_path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr, result.stderr
    assert '"native_owners_released": 2' in result.stdout
