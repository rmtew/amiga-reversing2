from tests.restore_workflow.fixture import disk_session_fixture
"""Publication consumes a frozen current snapshot, never edit-history replay."""
import hashlib
import json
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from tests.restore_workflow.fixture import ROOT, fresh_server


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rebuilt_images(output, paths, proof):
    """Read actual published files; report flags alone cannot pass this oracle."""
    from tests.restore_workflow.cases import check
    check(proof['exact'] and proof['coverage']['complete'] and proof['coverage']['independent_redecode'],
          'frozen build lacks independent exact placement proof')
    for name, original in paths.items():
        built = (output/(name+'.img')).read_bytes()
        check(built == Path(original).read_bytes(), 'actual rebuilt media differs from authenticated original')
        check(digest(built) == proof['media'][name]['sha256'], 'persisted media hash differs from receipt')
    check((output/'custom.img').read_bytes()[-7:] == b'UNKNOWN', 'opaque media tail was not preserved')
    check(set(proof['members']) == {'main','overlay','palette','return_view'}, 'canonical/linked members omitted')
    for name in ('main','overlay','palette'):
        check(proof['members'][name]['native_exact'] and proof['members'][name]['vasm_exact'],
              'both independent assemblers did not qualify a canonical member')
        native=(output/(name+'-native.bin')).read_bytes();vasm=(output/(name+'-vasm.bin')).read_bytes()
        check(native==vasm and digest(native)==proof['members'][name]['sha256'],
              'actual independently assembled member files differ from receipt')
    check(proof['members']['return_view']['owner'] == 'main' and
          proof['members']['return_view']['separate_analysis_owner'] is False, 'linked member became a separate owner')
    check(json.loads((output/'receipt.json').read_text())['revision'] == proof['subject_revision'],
          'persisted build receipt is not bound to frozen revision')


def refused(c, args, message):
    from tests.restore_workflow.cases import OperationRefusal
    try:
        c.call('build', **args)
    except OperationRefusal:
        return
    raise AssertionError(message)


def frozen_build(parent):
    from tests.restore_workflow.cases import check, OperationRefusal
    from tests.restore_workflow.atomic_reviews import disk_note
    from tests.test_disk_set import fixture
    from amiga_reversing.disasm.disk_set import DiskSet
    with tempfile.TemporaryDirectory() as folder:
        temporary = Path(folder)
        root = Path(tempfile.mkdtemp(prefix='restore_build_', dir=ROOT/'targets'));root.rmdir()
        _, root, paths, _ = fixture(temporary, project_root=ROOT, target_name=root.name)
        try:
            c = type(parent)(parent.origin, disk_session_fixture(root,paths));c.requests=parent.requests
            c.call('state', migrate_current_definitions=True, media_paths=paths)
            base = c.ready()['revision']
            package = c.call('export', revision=base)['package']
            # A fresh publication may use only saved definitions and originals.
            for item in root.iterdir():
                if item.name != '.restore-current':
                    shutil.rmtree(item) if item.is_dir() else item.unlink()
            with fresh_server() as (origin, counters):
                cold = type(parent)(origin,c.fixture);cold.requests=c.requests
                proof = cold.call('build', expected_revision=base, output=str(temporary/'first'))
                check(proof['subject_revision'] == base and proof['frozen_revision'] == base,
                      'build lost exact frozen project identity')
                check(proof['current_owner_revisions'] == cold.ready()['owners'], 'build lost canonical owner revisions')
                check(proof['source_package_sha256'] == package['sha256'], 'build did not consume exact frozen exported package')
                rebuilt_images(temporary/'first',paths,proof)
            check(counters == dict(whole_member_builds=0,checkpoint_discovery=0,history_replay_passes=0,decision_history_reads=0),
                  'publication replayed history or whole-member discovery')
            refused(c,dict(output=str(temporary/'unbound')), 'unbound build succeeded')
            refused(c,dict(expected_revision=base), 'build succeeded without explicit output')
            refused(c,dict(expected_revision='0'*64,output=str(temporary/'stale')), 'stale build succeeded')
            for member in ('main','return_view','overlay','missing'):
                refused(c,dict(expected_revision=base,member_id=member,output=str(temporary/('member-'+member))),
                        'whole-media build silently accepted member selection')
            refused(c,dict(expected_revision=base,input_mode='member',member_id='main',output=str(temporary/'member-only')),
                    'member-only inputs claimed full media proof')
            refused(c,dict(expected_revision=base,output=str(temporary/'first')), 'build overwrote prior publication')
            refused(c,dict(expected_revision=base,output=str(root/'bad')), 'build wrote into analysis owner')
            bad=temporary/'wrong.adf';data=bytearray(Path(paths['custom']).read_bytes());data[-1]^=1;bad.write_bytes(data)
            refused(c,dict(expected_revision=base,media_paths={**paths,'custom':str(bad)},output=str(temporary/'wrong')),
                    'same-size wrong media was accepted')
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==package,
                  'publication/refusal mutated accepted definitions')
            entered=threading.Event();release=threading.Event();original=DiskSet.build_snapshot
            def gated(plan,*args,**kwargs):
                entered.set()
                if not release.wait(60):raise AssertionError('frozen build watchdog')
                return original(plan,*args,**kwargs)
            overlap_started=time.perf_counter()
            with patch.object(DiskSet,'build_snapshot',gated),ThreadPoolExecutor(max_workers=2) as pool:
                pending=pool.submit(c.call,'build',expected_revision=base,output=str(temporary/'overlap'))
                try:
                    check(entered.wait(30),'build did not reach frozen snapshot gate')
                    foreground_started=time.perf_counter()
                    edit=pool.submit(disk_note,c,'main',0,'Independent foreground publication note.').result(timeout=30)
                    head=c.ready()['revision']
                    check(head!=base and not release.is_set(),'foreground save did not overlap frozen build')
                    foreground_seconds=time.perf_counter()-foreground_started
                finally:release.set()
                historic=pending.result(timeout=60)
            overlap_seconds=time.perf_counter()-overlap_started
            rebuilt_images(temporary/'overlap',paths,historic)
            check(historic['subject_revision']==base and historic['source_package_sha256']==package['sha256'],
                  'concurrent save silently changed frozen publication input')
            try:
                c.call('review',expected_revision=head,member_id='main',action_id=edit['action']['action_id'],
                       decision='accept',reason='Old build cannot certify new source.',verification_id=historic['receipt_id'])
            except OperationRefusal as exc:
                check('stale_verification' in str(exc),'old build receipt was rejected for an unrelated reason')
            else:raise AssertionError('historic build certified a newer source revision')
            matching=c.call('build',expected_revision=head,output=str(temporary/'matching'))
            rebuilt_images(temporary/'matching',paths,matching)
            c.call('review',expected_revision=head,member_id='main',action_id=edit['action']['action_id'],
                   decision='accept',reason='Exact current built source.',verification_id=matching['receipt_id'])
            with fresh_server() as (origin,_):
                reopened=type(parent)(origin,c.fixture);reopened.requests=c.requests
                check(reopened.ready()['revision']==head,'build/review lost foreground save on fresh reopen')
                check(reopened.call('export',revision=base)['package']==package,'historical source package changed')
            # Frozen regeneration is a separate explicit publication. A legacy
            # no-output call must not silently refresh or mutate the owner.
            owner_entries={p.name for p in root.iterdir()}
            try:c.call('regenerate',expected_revision=head,member_id='main')
            except OperationRefusal as exc:check('explicit fresh private output directory' in str(exc),'regenerate failed before its explicit publication boundary')
            else:raise AssertionError('regenerate silently refreshed the legacy owner')
            check({p.name for p in root.iterdir()}==owner_entries and c.ready()['revision']==head,
                  'refused regeneration changed owner files or accepted revision')
            return dict(actual_persisted_media=True,canonical_and_linked_inputs=True,no_replay_after_reopen=True,
                        wrong_scope_and_stale_refused=True,opaque_tail_exact=True,frozen_overlap=True,
                        stale_proof_refused_matching_accepted=True,fresh_readback=True,
                        foreground_save_and_state_seconds=foreground_seconds,frozen_build_overlap_seconds=overlap_seconds,
                        ordinary_work_after_cold_reopen=counters,
                        regenerate_requires_explicit_publication=True)
        finally:shutil.rmtree(root,ignore_errors=True)
