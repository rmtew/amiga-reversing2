"""Positive controls make work counters fail if their wrappers go missing."""
import hashlib
from pathlib import Path

from amiga_reversing.disasm.disk_codecs import ByteRanges, digest
from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools.definition_revisions import RevisionStore
from tests.restore_workflow.scope import measured, request_phase, set_phase
from tests.test_disk_set import fixture


def test_actual_recovery_and_object_hash_bytes_have_lock_phase_controls(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    owner=DiskSet.load(target,project_root=project)
    set_phase('positive')
    with measured() as results,request_phase('read'):
        images=sum(Path(p).stat().st_size for p in paths.values())
        owner.recover(paths)
        from amiga_reversing.tools import definition_checkpoint as dc
        from amiga_reversing.tools.definition_projects import ProjectDefinitions
        plan=owner.input_definitions()
        store=RevisionStore(tmp_path/'project-head');store.root.mkdir()
        manifest=ProjectDefinitions.indexed(store,plan,dict.fromkeys(('main','overlay','palette'),'1'*64))
        cc._publish(store,manifest)
        current=ProjectDefinitions(store.root,target,project,manifest)
        assert results['positive:read'].get('project_owner_revision_checks',0)==0
        # Owner-reference traversal now belongs to explicit full freshness,
        # not ordinary selected-owner resolution. Keep the positive control
        # proving that all three real checks are still counted there.
        current.fresh()
        # Explicit full input validation is an admission/release boundary. This
        # positive control proves that zero ordinary scoped calls are observed,
        # rather than produced by a missing validator hook.
        current.plan.full()
        descriptor=cc._put(tmp_path,{'truth':'synthetic'})
        with RevisionStore(tmp_path/'lock')._lock(exclusive=True):
            cc._read(tmp_path,descriptor)
    row=results['positive:read']
    assert row['project_owner_revision_checks']==3
    assert row['project_full_snapshot_checks']==1
    assert row['input_definition_validation_calls']>0
    assert row['input_definition_validation_hash_bytes']>0
    assert row['input_definition_member_records_validated']==4*row['input_definition_validation_calls']
    assert row['project_validation_serialized_bytes']>0
    assert row['recoveries']==1 and row['codec_extractions']==2
    assert row['image_read_bytes']==images and row['image_hash_bytes']==images*3
    assert row['extraction_bytes']==12
    # Indexed input admission legitimately authenticates other objects before
    # this lock. The selected read remains exactly one authenticated body.
    assert row['object_hashes'][descriptor['sha256']]==descriptor['size']
    assert row['object_hash_bytes_under_lock']==row['object_hashes_under_lock'][descriptor['sha256']]==descriptor['size']
    assert row['object_hash_bytes']==sum(row['object_hashes'].values())
    assert row['object_hash_bytes']>row['object_hash_bytes_under_lock']
    assert row['exclusive_lock_held_seconds']>=0
    assert row['image_hash_bytes']!=row['extraction_bytes']
    assert hashlib.sha256(b'test').hexdigest()==digest(b'test')
    # The test wrapper never modifies codec admission or return values.
    assert ByteRanges.extract


def test_bounded_work_gate_rejects_missing_and_growing_work_even_when_fast():
    import copy

    from tests.restore_workflow.scaling import evaluate
    good={'forbidden_replay_work':dict.fromkeys(('whole_member_builds','checkpoint_discovery','history_replay_passes','decision_history_reads'),0),'actual_scope':{'__coverage__':{'schema':'restore-test-scope-v1'},
          'save:interpret':{'phase_entries':1}}, 'reconciliation':{'scope':'dependency_slice',
          'ordinary_work':{'whole_owner_document_materialized':False,'decoded_instruction_visits':2,
          'dependency_nodes_visited':2,'copied_definition_bytes':100}},
          'clean_reference':{'source_equal':True,'facts_equal':dict.fromkeys(
              ('source_globals','source_selections','source_presentation'),True)},'unrelated_chunk_ids':['far']}
    assert evaluate([good,copy.deepcopy(good)],disk=True)==[]
    controls=[('ordinary_replay_or_discovery_not_zero',lambda s:s['forbidden_replay_work'].update(history_replay_passes=1)),
              ('work_instrumentation_unavailable',lambda s:s['actual_scope'].pop('__coverage__')),
              ('save_phase_not_observed',lambda s:s['actual_scope'].pop('save:interpret')),
              ('clean_source_or_fact_mismatch',lambda s:s['clean_reference'].update(source_equal=False)),
              ('actual_solver_visit_counter_unavailable',lambda s:s['reconciliation']['ordinary_work'].update(decoded_instruction_visits=None)),
              ('copied_definition_bytes_unavailable',lambda s:s['reconciliation']['ordinary_work'].update(copied_definition_bytes=None)),
              ('whole_accepted_cfg_reconciliation',lambda s:s['reconciliation'].update(scope='whole_accepted_cfg_reconciliation')),
              ('local_request_reads_unrelated_saved_chunks',lambda s:s['actual_scope']['save:interpret'].update(object_hashes={'far':100})),
              ('ordinary_save_materializes_document',lambda s:s['actual_scope']['save:interpret'].update(document_calls=1)),
              ('whole_image_hash_under_writer_lock',lambda s:s['actual_scope']['save:interpret'].update(image_hash_bytes_under_lock=901120)),
              ('ordinary_request_recovers_whole_disk',lambda s:s['actual_scope']['save:interpret'].update(recoveries=1)),
              ('local_request_walks_all_project_owners',lambda s:s['actual_scope']['save:interpret'].update(project_owner_revision_checks=32)),
              ('local_request_opens_unrelated_owner',lambda s:s['actual_scope']['save:interpret'].update(owner_names=['overlay']))]
    for reason,change in controls:
        sample=copy.deepcopy(good);change(sample)
        assert reason in evaluate([sample],disk=True),reason
    larger=copy.deepcopy(good);larger['reconciliation']['ordinary_work']['dependency_nodes_visited']=1000
    assert 'dependency_nodes_visited_grows_with_unrelated_input' in evaluate([good,larger])
