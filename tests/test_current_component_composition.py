"""Normal immutable component certificates: discovery of affected owners is not caller input."""

import contextlib
import shutil
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.source_package import validate_source_package
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import ROOT, real_server, fresh_server, nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


@contextlib.contextmanager
def two_owner_project(tmp_path, *, extra_owners=0, extra_links=0):
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    text=' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n'
    data,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    root=Path(tempfile.mkdtemp(prefix='component_composition_',dir=ROOT/'targets'));root.rmdir()
    try:
        _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name,
            main_data=data,main_text=text,overlay_data=data,overlay_text=text,
            return_offset=4,main_metadata=nominal_pair_metadata(),code_metadata=nominal_pair_metadata(),
            extra_owners=extra_owners,extra_links=extra_links)
        yield {'root':root,'target':root.name,'media_paths':paths}
    finally:
        shutil.rmtree(root,ignore_errors=True)


def certificate_ids(f,proof):
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    return OwnerIndex(f['root']/'.restore-current',proof['component_receipts'])


def file_inventory(f,proof):
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    index=OwnerIndex(f['root']/'.restore-current',proof['source_file_inventory'])
    return [index[key]['file'] for key in index if key.startswith('f:')]


def remove_field(c, owner):
    row=c.call('inspect',member_id=owner,source_offset=0)
    assert 'second' in row['instructions']['items'][0]['text']
    saved=c.complete(c.call('interpret',member_id=owner,expected_revision=row['revision'],
        command_id='target.custom_struct_field.remove',context=row.get('target_context',{'kind':'target'}),
        parameters={'struct_name':'Pair','offset':2},
        evidence={'reason':'Actual dependent operand in an isolated canonical owner.',
                  'evidence_refs':[row['locator']['row_key']]}),member_id=owner)
    seen=c.call('inspect',member_id=owner,source_offset=0)
    assert 'second' not in seen['instructions']['items'][0]['text'] and '2(a0)' in seen['instructions']['items'][0]['text']
    return saved


def test_normal_affected_components_reuse_and_completeness(tmp_path,record_property):
    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        initial=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        pin=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=initial['revision'])
        with patch.object(DiskSet,'build_snapshot',side_effect=AssertionError('local component proof rebuilt disk')):
            baseline=c.call('verify',scope='components',expected_revision=pin['revision'])
            assert baseline['affected_canonical_owners']==['main','overlay','palette']
            assert baseline['reused_owner_count']==0
            main=remove_field(c,'main')
            overlay=remove_field(c,'overlay')
            head=overlay['revision']
            started=time.perf_counter()
            changed=c.call('verify',scope='components',base_verification_id=baseline['receipt_id'],expected_revision=head)
            record_property('local_composition_seconds',time.perf_counter()-started)
            assert changed['affected_canonical_owners']==['main','overlay']
            assert changed['assembled_canonical_owners']==['main','overlay']
            assert changed['reused_owner_count']==1
            assert certificate_ids(f,changed)['palette']==certificate_ids(f,baseline)['palette']
            assert changed['linked_views']['return_view']=={'owner':'main','offset':4,'size':2}
            assert changed['complete_components'] is True and changed['media_exact'] is None
            assert changed['verification_work']['owners_assembled']==2
            assert changed['verification_work']['assembled_bytes']==12
            actual={k:changed['changed_component_receipts'][k] for k in ('main','overlay')}
            # Caller evidence is checked against Restore's delta, not used to
            # choose which owner counts as affected.
            with pytest.raises(OperationRefusal,match='incomplete affected component evidence'):
                c.call('verify',scope='components',base_verification_id=baseline['receipt_id'],
                    component_verification_ids={'main':actual['main']},expected_revision=head)
            with pytest.raises(OperationRefusal,match='stale component evidence'):
                c.call('verify',scope='components',base_verification_id=baseline['receipt_id'],
                    component_verification_ids={**actual,'overlay':certificate_ids(f,baseline)['overlay']},expected_revision=head)
            with patch.object(DiskSet,'_assemble_members',side_effect=AssertionError('supplied exact evidence was reassembled')):
                composed=c.call('verify',scope='components',base_verification_id=baseline['receipt_id'],
                    component_verification_ids=actual,expected_revision=head)
            assert composed['component_receipts']==changed['component_receipts']
            assert composed['assembled_canonical_owners']==[]
            # An owner selector must not silently narrow a complete proof.
            with pytest.raises(OperationRefusal):
                c.call('verify',scope='components',member_id='main',base_verification_id=baseline['receipt_id'],expected_revision=head)
        # One independent frozen disk oracle; no routine save or composition
        # depends on running it. It checks the opaque tail and all placements.
        started=time.perf_counter()
        full=c.call('verify',expected_revision=head)
        record_property('independent_full_oracle_seconds',time.perf_counter()-started)
        assert full['exact'] and full['current_owner_revisions']==c.call('state')['owners']
        with fresh_server() as (other,work):
            reopened=Session(other,f)
            for owner in ('main','overlay'):
                assert 'second' not in reopened.call('inspect',member_id=owner,source_offset=0)['instructions']['items'][0]['text']
            assert not any(work.values())
        first=c.call('rollback',member_id='main',expected_revision=head,action_id=main['action']['action_id'])
        assert 'second' in c.call('inspect',member_id='main',source_offset=0)['instructions']['items'][0]['text']
        assert 'second' not in c.call('inspect',member_id='overlay',source_offset=0)['instructions']['items'][0]['text']
        last=c.call('rollback',member_id='overlay',expected_revision=first['revision'],action_id=overlay['action']['action_id'])
        assert last['revision']==pin['revision']


@pytest.mark.parametrize('owners,links',[(0,0),(8,0),(32,0),(0,8),(0,32)])
def test_selected_assembly_work_separate_from_manifest_work(tmp_path,owners,links,record_property):
    with two_owner_project(tmp_path,extra_owners=owners,extra_links=links) as f,real_server() as origin:
        c=Session(origin,f)
        admitted=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        pin=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=admitted['revision'])
        with patch.object(DiskSet,'build_snapshot',side_effect=AssertionError('scale composition rebuilt media')):
            baseline=c.call('verify',scope='components',expected_revision=pin['revision'])
            remove_field(c,'main');saved=remove_field(c,'overlay')
            from tests.restore_workflow.scope import measured,set_phase
            from tests.restore_workflow.fixture import watch_ordinary_work
            with measured() as observed,watch_ordinary_work() as ordinary:
                set_phase('component_local')
                began=time.perf_counter()
                actual=c.call('verify',scope='components',base_verification_id=baseline['receipt_id'],expected_revision=saved['revision'])
                elapsed=time.perf_counter()-began
        assert not any(ordinary.values())
        assert observed['__coverage__']['assembly_tool_authentication'] is True
        assert observed['__coverage__']['input_definition_validation'] is True
        observed_work=observed['component_local:verify']
        assert observed_work['owner_render_calls']==2
        assert observed_work['assembly_tool_source_read_bytes']==(ROOT/'tools/vasmm68k_mot.exe').stat().st_size
        assert observed_work['assembly_tool_image_auth_read_bytes']==observed_work['assembly_tool_source_read_bytes']
        assert observed_work['input_definition_validation_calls']==0
        assert observed_work['input_definition_validation_hash_bytes']==0
        assert observed_work['input_definition_member_records_validated']==0
        assert observed_work['project_owner_revision_checks']==4
        assert observed_work['canonical_owner_opens']==4
        # Include authenticated index/path and source work, not just the
        # selected assembly counters. These fixed ceilings cover every row
        # with the same touched packages, independently of unrelated growth.
        assert observed_work['object_hash_bytes']<=780_000
        assert observed_work['object_json_bytes_parsed']<=160_000
        assert observed_work['index_node_lookups']<=14_000
        assert observed_work['index_keys_enumerated']<=1_100
        work=actual['verification_work']
        assert actual['affected_canonical_owners']==['main','overlay']
        assert work['assembly_member_visits']==work['native_assembly_calls']==work['vasm_assembly_calls']==2
        assert work['assembly_alias_visits']==1 and work['assembly_relationship_visits']==0
        assert work['assembled_bytes']==12
        assert work['input_index_member_visits']==3
        assert work['input_index_relationship_visits']==1
        assert work['input_manifest_materializations']==0
        record_property('component_scale',{'unrelated_owners':owners,'unrelated_links':links,
            'seconds':elapsed,'work':work,'ordinary':ordinary,
            'observed':{k:v for k,v in observed_work.items() if isinstance(v,(int,float))}})
        # Separate acceptance gate: bounded assembly is not bounded total work.
        # Input bootstrap/admission remains separately measured; an ordinary
        # update must authenticate selected records and immutable roots only.
        assert work['input_index_member_visits']==3, 'unrelated members still walked during scoped verification'
        assert work['input_index_relationship_visits']==1, 'unrelated links still walked during scoped verification'
        assert work['component_evidence_records_checked']==4, 'unrelated certificate metadata still reread'


def test_normal_component_evidence_binds_executed_vasm_image(tmp_path):
    import hashlib
    import mmap
    import os
    import subprocess
    from amiga_reversing.disasm import sealed_native

    tool=tmp_path/'private-vasm';shutil.copyfile(ROOT/'tools/vasmm68k_mot.exe',tool)
    original=tool.read_bytes();expected=hashlib.sha256(original).hexdigest()
    real_capture=sealed_native.captured_executable
    real_run=subprocess.run
    with tool.open('r+b') as stream,mmap.mmap(stream.fileno(),0) as alias:
        calls=[]
        def execute(argv,*args,**kwargs):
            if isinstance(argv,list) and str(argv[0]).startswith('/proc/self/fd/'):
                fd=kwargs['pass_fds'][0]
                assert str(argv[0])=='/proc/self/fd/'+str(fd)
                assert hashlib.sha256(os.pread(fd,len(original),0)).hexdigest()==expected
                import errno
                with pytest.raises(OSError) as denied:os.pwrite(fd,b'X',0)
                assert denied.value.errno==errno.EPERM
                if not calls:alias[-1]^=1
                calls.append(fd)
            return real_run(argv,*args,**kwargs)
        with two_owner_project(tmp_path) as f,real_server() as origin:
            c=Session(origin,f)
            head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
            with patch.object(sealed_native,'captured_executable',lambda _:real_capture(tool)),patch.object(subprocess,'run',execute):
                proof=c.call('verify',scope='components',expected_revision=head)
                assert proof['assembly_tools']['vasm']['sha256']==expected and len(calls)==3
                # Changed source alias is now a different candidate tool. The
                # old immutable image proved the previous result only.
                with pytest.raises(OperationRefusal,match='tools differ'):
                    c.call('verify',scope='components',base_verification_id=proof['receipt_id'],expected_revision=head)
                assert len(calls)==3
                alias[-1]^=1
                reused=c.call('verify',scope='components',base_verification_id=proof['receipt_id'],expected_revision=head)
                assert reused['assembled_canonical_owners']==[] and len(calls)==3
                assert reused['component_receipts']==proof['component_receipts']
                from amiga_reversing.disasm import restoration_current_disk as current_disk
                changed_producer={**current_disk._source_producer(),'amiga_reversing.disasm.source_package':'0'*64}
                with patch.object(current_disk,'_source_producer',return_value=changed_producer):
                    with pytest.raises(OperationRefusal,match='tools differ'):
                        c.call('verify',scope='components',base_verification_id=proof['receipt_id'],expected_revision=head)
                assert len(calls)==3


def test_component_inputs_mapping_and_referenced_evidence_fail_closed(tmp_path):
    import hashlib
    from amiga_reversing.disasm import restoration_verification as rv
    from amiga_reversing.disasm.source_package import validate_source_package
    from amiga_reversing.disasm.c_backend import native_backend_identity

    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        base=c.call('verify',scope='components',expected_revision=head)
        main=remove_field(c,'main');last=remove_field(c,'overlay');head=last['revision']
        exact=c.call('verify',scope='components',base_verification_id=base['receipt_id'],expected_revision=head)
        assert {r['path'] for r in file_inventory(f,exact)}=={'main.s','overlay.s','palette.s'}
        # Rendering regression is an untimed, separate oracle, never a
        # substitute for the component's assembled-byte evidence.
        files=validate_source_package(c.call('export',revision=head)['package'])
        assert exact['assembly_tools']['native_backend_sha256']==native_backend_identity(ROOT)['sha256']
        assert exact['assembly_tools']['vasm_arguments']==['-m68000','-Fbin','-quiet','-no-opt','-nosym']
        for owner,identifier in certificate_ids(f,exact).items():
            record=rv.load_receipt(f['target'],identifier)
            inputs=record['members'][owner]['assembly_inputs']
            assert record['assembly_tools']==exact['assembly_tools']
            assert inputs['source_package_sha256']==record['source_package_sha256']
            assert inputs['source']==owner+'.s'
            for file in inputs['manifest']['files']:
                assert file['size']==len(files[file['path']])
                assert file['sha256']==hashlib.sha256(files[file['path']]).hexdigest()
        supplied={name:exact['changed_component_receipts'][name] for name in ('main','overlay')}
        with patch.object(DiskSet,'_assemble_members',side_effect=AssertionError('bad evidence triggered assembly')):
            wrong=rv.load_receipt(f['target'],supplied['main']);wrong.pop('receipt_id')
            wrong['members']['return_view']['offset']=2
            misplaced=rv._persist(f['target'],wrong)
            with pytest.raises(OperationRefusal,match='changed alias placement'):
                c.call('verify',scope='components',base_verification_id=base['receipt_id'],expected_revision=head,
                    component_verification_ids={**supplied,'main':misplaced['receipt_id']})
            with pytest.raises(OperationRefusal,match='stale component evidence'):
                c.call('verify',scope='components',base_verification_id=base['receipt_id'],expected_revision=head,
                    component_verification_ids={**supplied,'main':supplied['overlay']})
            external=rv.load_receipt(f['target'],supplied['main']);external.pop('receipt_id')
            external['members']['main']['assembly_inputs']['manifest']['files'].append({'path':'unadmitted.i','kind':'include',
                'provenance':'configured-platform-sdk','sha256':'0'*64,'size':0})
            from amiga_reversing.disasm.source_package import _json as manifest_bytes
            def reseal_package(record):
                inputs=record['members']['main']['assembly_inputs']
                inputs['source_package_sha256']=hashlib.sha256(manifest_bytes(inputs['manifest'])).hexdigest()
                record['source_package_sha256']=inputs['source_package_sha256']
            reseal_package(external)
            unclosed=rv._persist(f['target'],external)
            with pytest.raises(OperationRefusal,match='unclosed component assembly inputs'):
                c.call('verify',scope='components',base_verification_id=base['receipt_id'],expected_revision=head,
                    component_verification_ids={**supplied,'main':unclosed['receipt_id']})
            collision=rv.load_receipt(f['target'],supplied['main']);collision.pop('receipt_id')
            collision['members']['main']['assembly_inputs']['manifest']['files'].append({'path':'palette.s','kind':'asset',
                'sha256':'0'*64,'size':0})
            reseal_package(collision)
            clashing=rv._persist(f['target'],collision)
            with pytest.raises(OperationRefusal,match='Duplicate or reserved package path'):
                c.call('verify',scope='components',base_verification_id=base['receipt_id'],expected_revision=head,
                    component_verification_ids={**supplied,'main':clashing['receipt_id']})
            incomplete=rv.load_receipt(f['target'],base['receipt_id']);incomplete.pop('receipt_id')
            from amiga_reversing.tools.definition_project_index import OwnerIndex
            incomplete['verified_owner_index']=OwnerIndex(f['root']/'.restore-current',incomplete['verified_owner_index']).without_value('palette').descriptor
            missing=rv._persist(f['target'],incomplete)
            with pytest.raises(OperationRefusal,match='incomplete base component evidence'):
                c.call('verify',scope='components',base_verification_id=missing['receipt_id'],expected_revision=head,
                    component_verification_ids=supplied)
            path=rv._directory(f['target'])/(certificate_ids(f,base)['main']+'.json')
            original=path.read_bytes()
            try:
                path.write_bytes(original+b' ')
                with pytest.raises(OperationRefusal,match='Receipt integrity mismatch'):
                    c.call('verify',scope='components',base_verification_id=base['receipt_id'],expected_revision=head,
                        component_verification_ids=supplied)
            finally:path.write_bytes(original)
        assert c.call('state')['revision']==head


@pytest.mark.parametrize('owners,links',[(0,0),(32,32)])
def test_scoped_verification_reopens_from_roots_after_metadata_eviction(tmp_path,owners,links,record_property):
    with two_owner_project(tmp_path,extra_owners=owners,extra_links=links) as f:
        with real_server() as origin:
            c=Session(origin,f)
            head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
            head=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=head)['revision']
            baseline=c.call('verify',scope='components',expected_revision=head)
            remove_field(c,'main');head=remove_field(c,'overlay')['revision']
        control={}
        with fresh_server(profile_scope=True,scope_control=control) as (origin,statistics):
            c=Session(origin,f)
            control['mark']('cold_input_admission');began=time.perf_counter()
            assert c.call('state')['revision']==head
            admission=time.perf_counter()-began
            control['resource']('evict')
            control['mark']('cold_metadata_verify');began=time.perf_counter()
            proof=c.call('verify',scope='components',expected_revision=head,base_verification_id=baseline['receipt_id'])
            elapsed=time.perf_counter()-began
            assert proof['affected_canonical_owners']==['main','overlay']
            assert proof['verification_work']['input_index_member_visits']==3
        work=statistics['definition_scope']['cold_metadata_verify:verify']
        assert work['input_definition_validation_calls']==0 and work['owner_render_calls']==2
        assert work['project_owner_revision_checks']==4
        assert not any(v for k,v in statistics.items() if k!='definition_scope')
        record_property('cold_component_scope',{'owners':owners,'links':links,'admission_seconds':admission,
            'verification_seconds':elapsed,'work':{k:v for k,v in work.items() if isinstance(v,(int,float))}})


def test_old_input_index_needs_explicit_authenticated_migration(tmp_path):
    from amiga_reversing.tools.definition_projects import ProjectDefinitions
    from amiga_reversing.tools.definition_components import _read,_put,_publish
    from amiga_reversing.tools import definition_checkpoint as dc
    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        project=ProjectDefinitions.open(f['root']/'.restore-current',f['root'],ROOT)
        current=_read(project.store.root,project.record['inputs'])
        old={k:v for k,v in current.items() if k!='assembly_owners'}
        descriptor=_put(project.store.root,old)
        old_root=dc.seal({**project.record,'inputs':descriptor})
        _publish(project.store,old_root)
        with pytest.raises(OperationRefusal,match='migration required'):
            c.call('verify',scope='components',expected_revision=old_root['revision'])
        migrated=c.call('state',migrate_current_definitions=True,expected_revision=old_root['revision'])
        assert migrated['revision']==head
        assert c.call('verify',scope='components',expected_revision=head)['complete_components']


def test_selected_assembly_binding_and_file_index_corruption_refuse(tmp_path):
    from amiga_reversing.tools.definition_projects import ProjectDefinitions
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        base=c.call('verify',scope='components',expected_revision=head)
        remove_field(c,'main');head=remove_field(c,'overlay')['revision']
        project=ProjectDefinitions.open(f['root']/'.restore-current',f['root'],ROOT)
        summary=OwnerIndex(project.store.root,project.plan.record['assembly_owners'])['main']
        for identity in (summary['sha256'],base['source_file_inventory']['sha256']):
            path=project.store.root/'objects'/(identity+'.json');original=path.read_bytes()
            import os
            def replace(raw):
                temporary=path.with_name('.replacement-object');temporary.write_bytes(raw);temporary.chmod(0o444)
                os.replace(temporary,path)
            try:
                replace(original[:-1]+bytes([original[-1]^1]))
                with pytest.raises(OperationRefusal):
                    c.call('verify',scope='components',expected_revision=head,base_verification_id=base['receipt_id'])
            finally:replace(original)
        assert c.call('state')['revision']==head


def test_frozen_scoped_proof_coexists_with_save_and_detects_real_staleness(tmp_path):
    from threading import Event
    from concurrent.futures import ThreadPoolExecutor
    with two_owner_project(tmp_path,extra_owners=1) as f,real_server() as origin:
        c=Session(origin,f)
        head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        base=c.call('verify',scope='components',expected_revision=head)
        remove_field(c,'main');head=remove_field(c,'overlay')['revision']
        entered=Event();release=Event();original=DiskSet._assemble_members
        def held(plan,*args,**kwargs):
            if not entered.is_set():
                entered.set()
                if not release.wait(20):raise AssertionError('foreground failed to progress during frozen proof')
            return original(plan,*args,**kwargs)
        with ThreadPoolExecutor(max_workers=1) as workers,patch.object(DiskSet,'_assemble_members',held):
            pending=workers.submit(c.call,'verify',scope='components',expected_revision=head,base_verification_id=base['receipt_id'])
            assert entered.wait(20)
            try:
                row=c.call('inspect',member_id='extra_0',source_offset=0)
                saved=c.call('interpret',member_id='extra_0',expected_revision=head,command_id='comment.edit',
                    context=row['commands']['context'],parameters={'text':'Foreground survives frozen proof.'},
                    evidence={'reason':'Real disjoint save while immutable verification is gated.',
                              'evidence_refs':[row['locator']['row_key']]})
                assert not pending.done()
            finally:release.set()
            proof=pending.result(timeout=30)
        assert proof['subject_revision']==head and saved['revision']!=head
        assert c.call('inspect',member_id='extra_0',source_offset=0)['comment']=='Foreground survives frozen proof.'
        with pytest.raises(OperationRefusal,match='stale_revision'):
            c.call('verify',scope='components',expected_revision=head,base_verification_id=proof['receipt_id'])
        current=c.call('verify',scope='components',expected_revision=saved['revision'],base_verification_id=proof['receipt_id'])
        assert current['affected_canonical_owners']==['extra_0']
        row=c.call('inspect',member_id='main',source_offset=0)
        changed=c.complete(c.call('interpret',member_id='main',expected_revision=row['revision'],
            command_id='target.custom_struct_field.add',context=row.get('target_context',{'kind':'target'}),
            parameters={'struct_name':'Pair','name':'new_field','offset':2,'size':2,'type':'WORD'},
            evidence={'reason':'Actual relevant source dependency changes after the proof.',
                      'evidence_refs':[row['locator']['row_key']]}),member_id='main')
        with pytest.raises(OperationRefusal,match='stale component evidence'):
            c.call('verify',scope='components',expected_revision=changed['revision'],base_verification_id=current['receipt_id'],
                component_verification_ids={'main':certificate_ids(f,proof)['main']})


def test_uncaptured_tool_keeps_legacy_fallback_but_refuses_component_reuse(tmp_path):
    from amiga_reversing.disasm import sealed_native
    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        plan=DiskSet.load(f['root'],project_root=ROOT)
        values,_,_=plan.recover(f['media_paths'])
        unavailable=ValueError('kernel-sealed media unavailable; keep mutable authority')
        with patch.object(sealed_native,'_ExecutableImage',side_effect=unavailable):
            with pytest.raises(OperationRefusal,match='kernel-sealed media unavailable'):
                c.call('verify',scope='components',expected_revision=head)
            output=tmp_path/'old-full-builder-member';output.mkdir()
            built,proof=plan._assemble_members(output,values,{'main'},vasm=ROOT/'tools/vasmm68k_mot.exe')
        assert built['main']==values['main']
        assert proof['main']['assembly_tools']['vasm']['authority']=='mutable_path_checked_v1'
        assert c.call('state')['revision']==head


def test_failed_final_assembly_guard_never_publishes_complete_set(tmp_path):
    from amiga_reversing.disasm import restoration_verification as rv
    import json
    original=DiskSet.assembly_inputs
    @contextlib.contextmanager
    def fail_after_assembly(plan,vasm,**kwargs):
        with original(plan,vasm,**kwargs) as assembly:
            yield assembly
        raise ValueError('deterministic final assembly binding refusal')
    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        head=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        with patch.object(DiskSet,'assembly_inputs',fail_after_assembly):
            with pytest.raises(OperationRefusal,match='final assembly binding refusal'):
                c.call('verify',scope='components',expected_revision=head)
        saved=[json.loads(p.read_bytes()) for p in rv._directory(f['target']).glob('*.json')]
        assert any(r.get('kind')=='current_definition_disk_member_build' for r in saved)
        assert not any(r.get('kind')=='current_definition_component_set' for r in saved)
        assert c.call('state')['revision']==head


@contextlib.contextmanager
def external_call_project(tmp_path, *, same_address_control=False):
    """A real JSR between two independent, non-overlapping canonical owners.

    This is not an alias or two identical address spaces. The caller's A0 seed
    is local; no existing definition imports the callee's effect contract.
    """
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    caller=' SECTION code,code\n ORG $1000\n jsr $3000.l\n move.w 2(a0),d0\n rts\n'
    callee=' SECTION code,code\n ORG $3000\n move.w 2(a0),d0\n rts\n'
    main,_=assemble_platform_source_text_with_c_backend('amiga-raw',caller,project_root=ROOT)
    overlay,_=assemble_platform_source_text_with_c_backend('amiga-raw',callee,project_root=ROOT)
    directory=Path(tempfile.mkdtemp(prefix='component_external_call_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name,
            main_data=main,main_text=caller,overlay_data=overlay,overlay_text=callee,
            return_offset=10,main_metadata=nominal_pair_metadata(),code_metadata=nominal_pair_metadata(),
            extra_owners=1 if same_address_control else 0,
            context_overrides={name:{'load_address':0x3000,'entrypoint':0x3000}
                               for name in ('overlay','extra_0')})
        yield {'root':directory,'target':directory.name,'media_paths':paths}
    finally:shutil.rmtree(directory,ignore_errors=True)


def preserving_a0_contract():
    return {'hunk':0,'callable_kind':'direct','entry_offset':0,'inputs':[],
            'effects':{'schema_version':1,'registers':{'state':'explicit','locations':[
                {'location':{'kind':'register','register':r,'width':4},
                 'effect':'preserved' if r=='A0' else 'clobbered'}
                for r in [*[f'D{i}' for i in range(8)],*[f'A{i}' for i in range(8)]]]},
                'memory':{'state':'unknown'},'escapes':{'state':'unknown'}},
            'note':'A0 preservation declared at this canonical callee only.'}


@pytest.mark.parametrize('foreign_shape',['flat','nested'])
def test_external_summary_target_cannot_be_silently_rebound(tmp_path,foreign_shape):
    with external_call_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        initial=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        row=c.call('inspect',member_id='main',source_offset=0)
        # Unsupported foreign ownership must not be discarded by conversion
        # into a local entry-0 summary, even when the local boundary is legal.
        entries=[{'command_id':'comment.edit','context':row['commands']['context'],
                  'parameters':{'text':'Must not commit on an unsupported foreign import.'}},
                 {'command_id':'target.function_summary.add','context':row['target_context'],
                  'parameters':{**preserving_a0_contract(),'canonical_owner':'overlay',
                                'owner_revision':initial['owners']['overlay']}}]
        if foreign_shape=='nested':
            entries[1]['parameters']={**preserving_a0_contract(),'call_site':0,'callee':{
                'canonical_owner':'overlay','entry_offset':0,'function_summary_id':'foreign'}}
        for e in entries:e['evidence']={'reason':'Exact external JSR target; unsupported foreign summary import.',
                                       'evidence_refs':[row['locator']['row_key']]}
        with pytest.raises(OperationRefusal,match='unsupported.*(parameter|import)|cross.owner'):
            c.complete(c.call('interpret_batch',member_id='main',expected_revision=initial['revision'],entries=entries),member_id='main')
        assert c.call('state')['revision']==initial['revision']
        with fresh_server() as (other,work):
            fresh=Session(other,f)
            assert fresh.call('state')['revision']==initial['revision']
            assert not fresh.call('inspect',member_id='main',source_offset=0)['comment']
        assert not any(work.values())


def test_external_canonical_call_cannot_claim_semantic_completeness(tmp_path,record_property):
    with external_call_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        initial=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        head=initial['revision']
        call=c.call('inspect',member_id='main',source_offset=0)
        consumer=c.call('inspect',member_id='main',source_offset=6)
        record_property('external_call',call['instructions']['items'])
        record_property('external_consumer',consumer['instructions']['items'])
        # Native transfer, not an absent optional diagnostics field: an external
        # call has no imported effect and cannot justify the pointee afterwards.
        assert '2(a0)' in consumer['instructions']['items'][0]['text'].lower()
        baseline=c.call('verify',scope='components',expected_revision=head)
        # Exact assembled bytes do not certify a project-wide semantic solve.
        assert baseline['analysis_scope']=='canonical_owner_local'
        assert baseline['cross_owner_semantic_completeness']=='not_verified'
        row=c.call('inspect',member_id='overlay',source_offset=0)
        changed=c.complete(c.call('interpret',member_id='overlay',expected_revision=head,
            command_id='target.function_summary.add',context=row['target_context'],
            parameters=preserving_a0_contract(),evidence={'reason':'Declared callee preservation is not a foreign caller import.',
                'evidence_refs':[row['locator']['row_key']]}),member_id='overlay')
        summaries=c.call('query',member_id='overlay',kind='definitions',path='policy/function_summaries')['items']
        assert len(summaries)==1 and summaries[0]['effects']['registers']==preserving_a0_contract()['effects']['registers']
        assert c.call('state')['owners']['main']==initial['owners']['main']
        after=c.call('inspect',member_id='main',source_offset=6)
        assert after['instructions']['items']==consumer['instructions']['items']
        proof=c.call('verify',scope='components',expected_revision=changed['revision'],
            base_verification_id=baseline['receipt_id'])
        assert proof['affected_canonical_owners']==['overlay']
        assert proof['analysis_scope']=='canonical_owner_local'
        assert proof['cross_owner_semantic_completeness']=='not_verified'
        with pytest.raises(OperationRefusal,match='stale component evidence'):
            c.call('verify',scope='components',expected_revision=changed['revision'],
                base_verification_id=baseline['receipt_id'],
                component_verification_ids={'overlay':certificate_ids(f,baseline)['overlay']})
        with pytest.raises(OperationRefusal,match='incomplete affected component evidence'):
            c.call('verify',scope='components',expected_revision=changed['revision'],
                base_verification_id=baseline['receipt_id'],component_verification_ids={})
        with fresh_server() as (other,work):
            reopened=Session(other,f)
            assert reopened.call('state')['revision']==changed['revision']
            assert reopened.call('inspect',member_id='main',source_offset=6)['instructions']['items']==consumer['instructions']['items']
            assert reopened.call('query',member_id='overlay',kind='definitions',path='policy/function_summaries')['items']==summaries
        assert not any(work.values())
        started=time.perf_counter()
        full=c.call('verify',expected_revision=changed['revision'])
        record_property('independent_full_oracle_seconds',time.perf_counter()-started)
        assert full['exact'] and full['current_owner_revisions']==c.call('state')['owners']
        assert full['cross_owner_semantic_completeness']=='not_verified'
        c.call('rollback',member_id='overlay',expected_revision=changed['revision'],action_id=changed['action']['action_id'])
        assert c.call('state')['revision']==head


@pytest.mark.parametrize('rival',['caller_note','callee_summary'])
def test_external_callee_edit_overlap_and_real_conflict(tmp_path,rival,record_property):
    from threading import Event
    from amiga_reversing.tools import definition_checkpoint as dc
    with external_call_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        initial=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        row=c.call('inspect',member_id='overlay',source_offset=0)
        evidence={'reason':'Callee-local effect with a real external caller; no global import inferred.',
                  'evidence_refs':[row['locator']['row_key']]}
        entered,release=Event(),Event();calls=[];native=dc.reconcile_artifact
        def gated(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:
                entered.set();assert release.wait(20),'foreground did not progress during callee analysis'
            return native(*args,**kwargs)
        with patch.object(dc,'reconcile_artifact',gated):
            pending=c.call('interpret',member_id='overlay',expected_revision=initial['revision'],
                command_id='target.function_summary.add',context=row['target_context'],
                parameters=preserving_a0_contract(),evidence=evidence)
            assert pending.get('pending') and entered.wait(20)
            started=time.perf_counter()
            try:
                call=c.call('inspect',member_id='main',source_offset=6)
                assert '2(a0)' in call['instructions']['items'][0]['text'].lower()
                if rival=='caller_note':
                    changed=c.call('interpret',member_id='main',expected_revision=call['revision'],
                        command_id='comment.edit',context=call['commands']['context'],
                        parameters={'text':'External call remains unresolved during callee-local propagation.'},
                        evidence={'reason':'Independent caller note while callee-local analysis waits.',
                                  'evidence_refs':[call['locator']['row_key']]})
                    assert not changed.get('pending')
                else:
                    competing={**preserving_a0_contract(),'note':'Competing callee contract.'}
                    for effect in competing['effects']['registers']['locations']:
                        if effect['location']['register']=='A0':effect['effect']='clobbered'
                    changed=c.complete(c.call('interpret',member_id='overlay',expected_revision=call['revision'],
                        command_id='target.function_summary.add',context=row['target_context'],
                        parameters=competing,evidence=evidence),member_id='overlay')
                assert not release.is_set()
            finally:
                record_property('foreground_completed_before_release_seconds',time.perf_counter()-started)
                release.set()
            if rival=='caller_note':
                saved=c.complete(pending,member_id='overlay')
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                expected=preserving_a0_contract()['effects']
            else:
                with pytest.raises(OperationRefusal) as refusal:c.complete(pending,member_id='overlay')
                assert refusal.value.payload['outcome']=='conflict'
                expected=competing['effects']
        with fresh_server() as (other,work):
            fresh=Session(other,f)
            assert fresh.call('query',member_id='overlay',kind='definitions',path='policy/function_summaries')['items'][0]['effects']==expected
            if rival=='caller_note':
                assert fresh.call('inspect',member_id='main',source_offset=6)['comment']=='External call remains unresolved during callee-local propagation.'
            assert '2(a0)' in fresh.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text'].lower()
        assert not any(work.values())


def clean_canonical_semantics(c,owner='main'):
    """Existing clean full solver, not a field/text expectation or local shim.

    This currently covers the no-import baseline. Imported cases must supply
    the same authenticated canonical-input provider to the full and accepted
    solvers once that boundary exists; saved derived decisions are not an oracle.
    """
    from tests.test_restore_region_disk import selected
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.disasm import restoration_append
    if restoration_append.installed(c.fixture['root']):
        from amiga_reversing.tools import definition_resources as resources
        with resources.operation():
            current=restoration_append.open_current(c.fixture['root'],{'member_id':owner,'media_paths':c.fixture['media_paths']},ROOT)
            saved=current.document();original=current.original
    else:
        _,current=selected(c.fixture,owner)
        saved=current.document();original=current.original
    clean,artifact,_=dc.migrate(original,saved['policy'],member=owner,
        source_revision='independent-canonical-callable-oracle',
        load_address=saved['context']['load_address'],entry_address=saved['context']['entry_address'],
        capture_source_definitions=True,
        **({'disk_owner_binding':saved['disk_owner_binding']} if 'disk_owner_binding' in saved else {}))
    with contextlib.closing(artifact):text,_=artifact.inline_source_text_with_profile()
    for name in ('source_globals','source_selections','source_presentation'):
        assert saved[name]==clean[name],f'clean full semantic oracle differs: {name}'
    from tests.restore_workflow.cases import assert_control_definition_equivalence
    assert_control_definition_equivalence(saved['definitions'],clean['definitions'])
    assert sorted(__import__('json').dumps(r,sort_keys=True) for r in saved['source_dependencies']['rows'])==sorted(
        __import__('json').dumps(r,sort_keys=True) for r in clean['source_dependencies']['rows'])
    return text


@contextlib.contextmanager
def require_coupled_project_publication(f,base):
    """Test observer at the real atomic HEAD replacement, not a job result."""
    import os,json
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    real_replace=os.replace
    observed={'foreground_main':base['owners']['main'],'coupled_roots':[]}
    def observe_replace(source,destination):
        if Path(destination)==f['root']/'.restore-current'/'HEAD':
            root=f['root']/'.restore-current';raw=Path(source).read_bytes()
            if raw.lstrip().startswith(b'{'):
                from amiga_reversing.tools.definition_root_selection import RootPin,RootSelection,read_snapshot
                envelope=json.loads(raw)
                if envelope.get('schema')=='restore-append-primary-v2':
                    from amiga_reversing.tools.definition_append_store import AppendStore,Extent
                    store=AppendStore(root);tree,history=store.state(raw);pin=store.pin(tree)
                    committed=store.get(history,'S/'+pin.snapshot)
                    assert committed=={'pin':pin.record(),'tree':tree.row()},'candidate has no committed exact selection'
                    owners={name:store.subtree(tree,name+'\x1f').meaning.hex() for name in base['owners']}
                    assert set(store.get(tree,'@subject')['owners'])==set(owners)
                    revision=pin.revision;manifest=None
                else:
                    assert envelope.get('schema')=='restore-root-selection-v1','publication observer needs the actual backend root adapter'
                    pin=RootPin.read(envelope['current'])
                    assert RootSelection(root).resolve(pin,head=envelope)==pin
                    revision=pin.revision;manifest=json.loads(read_snapshot(root,pin))
            else:
                revision=raw.decode().strip()
                manifest=json.loads((root/(revision+'.json')).read_text())
            if manifest is not None:owners=OwnerIndex(f['root']/'.restore-current',manifest['owners'])
            if owners['overlay']!=base['owners']['overlay']:
                assert owners['main']!=observed['foreground_main'],'callee published before dependent caller'
                observed['coupled_roots'].append(revision)
    def atomic_replace(source,destination,*args,**kwargs):
        if Path(destination)==f['root']/'.restore-current'/'HEAD':
            # This is independent test evidence about the pending root, not
            # an input consumed by the writer after its final fresh guard.
            # Authenticate it completely before performing the real replace.
            from amiga_reversing.tools import definition_resources as resources
            with resources.detached_operation():observe_replace(source,destination)
        return real_replace(source,destination,*args,**kwargs)
    with patch.object(os,'replace',atomic_replace):yield observed


@pytest.mark.parametrize('rival',['caller_note','caller_type'])
def test_one_callee_edit_retracts_foreign_caller_and_previous_certificate(tmp_path,record_property,rival):
    return canonical_multi_owner_scene(tmp_path,record_property,rival)


def canonical_multi_owner_scene(tmp_path,record_property,rival,*,backend=None,full_oracle=True):
    """Required RED gate: refusal is safe but does not satisfy propagation.

    The explicit import extends the existing callable-definition family. It
    identifies the real canonical callee, never an invented local entry/label.
    All later assertions remain required if admission becomes supported.
    """
    from threading import Event
    from amiga_reversing.tools import definition_checkpoint as dc
    with external_call_project(tmp_path,same_address_control=True) as f,real_server() as origin:
        if backend is not None:f={**f,'storage_backend':backend}
        session_type=Session
        if backend=='append-first':
            from tests.test_restore_append_region_frontier import Client as session_type
        c=session_type(origin,f)
        accepted=[]
        if backend=='append-first':
            # One fresh project, then real owner selection. Support an atomic
            # all-owner admission or an explicit normal membership admission;
            # never demand re-admission of an owner already accepted.
            state=c.call('state',migrate_current_definitions=True,
                member_id='main',media_paths=f['media_paths'])
            assert state.get('storage_backend')=='append-first'
            accepted.append('main')
            for owner in ('overlay','extra_0','palette'):
                selection_error=None
                try:selected=c.call('state',member_id=owner,media_paths=f['media_paths'])
                except OperationRefusal as selection:
                    selection_error=str(selection)
                    try:
                        selected=c.call('state',migrate_current_definitions=True,
                            member_id=owner,media_paths=f['media_paths'])
                    except OperationRefusal as error:
                        unchanged=c.call('state',member_id='main',media_paths=f['media_paths'])['revision']==state['revision']
                        record_property('multi_owner_first_blocker',{'stage':'canonical owner admission',
                            'owner':owner,'accepted_before_refusal':accepted,'error':str(error),
                            'selected_owner_read_error':selection_error,'head_unchanged':unchanged,
                            'unexecuted':['actual imported caller change','atomic coupled root',
                                'unrelated owner control','stale/wrong/omitted component evidence',
                                'two-client overlap and conflict','cold reopen and selective inverse',
                                'exact historical export and independent full media bytes']})
                        pytest.fail('REQUIRED_APPEND_MULTI_OWNER: normal admission refused '+owner+': '+str(error))
                accepted.append(owner);state=selected
            admitted=c.call('state')
            assert set(accepted)<=set(admitted['owners']),'accepted owner membership missing from project state'
            assert all(isinstance(admitted['owners'][owner],str) and len(admitted['owners'][owner])==64 for owner in accepted)
            assert admitted['owners']['main']!=admitted['owners']['overlay']!=admitted['owners']['extra_0']
        else:
            admitted=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        record_property('multi_owner_fixture',{'backend':backend or 'components',
            'caller':'main','callee':'overlay','isolated_same_address':'extra_0',
            'unrelated_data':'palette','call_site':0,'consumer_site':6,
            'fixture':'public synthetic independently assembled DOS/NDOS inputs',
            'identity_rule':'not selected or tested by this scene'})
        def summary(owner,contract,pending=False):
            row=c.call('inspect',member_id=owner,source_offset=0)
            saved=c.call('interpret',member_id=owner,expected_revision=row['revision'],
                command_id='target.function_summary.add',context=row['target_context'],parameters=contract,
                evidence={'reason':'Explicit canonical callable definition for the static external JSR.',
                          'evidence_refs':[row['locator']['row_key']]})
            return saved if pending else c.complete(saved,member_id=owner)
        defined=summary('overlay',preserving_a0_contract())
        # Deliberately identical callee bytes, summary and runtime address in
        # another canonical owner. It cannot supply the selected owner's proof.
        summary('extra_0',preserving_a0_contract())
        assert '2(a0)' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text'].lower()
        assert 'Pair_second(a0)' not in clean_canonical_semantics(c)
        request={'hunk':0,'callable_kind':'import','call_site':0,
                 'callee':{'canonical_owner':'overlay','entry_offset':0,
                           'function_summary_id':defined['action']['function_summary']['function_summary_id']}}
        record_property('required_callable_import',request)
        without_import_state=c.call('state');without_import=without_import_state['revision']
        began=time.perf_counter()
        try:imported=summary('main',request)
        except OperationRefusal as refused:
            record_property('first_blocker',str(refused))
            record_property('unexecuted_checks',['foreign caller add/retraction','clean imported-input oracle',
                'atomic two-owner publication','independent foreground composition','stale caller certificate',
                'same-address wrong-owner certificate','material caller dependency conflict','fresh imported reopen','coupled inverse','import inverse','frozen byte oracle'])
            pytest.fail('required canonical callable import is unsupported; semantic completeness remains RED: '+str(refused))
        record_property('callable_import_durable_seconds',time.perf_counter()-began)
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        assert 'Pair_second(a0)' in clean_canonical_semantics(c)
        before_unrelated=c.call('state');unrelated=preserving_a0_contract()
        for effect in unrelated['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        unrelated_change=summary('extra_0',unrelated)
        assert c.call('state')['owners']['main']==before_unrelated['owners']['main']
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        base=c.call('state');proof=c.call('verify',scope='components',expected_revision=base['revision'])
        clobber=preserving_a0_contract()
        for effect in clobber['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        entered,release=Event(),Event();calls=[];native=dc.reconcile_artifact
        def gated(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:
                entered.set();assert release.wait(20),'foreground blocked by canonical callee propagation'
            return native(*args,**kwargs)
        with patch.object(dc,'reconcile_artifact',gated),require_coupled_project_publication(f,base) as publication:
            pending=summary('overlay',clobber,pending=True)
            assert pending.get('pending') and entered.wait(20)
            assert c.call('state')['owners']==base['owners'],'proposal exposed a partial project revision'
            began=time.perf_counter()
            try:
                row=c.call('inspect',member_id='main',source_offset=6)
                if rival=='caller_note':
                    note=c.call('interpret',member_id='main',expected_revision=row['revision'],command_id='comment.edit',
                        context=row['commands']['context'],parameters={'text':'Independent note during foreign callee propagation.'},
                        evidence={'reason':'Lexical observation is independent of the changed callable effect.',
                                  'evidence_refs':[row['locator']['row_key']]})
                    assert not note.get('pending')
                else:
                    foreground=c.complete(c.call('interpret',member_id='main',expected_revision=row['revision'],
                        command_id='target.custom_struct_field.rename',context=row['target_context'],
                        parameters={'struct_name':'Pair','offset':2,'name':'foreground_second'},
                        evidence={'reason':'Actual caller layout dependency changes while its callee update waits.',
                                  'evidence_refs':[row['locator']['row_key']]}),member_id='main')
                publication['foreground_main']=(note if rival=='caller_note' else foreground)['owner_revision']
                assert not release.is_set()
            finally:
                record_property('foreground_completed_before_release_seconds',time.perf_counter()-began)
                release.set()
            if rival=='caller_type':
                with pytest.raises(OperationRefusal) as conflict:c.complete(pending,member_id='overlay')
                assert conflict.value.payload['outcome']=='conflict'
                assert publication['coupled_roots']==[]
                assert c.call('state')['revision']==foreground['revision']
                assert c.call('state')['owners']['overlay']==base['owners']['overlay']
                assert 'foreground_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
                assert 'foreground_second' in clean_canonical_semantics(c)
                with fresh_server() as (other,work):
                    fresh=Session(other,f)
                    assert fresh.call('state')['revision']==foreground['revision']
                    assert 'foreground_second' in fresh.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
                assert not any(work.values())
                return
            changed=c.complete(pending,member_id='overlay')
            assert len(publication['coupled_roots'])==1,'semantic update must publish one coupled project root'
        after=c.call('state')
        assert after['owners']['main']!=base['owners']['main']
        assert after['owners']['overlay']!=base['owners']['overlay']
        assert after['owners']['extra_0']==base['owners']['extra_0']
        assert after['owners']['palette']==base['owners']['palette']
        observed=c.call('inspect',member_id='main',source_offset=6)
        assert 'Pair_second' not in observed['instructions']['items'][0]['text']
        assert '2(a0)' in observed['instructions']['items'][0]['text'].lower()
        assert observed['comment']=='Independent note during foreign callee propagation.'
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        assert 'Pair_second(a0)' not in clean_canonical_semantics(c)
        updated=c.call('verify',scope='components',base_verification_id=proof['receipt_id'],expected_revision=after['revision'])
        assert updated['affected_canonical_owners']==['main','overlay']
        exact=updated['changed_component_receipts']
        for records in ({'overlay':exact['overlay']},
                        {**exact,'main':certificate_ids(f,proof)['main']},
                        {**exact,'overlay':certificate_ids(f,proof)['extra_0']}):
            with pytest.raises(OperationRefusal,match='incomplete affected|stale component'):
                c.call('verify',scope='components',base_verification_id=proof['receipt_id'],
                    expected_revision=after['revision'],component_verification_ids=records)
        with fresh_server() as (other,work):
            reopened=session_type(other,f)
            assert reopened.call('state')['revision']==after['revision']
            assert reopened.call('inspect',member_id='main',source_offset=6)['instructions']['items']==observed['instructions']['items']
            assert reopened.call('inspect',member_id='main',source_offset=6)['comment']==observed['comment']
        assert not any(work.values())
        frozen_export=None;full=None
        if full_oracle:
            started=time.perf_counter();full=c.call('verify',expected_revision=after['revision'])
            record_property('independent_full_oracle_seconds',time.perf_counter()-started)
            assert full['exact'] and full['current_owner_revisions']==after['owners']
            frozen_export=c.call('export',revision=after['revision'])['package']
            files=validate_source_package(frozen_export)
            assert {name for name in files if name.endswith('.s')}=={'main.s','overlay.s','extra_0.s','palette.s'}
        record_property('multi_owner_completed_before_inverse',{'backend':backend or 'components',
            'atomic_roots':len(publication['coupled_roots']),'affected_owners':updated['affected_canonical_owners'],
            'unrelated_owner_unchanged':after['owners']['extra_0']==base['owners']['extra_0'],
            'frozen_full_oracle':full,'frozen_package_sha256':frozen_export['sha256'] if frozen_export else None,
            'cold_source_and_reference_readback':True,'stale_wrong_omitted_evidence_refused':True})
        restored=c.call('rollback',member_id='overlay',expected_revision=after['revision'],action_id=changed['action']['action_id'])
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        assert c.call('inspect',member_id='main',source_offset=6)['comment']==observed['comment']
        assert 'Pair_second(a0)' in clean_canonical_semantics(c)
        c.call('rollback',member_id='main',expected_revision=restored['revision'],action_id=note['action']['action_id'])
        inverse_state=c.call('state')
        if inverse_state['revision']!=base['revision']:
            from amiga_reversing.disasm import restoration_current_disk as disk_current
            from amiga_reversing.tools.definition_projects import ProjectDefinitions
            project,values,_=disk_current._open(f['root'],{},ROOT)
            old_project=ProjectDefinitions.open(f['root']/'.restore-current',f['root'],ROOT,revision=base['revision'])
            differences={}
            for owner,old_revision in base['owners'].items():
                if inverse_state['owners'][owner]==old_revision:continue
                source=project.plan._member_source(owner,values).path
                old_document=old_project.open_owner(owner,source).document()
                new_document=project.open_owner(owner,source).document()
                changed={key for key in old_document.keys()|new_document.keys()
                         if dc.canonical(old_document.get(key))!=dc.canonical(new_document.get(key))}
                differences[owner]={'top_level':sorted(changed),
                    'nested':{key:[child for child in old_document.get(key,{}).keys()|new_document.get(key,{}).keys()
                                  if dc.canonical(old_document.get(key,{}).get(child))!=dc.canonical(new_document.get(key,{}).get(child))]
                              for key in changed if isinstance(old_document.get(key),dict) and isinstance(new_document.get(key),dict)}}
            record_property('multi_owner_inverse_mismatch',{'expected':base['revision'],'actual':inverse_state['revision'],
                'expected_owners':base['owners'],'actual_owners':inverse_state['owners'],'differences':differences})
        assert inverse_state['revision']==base['revision'],'exact selective project inverse differs'
        import_inverse=c.call('rollback',member_id='main',expected_revision=base['revision'],action_id=imported['action']['action_id'])
        preserved=c.call('state')
        assert preserved['owners']['main']==without_import_state['owners']['main']
        assert preserved['owners']['overlay']==without_import_state['owners']['overlay']
        assert preserved['owners']['extra_0']==base['owners']['extra_0'],'import inverse discarded unrelated owner edit'
        assert '2(a0)' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text'].lower()
        c.call('rollback',member_id='extra_0',expected_revision=import_inverse['revision'],action_id=unrelated_change['action']['action_id'])
        assert c.call('state')['revision']==without_import
        assert 'Pair_second(a0)' not in clean_canonical_semantics(c)
        if frozen_export is not None:
            with fresh_server() as (other,work):
                reopened=session_type(other,f)
                assert reopened.call('export',revision=after['revision'])['package']==frozen_export
            assert not any(work.values())
        record_property('multi_owner_positive_checks',{'backend':backend or 'components',
            'distinct_accepted_owners':['main','overlay','extra_0','palette'],
            'actual_coupled_roots':len(publication['coupled_roots']),
            'affected_owners':updated['affected_canonical_owners'],
            'unrelated_owner_unchanged':after['owners']['extra_0']==base['owners']['extra_0'],
            'frozen_media_exact':full['exact'] if full else 'unexecuted diagnostic','historical_export_after_inverse':frozen_export is not None,
            'selective_inverse_preserved_unrelated_owner':True,'identity_rule':'pending; not asserted'})


def test_native_callable_interface_cannot_substitute_a_foreign_section(tmp_path,record_property):
    """Existing native API rejects pretend foreign coordinates, not all input.

    This passing control pins the missing interface; it does not qualify an
    external callable edit or a cross-owner semantic reference.
    """
    import copy,json
    from tests.test_restore_region_disk import selected
    from amiga_reversing.tools import definition_checkpoint as dc
    with external_call_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        _,current=selected(f);document=current.document()
        for hunk,offset,message in [(0,0,None),(1,0,'hunk is out of range'),
                                   (0,0x2000,'entry offset is out of range')]:
            policy=copy.deepcopy(document['policy'])
            policy['function_summaries']=[{**preserving_a0_contract(),'results':[],'context_name':'',
                'hunk':hunk,'entry_offset':offset,'function_summary_id':'native-interface-control'}]
            started=time.perf_counter()
            def full():return dc.migrate(current.original,policy,member='main',
                source_revision='native-callable-interface-control',load_address=0x1000,
                entry_address=0x1000,capture_source_definitions=True)
            if message:
                with pytest.raises(ValueError,match=message):full()
                result={'refusal':message}
            else:
                clean,artifact,_=full()
                with contextlib.closing(artifact):text,_=artifact.inline_source_text_with_profile()
                assert 'Pair_second(a0)' not in text
                calls=[json.loads(r['semantic_inputs_json']) for r in clean['source_dependencies']['rows'] if r['kind']==13]
                assert len(calls)==1 and calls[0]['consumer']==0
                assert calls[0]['target_known'] is False and calls[0]['summary_id'] is None
                assert calls[0]['register_state']==calls[0]['memory_state']==calls[0]['escape_state']==0
                result={'metadata_accepted':True,'external_target_known':False,'caller_field':False}
            record_property(f'native_interface_{hunk}_{offset}',{**result,'seconds':time.perf_counter()-started})


def test_coupled_publication_observer_detects_real_partial_head_attempt(tmp_path):
    """Observer control only: inject a required pair, not a supported import.

    An unrelated real foreground save is allowed. The ordinary callee-only
    writer then supplies the intentionally invalid candidate and must trip the
    same observer used by the red semantic gate before HEAD becomes visible.
    """
    with external_call_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f)
        base=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        with require_coupled_project_publication(f,base) as publication:
            row=c.call('inspect',member_id='main',source_offset=6)
            note=c.call('interpret',member_id='main',expected_revision=row['revision'],command_id='comment.edit',
                context=row['commands']['context'],parameters={'text':'Permitted independent publication.'},
                evidence={'reason':'Publication observer must not reject unrelated roots.',
                          'evidence_refs':[row['locator']['row_key']]})
            publication['foreground_main']=note['owner_revision']
            row=c.call('inspect',member_id='overlay',source_offset=0)
            with pytest.raises(OperationRefusal,match='callee published before dependent caller'):
                c.complete(c.call('interpret',member_id='overlay',expected_revision=row['revision'],
                    command_id='target.function_summary.add',context=row['target_context'],
                    parameters=preserving_a0_contract(),evidence={'reason':'Intentional negative publication candidate.',
                        'evidence_refs':[row['locator']['row_key']]}),member_id='overlay')
            assert publication['coupled_roots']==[]
        assert c.call('state')['revision']==note['revision']
        assert c.call('state')['owners']['overlay']==base['owners']['overlay']
        with fresh_server() as (other,work):
            fresh=Session(other,f)
            assert fresh.call('state')['revision']==note['revision']
            assert fresh.call('inspect',member_id='main',source_offset=6)['comment']=='Permitted independent publication.'
        assert not any(work.values())


def install_canonical_import(c,owner='overlay'):
    row=c.call('inspect',member_id=owner,source_offset=0)
    defined=c.complete(c.call('interpret',member_id=owner,expected_revision=row['revision'],
        command_id='target.function_summary.add',context=row['target_context'],parameters=preserving_a0_contract(),
        evidence={'reason':'Explicit declared preservation at an authenticated canonical entry.',
                  'evidence_refs':[row['locator']['row_key']]}),member_id=owner)
    row=c.call('inspect',member_id='main',source_offset=0)
    imported=c.complete(c.call('interpret',member_id='main',expected_revision=row['revision'],
        command_id='target.function_summary.add',context=row['target_context'],
        parameters={'hunk':0,'callable_kind':'import','call_site':0,'callee':{
            'canonical_owner':owner,'entry_offset':0,'function_summary_id':defined['action']['function_summary']['function_summary_id']}},
        evidence={'reason':'Canonical callee identity and real external call site.',
                  'evidence_refs':[row['locator']['row_key']]}),member_id='main')
    return defined,imported


def test_canonical_import_same_address_identity_and_unresolved_refusals(tmp_path):
    import copy
    from tests.test_restore_region_disk import selected
    with external_call_project(tmp_path,same_address_control=True) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        defined,imported=install_canonical_import(c)
        row=c.call('inspect',member_id='extra_0',source_offset=0)
        other=c.complete(c.call('interpret',member_id='extra_0',expected_revision=row['revision'],
            command_id='target.function_summary.add',context=row['target_context'],parameters=preserving_a0_contract(),
            evidence={'reason':'Identical bytes/address/interface in a different canonical owner.',
                      'evidence_refs':[row['locator']['row_key']]}),member_id='extra_0')
        project,current=selected(f)
        document=current.document();forged=copy.deepcopy(document)
        call=next(r for r in forged['policy']['function_summaries'] if r['callable_kind']=='import')
        call['callee']['canonical_owner']='extra_0'
        # The same atomic writer must reject a mismatched canonical read set,
        # even though original bytes, entry, runtime address and effects match.
        from amiga_reversing.disasm.restoration_current_semantics import _reseal
        from amiga_reversing.tools import definition_checkpoint as dc,source_definition_records as sr
        forged=_reseal(forged)
        artifact,captured,_=dc.reconcile_artifact(forged,current.original)
        with contextlib.closing(artifact):forged=sr.capture_source_definitions(forged,artifact,captured)
        forged=_reseal(forged)
        with pytest.raises(ValueError,match='dependency_conflict.*canonical callable'):
            current.prepare_update(forged).commit()
        assert c.call('state')['revision']==other['revision']
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        clobber=preserving_a0_contract()
        for r in clobber['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        before_rival=c.call('state')['owners']['main']
        row=c.call('inspect',member_id='extra_0',source_offset=0)
        rival=c.complete(c.call('interpret',member_id='extra_0',expected_revision=row['revision'],
            command_id='target.function_summary.add',context=row['target_context'],parameters=clobber,
            evidence={'reason':'A same-address independent callee must not supply the selected import.',
                      'evidence_refs':[row['locator']['row_key']]}),member_id='extra_0')
        assert c.call('state')['owners']['main']==before_rival
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        # Absence and unproved typed effects refuse before either owner moves.
        head=c.call('state')['revision'];row=c.call('inspect',member_id='overlay',source_offset=0)
        with pytest.raises(OperationRefusal,match='contract absent'):
            c.complete(c.call('interpret',member_id='overlay',expected_revision=head,
                command_id='target.function_summary.remove',context=row['target_context'],
                parameters={'function_summary_id':defined['action']['function_summary']['function_summary_id']},
                evidence={'reason':'No interface must never become a no-op call.',
                          'evidence_refs':[row['locator']['row_key']]}),member_id='overlay')
        assert c.call('state')['revision']==head
        typed={**preserving_a0_contract(),'inputs':[{'location':{'kind':'register','register':'A0','width':4},'struct_name':'Pair'}]}
        with pytest.raises(OperationRefusal,match='wider callable import'):
            c.complete(c.call('interpret',member_id='overlay',expected_revision=head,
                command_id='target.function_summary.add',context=row['target_context'],parameters=typed,
                evidence={'reason':'Foreign pointee/type namespaces are not inferred from equal names.',
                          'evidence_refs':[row['locator']['row_key']]}),member_id='overlay')
        assert c.call('state')['revision']==head
        with fresh_server() as (other,work):
            fresh=Session(other,f)
            assert fresh.call('state')['revision']==head
            assert 'Pair_second' in fresh.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        assert not any(work.values())


@pytest.mark.parametrize('authority',['mutable','sealed_media_tool_v1'])
def test_current_callable_session_retains_unrelated_inputs_and_composes_note(tmp_path,authority,record_property,monkeypatch):
    """Current normal session, component-only proof; no repeated disk rebuild."""
    from threading import Event
    from amiga_reversing.tools import definition_checkpoint as dc,definition_components as cc,definition_resources as resources
    immediate=cc.ObjectAccess.authenticate
    def explicit_only(access,root):
        assert resources.current() is None, 'normal coupled save used superseded immediate object authentication'
        return immediate(access,root)
    monkeypatch.setattr(cc.ObjectAccess,'authenticate',explicit_only)
    with external_call_project(tmp_path,same_address_control=True) as f,real_server() as origin:
        c=Session(origin,f);state=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])
        if authority!='mutable':c.call('state',input_authority=authority,expected_revision=state['revision'])
        began=time.perf_counter();defined,imported=install_canonical_import(c)
        record_property('initial_contract_and_import_seconds',time.perf_counter()-began)
        base=c.call('state')
        # Neither a lexical edit nor a summary's prose changes this imported
        # register interface or requires rebuilding the caller.
        row=c.call('inspect',member_id='overlay',source_offset=0)
        note=c.call('interpret',member_id='overlay',expected_revision=row['revision'],command_id='comment.edit',
            context=row['commands']['context'],parameters={'text':'Callee note independent of register effects.'},
            evidence={'reason':'Lexical state is not a caller contract input.','evidence_refs':[row['locator']['row_key']]})
        row=c.call('inspect',member_id='overlay',source_offset=0)
        prose=c.complete(c.call('interpret',member_id='overlay',expected_revision=row['revision'],
            command_id='target.function_summary.add',context=row['target_context'],
            parameters={**preserving_a0_contract(),'note':'Changed explanation; identical register contract.'},
            evidence={'reason':'Only actual semantic contract fields may invalidate the caller.',
                      'evidence_refs':[row['locator']['row_key']]}),member_id='overlay')
        assert c.call('state')['owners']['main']==base['owners']['main']
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        proof=c.call('verify',scope='components',expected_revision=prose['revision'])
        clobber=preserving_a0_contract()
        for r in clobber['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        entered,release=Event(),Event();calls=[];native=dc.reconcile_artifact
        original_media=Path(f['media_paths']['custom']).read_bytes()
        def held(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:
                entered.set();assert release.wait(30),'foreground failed while canonical propagation waited'
            return native(*args,**kwargs)
        try:
            with patch.object(dc,'reconcile_artifact',held),require_coupled_project_publication(f,c.call('state')) as publication:
                row=c.call('inspect',member_id='overlay',source_offset=0)
                began=time.perf_counter()
                pending=c.call('interpret',member_id='overlay',expected_revision=row['revision'],
                    command_id='target.function_summary.add',context=row['target_context'],parameters=clobber,
                    evidence={'reason':'One real callee effect changes the otherwise untouched caller operand.',
                              'evidence_refs':[row['locator']['row_key']]})
                record_property('foreground_dispatch_seconds',time.perf_counter()-began)
                assert entered.wait(30)
                if authority!='mutable':
                    Path(f['media_paths']['custom']).write_bytes(original_media[:-1]+bytes([original_media[-1]^1]))
                    with fresh_server() as (other,work):
                        with pytest.raises(OperationRefusal):Session(other,f).call('state')
                try:
                    began=time.perf_counter();row=c.call('inspect',member_id='main',source_offset=6)
                    record_property('foreground_browse_seconds',time.perf_counter()-began)
                    began=time.perf_counter()
                    foreground=c.call('interpret',member_id='main',expected_revision=row['revision'],command_id='comment.edit',
                        context=row['commands']['context'],parameters={'text':'Independent caller note survives.'},
                        evidence={'reason':'No semantic dependency on caller prose.','evidence_refs':[row['locator']['row_key']]})
                    record_property('foreground_note_durable_seconds',time.perf_counter()-began)
                    publication['foreground_main']=foreground['owner_revision']
                    assert not foreground.get('pending') and not release.is_set()
                finally:release.set()
                began=time.perf_counter();changed=c.complete(pending,member_id='overlay')
                record_property('post_release_durable_seconds',time.perf_counter()-began)
                assert len(publication['coupled_roots'])==1
                assert changed['job']['discarded_work']==changed['job']['retried_work']==0
                assert changed['commit_profile']['reconciled_components']==1
                record_property('coupled_work',{'owners':changed['commit_profile']['canonical_owners_prepared'],
                    'staging_attempts':changed['commit_profile']['immutable_staging_attempts'],
                    'reconciled_components':changed['commit_profile']['reconciled_components'],
                    'authenticated_component_bytes':changed['commit_profile']['authenticated_component_bytes'],
                    'native':{owner:{'instructions':v['ordinary_work']['accepted_cfg_input_instructions'],
                                     'materialized_rows':v['ordinary_work']['materialized_definition_rows']}
                              for owner,v in changed['job']['reconciliation']['owners'].items()}})
        finally:Path(f['media_paths']['custom']).write_bytes(original_media)
        assert '2(a0)' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text'].lower()
        assert 'Pair_second(a0)' not in clean_canonical_semantics(c)
        diff=c.call('query',kind='source_diff',member_id='main',base_revision=prose['revision'],revision=changed['revision'])
        assert [r['source_offset'] for r in diff['operands']]==[6]
        assert 'Pair_second' in diff['operands'][0]['before'] and diff['operands'][0]['after'] is None
        assert diff['semantic_analysis_runs']==diff['full_render_runs']==0
        exact=c.call('verify',scope='components',expected_revision=changed['revision'],base_verification_id=proof['receipt_id'])
        assert exact['affected_canonical_owners']==['main','overlay'] and exact['exact']
        with pytest.raises(OperationRefusal,match='stale component'):
            c.call('verify',scope='components',expected_revision=changed['revision'],base_verification_id=proof['receipt_id'],
                component_verification_ids={**exact['changed_component_receipts'],'main':certificate_ids(f,proof)['main']})
        restored=c.call('rollback',member_id='overlay',expected_revision=changed['revision'],action_id=changed['action']['action_id'])
        assert 'Pair_second' in c.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        assert c.call('inspect',member_id='main',source_offset=6)['comment']=='Independent caller note survives.'
        c.call('rollback',member_id='main',expected_revision=restored['revision'],action_id=foreground['action']['action_id'])
        assert c.call('state')['revision']==prose['revision']
        with fresh_server() as (other,work):
            fresh=Session(other,f)
            assert fresh.call('state')['revision']==prose['revision']
            assert 'Pair_second' in fresh.call('inspect',member_id='main',source_offset=6)['instructions']['items'][0]['text']
        assert not any(work.values())
