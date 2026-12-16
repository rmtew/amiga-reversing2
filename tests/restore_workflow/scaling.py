from tests.restore_workflow.fixture import disk_session_fixture
"""Cold normal-entry scale scenarios. Original inputs are public synthetic bytes."""
import contextlib
import hashlib
import tempfile
import time
from pathlib import Path

from tests.restore_workflow.cases import ContractFailure, check, source
from tests.restore_workflow.fixture import (
    ROOT,
    fresh_server,
    nominal_pair_metadata,
    project_fixture,
    watch_ordinary_work,
)


from amiga_reversing.tools.definition_resources import scoped

@scoped
def clean_reference(session,fixture,*,disk=False):
    """Untimed independent full analysis, never an authoring prerequisite."""
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_checkpoint as dc
    with accepted_owner(fixture,member_id='main' if disk else None) as owner:
        document=owner.document();original=owner.original
    context=document['context']
    reference,artifact,_=dc.migrate(original,document['policy'],member=document['member'],
        source_revision='untimed-clean-reference',load_address=context['load_address'],
        entry_address=context['entry_address'],capture_source_definitions=True,
        **({'disk_owner_binding':document['disk_owner_binding']} if 'disk_owner_binding' in document else {}))
    with contextlib.closing(artifact):text=artifact.inline_source_text_with_profile()[0]
    actual=source(session)
    equal=actual.replace('\r\n','\n').endswith(text.replace('\r\n','\n'))
    facts={field:document[field]==reference[field] for field in ('source_globals','source_selections','source_presentation')}
    if not equal:
        import difflib
        detail=''.join(difflib.unified_diff(text.splitlines(True),actual.splitlines(True)))
        with tempfile.NamedTemporaryFile(prefix='restore-public-source-difference-',suffix='.txt',delete=False,mode='w') as output:output.write(detail)
    return {'source_equal':equal,'facts_equal':facts,'source_sha256':hashlib.sha256(text.encode()).hexdigest(),
            'limit':'Full clean oracle is untimed reference work, outside the ordinary edit path.'}


def export_tree(exported,*,disk=False):
    """Require the requested package, never substitute inline text for it."""
    from amiga_reversing.disasm.source_package import validate_source_package
    check(isinstance(exported.get('package'),dict),'requested packaged export is missing')
    package=exported['package'];files=validate_source_package(package)
    if not disk:
        entry=package['manifest']['source']
        check(entry==exported['filename'] and files[entry]==exported['source_text'].encode(),
              'packaged source differs from actual raw export')
    return {name:{'size':len(value),'sha256':hashlib.sha256(value).hexdigest()}
            for name,value in files.items()}


def _metadata_inventory(fixture,*,disk=False):
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools.definition_root_selection import RootPin
    with accepted_owner(fixture,member_id='main' if disk else None) as owner:
        manifest=owner.manifest
        # The descriptor inventory is authenticated metadata, never a payload
        # preload. Append bodies are independently observed by exact owner/key.
        chunks=[chunk for group in manifest['groups'].values() if group['kind']=='paged-list'
                for chunk in group['chunks'].values()]
        unrelated={chunk['sha256'] for chunk in chunks if chunk.get('start',0)>=6}
        unrelated_keys={owner.owner+'\x1fr\x1f'+chunk.group+'\x1f'+chunk.key
            for chunk in chunks if chunk.get('start',0)>=6 and hasattr(chunk,'key')}
        chunk_count=len(chunks)
        metadata_pin=owner.root_binding.record() if isinstance(owner.root_binding,RootPin) else owner.root_binding
        backend_sha256=manifest['header']['backend_sha256']
    return dict(unrelated=unrelated,unrelated_keys=unrelated_keys,chunk_count=chunk_count,metadata_pin=metadata_pin,backend_sha256=backend_sha256)


def _measure(parent,fixture,*,disk=False,authority=None,source_routing=None,read_sets=False):
    admitted=type(parent)(parent.origin,fixture)
    bindings={'member_id':'main'} if disk else {}
    admitted.phase='scale_admission'
    start=time.perf_counter()
    needs_migration=not (fixture['root']/'.restore-current'/'HEAD').exists()
    with watch_ordinary_work() as admission_work:
        check(source_routing is None or not disk,'source routing admission requires raw owner')
        initial=admitted.call('state',**({'migrate_current_definitions':True} if needs_migration or source_routing else {}),
            **({'source_routing':source_routing} if source_routing else {}),
            **({'media_paths':fixture['media_paths'],'member_id':'main'} if disk else {}))
        if source_routing:check(initial['admission']['source_routing']==source_routing,'source routing profile not admitted')
    opened_at=time.perf_counter()
    if authority is not None:
        check(disk,'explicit combined authority requires a disk project')
        admitted.call('state',input_authority=authority,expected_revision=initial['revision'])
    admission=time.perf_counter()-start
    metadata_started=time.perf_counter()
    inventory=_metadata_inventory(fixture,disk=disk)
    unrelated,unrelated_keys,chunk_count,metadata_pin,backend_sha256=(inventory[k] for k in ('unrelated','unrelated_keys','chunk_count','metadata_pin','backend_sha256'))
    metadata_observer_seconds=time.perf_counter()-metadata_started
    control={}
    with fresh_server(profile_scope='read_sets' if read_sets else True,scope_control=control) as (origin,statistics):
        session=type(parent)(origin,fixture);session.requests=parent.requests
        mark=control['mark'];session.phase='scale_cold_open';mark('cold_open')
        began=time.perf_counter();state=session.call('state',**bindings);cold=time.perf_counter()-began
        old_owners=state.get('owners')
        session.phase='case';mark('baseline')
        baseline=source(session)
        mark('browse');began=time.perf_counter();observed=session.call('inspect',source_offset=0,**bindings);browse=time.perf_counter()-began
        check('second' in observed['instructions']['items'][0]['text'],'baseline nominal field absent')
        mark('save');began=time.perf_counter()
        edit=session.call('interpret',expected_revision=observed['revision'],**bindings,
            command_id='target.custom_struct_field.remove',context=observed.get('target_context',{'kind':'target'}),
            parameters={'struct_name':'Pair','offset':2},
            evidence={'reason':'Fixed local semantic dependency; remove real field.',
                      'evidence_refs':[observed['locator']['row_key']]})
        foreground=time.perf_counter()-began
        saved=session.complete(edit,**bindings);durable=time.perf_counter()-began
        work=saved['job']['reconciliation']
        mark('changed_browse');actual=session.call('inspect',source_offset=0,**bindings)
        text=actual['instructions']['items'][0]['text']
        check('second' not in text and '2(a0)' in text,'field removal did not retract the actual operand')
        if disk:
            now=session.call('state')
            check(all(now['owners'][k]==v for k,v in old_owners.items() if k!='main'),'unrelated disk owner changed')
        mark('export');began=time.perf_counter()
        exported=session.call('export',**({} if disk else {'binary_assets':True}))
        export=time.perf_counter()-began
        check(exported['revision']==saved['revision'],'export did not pin saved revision')
        tree=export_tree(exported,disk=disk)
        mark('reference');began=time.perf_counter();oracle=clean_reference(session,fixture,disk=disk);reference=time.perf_counter()-began
        mark('undo');inverse=session.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**bindings)
        check(inverse['revision']==state['revision'],'inverse did not restore exact revision')
        mark('inverse_export');check(source(session)==baseline,'exact inverse failed')
    # A second fresh process proves the saved inverse, not just a resident view.
    with fresh_server() as (origin,ordinary):
        reopened=type(parent)(origin,fixture);reopened.requests=parent.requests
        check(source(reopened)==baseline,'inverse did not survive fresh process restart')
    check(not any(ordinary.values()),'inverse reopen replayed or performed discovery')
    return {'admission_seconds':admission,'source_routing':source_routing or 'default',
        'admission_detail':{'initial_migration':needs_migration,'open_or_migration_seconds':opened_at-start,
            'explicit_authority_seconds':admission-(opened_at-start),'work':admission_work,
            'metadata_observer_seconds':metadata_observer_seconds},
        'authority':{'requested':authority or 'mutable','input':state.get('input_authority',{'kind':'mutable'}),
            'tool':state.get('tool_authority',{'kind':'mutable'}),'backend_sha256':backend_sha256},
        'cold_reopen_seconds':cold,'foreground_seconds':foreground,
        'browse_seconds':browse,'durable_seconds':durable,'export_seconds':export,'reference_seconds':reference,
        'reconciliation':work,'forbidden_replay_work':{k:v for k,v in statistics.items() if k!='definition_scope'},'actual_scope':statistics['definition_scope'],'clean_reference':oracle,
        'fresh_inverse':True,'unrelated_owners_preserved':True,'admitted_chunk_count':chunk_count,
        'metadata_root_pin':metadata_pin,'unrelated_payload_keys':sorted(unrelated_keys),'unrelated_chunk_ids':sorted(unrelated),'source_sha256':hashlib.sha256(baseline.encode()).hexdigest(),'export_tree':tree}


def evaluate(samples,*,disk=False):
    """A fast dispatch or absent work counter can never qualify bounded work."""
    failures=[]
    required_forbidden={'whole_member_builds','checkpoint_discovery','history_replay_passes','decision_history_reads'}
    for sample in samples:
        forbidden=sample.get('forbidden_replay_work',{})
        if set(forbidden)!=required_forbidden or any(type(v) is not int or v!=0 for v in forbidden.values()):
            failures.append('ordinary_replay_or_discovery_not_zero')
        if sample['actual_scope'].get('__coverage__',{}).get('schema')!='restore-test-scope-v1':
            failures.append('work_instrumentation_unavailable')
        if not any(k.startswith('save:') and v.get('phase_entries') for k,v in sample['actual_scope'].items()):
            failures.append('save_phase_not_observed')
        work=sample['reconciliation'];ordinary=work.get('ordinary_work')
        if not sample['clean_reference'].get('source_equal') or sample['clean_reference'].get('facts_equal')!=dict.fromkeys(('source_globals', 'source_selections', 'source_presentation'), True):
            failures.append('clean_source_or_fact_mismatch')
        if not ordinary or ordinary.get('whole_owner_document_materialized') is not False:
            failures.append('whole_owner_document_materialized')
        if work.get('scope')=='whole_accepted_cfg_reconciliation':failures.append('whole_accepted_cfg_reconciliation')
        if not isinstance(ordinary,dict) or type(ordinary.get('decoded_instruction_visits')) is not int:
            failures.append('actual_solver_visit_counter_unavailable')
        for metric in ('copied_definition_bytes','dependency_nodes_visited'):
            if not isinstance(ordinary,dict) or type(ordinary.get(metric)) is not int or ordinary[metric]<0:
                failures.append(metric+'_unavailable')
        phases=sample['actual_scope']
        for phase,row in phases.items():
            if phase.startswith(('browse:','save:')) and set(row.get('object_hashes',{})) & set(sample['unrelated_chunk_ids']):
                failures.append('local_request_reads_unrelated_saved_chunks')
            if phase.startswith(('browse:','save:')) and set(row.get('append_body_keys',{})) & set(sample.get('unrelated_payload_keys',[])):
                failures.append('local_request_reads_unrelated_saved_payload')
            if phase.startswith('save:') and row.get('document_calls',0):failures.append('ordinary_save_materializes_document')
            if phase.startswith('save:') and row.get('image_hash_bytes_under_lock',0):failures.append('whole_image_hash_under_writer_lock')
        if disk:
            for phase,row in phases.items():
                if phase.startswith(('browse:','save:')) and any(n!='main' for n in row.get('owner_names',[])):
                    failures.append('local_request_opens_unrelated_owner')
                if phase.startswith(('browse:','save:')) and row.get('project_owner_revision_checks',0)>1:
                    failures.append('local_request_walks_all_project_owners')
                if phase.startswith(('browse:','save:')) and row.get('recoveries',0):
                    failures.append('ordinary_request_recovers_whole_disk')
    # All variants touch the same six-byte reader and one nominal field.
    # Compare work, not wall time or unrelated owner/input-size proxies.
    for metric in ('decoded_instruction_visits','dependency_nodes_visited','copied_definition_bytes'):
        values=[s['reconciliation'].get('ordinary_work',{}).get(metric) for s in samples]
        if values and all(type(v) is int for v in values) and max(values)!=min(values):
            failures.append(metric+'_grows_with_unrelated_input')
    return sorted(set(failures))


def raw_scale_source(mode,amount):
    text=' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n'
    roots=[];position=6
    if mode=='code':
        for _n in range(amount):
            roots.append(position);text+=' moveq #0,d1\n rts\n';position+=4
    else:
        for n in range(amount):
            target=(n+1)*0x4000
            text+=f' dcb.b {target-position},0\n moveq #0,d1\n rts\n'
            roots.append(target);position=target+4
    text+=' dc.w 0\n'
    metadata=nominal_pair_metadata()
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':a,'name':f'unrelated_{n}','seed_origin':'manual_analysis','review_status':'seeded','citation':'Public independent scale root.'} for n,a in enumerate(roots)]
    return text,metadata


def raw_scale(session,*,source_routing=None,read_sets=False):
    samples=[]
    with tempfile.TemporaryDirectory() as folder:
        for mode,amount in [('code',0),('code',64),('code',192),('chunks',2),('chunks',8)]:
            source_path=Path(folder)/'scaled.s'
            text,metadata=raw_scale_source(mode,amount);source_path.write_text(text)
            with project_fixture(source_path=source_path,metadata_fields=metadata) as fixture:
                sample=_measure(session,fixture,source_routing=source_routing,read_sets=read_sets)
                sample.update(mode=mode,unrelated=amount,original_bytes=len(fixture['raw']),
                              payload_sha256=hashlib.sha256(fixture['raw']).hexdigest())
                samples.append(sample)
    evidence={'samples':samples,'failed_work_requirements':evaluate(samples),
        'foreground_max_seconds':max(s['foreground_seconds'] for s in samples),
        'durable_max_seconds':max(s['durable_seconds'] for s in samples),
        'export_max_seconds':max(s['export_seconds'] for s in samples),
        'cold_reopen_max_seconds':max(s['cold_reopen_seconds'] for s in samples),
        'browse_max_seconds':max(s['browse_seconds'] for s in samples)}
    if evidence['failed_work_requirements']:raise ContractFailure('cold ordinary work is not bounded',evidence)
    return evidence


def disk_scale_samples(session,*,authorities=(None,)):
    import shutil

    from amiga_reversing.disasm.c_backend import (
        assemble_platform_source_text_with_c_backend,
    )
    from tests.test_disk_set import fixture as disk_fixture
    text=' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n'
    raw,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    with tempfile.TemporaryDirectory() as folder:
        variants=[('owners',n,None) for n in (0,8,32)]+[('media',0,n) for n in (2*901120,4*901120)]
        for ordinal,(mode,owners,size) in enumerate(variants):
            directory=Path(tempfile.mkdtemp(prefix='restore_scale_disk_',dir=ROOT/'targets'));directory.rmdir()
            try:
                tmp=Path(folder)/str(ordinal);tmp.mkdir()
                _,target,paths,_=disk_fixture(tmp,project_root=ROOT,target_name=directory.name,
                    main_data=raw,main_text=text,return_offset=4,main_metadata=nominal_pair_metadata(),
                    extra_owners=owners,image_size=size)
                fixture=disk_session_fixture(target,paths)
                media_identities={k:{'size':Path(p).stat().st_size,'sha256':hashlib.sha256(Path(p).read_bytes()).hexdigest()} for k,p in paths.items()}
                for authority in authorities:
                    sample=_measure(session,fixture,disk=True,authority=authority)
                    sample.update(mode=mode,unrelated_owners=owners,media_bytes=sum(v['size'] for v in media_identities.values()),media_identities=media_identities)
                    yield sample,fixture
            finally:shutil.rmtree(directory)


def disk_scale(session,*,authority=None):
    samples=[sample for sample,_ in disk_scale_samples(session,authorities=(authority,))]
    evidence={'samples':samples,'failed_work_requirements':evaluate(samples,disk=True),
        'foreground_max_seconds':max(s['foreground_seconds'] for s in samples),
        'durable_max_seconds':max(s['durable_seconds'] for s in samples),
        'export_max_seconds':max(s['export_seconds'] for s in samples),
        'cold_reopen_max_seconds':max(s['cold_reopen_seconds'] for s in samples),
        'browse_max_seconds':max(s['browse_seconds'] for s in samples)}
    if evidence['failed_work_requirements']:raise ContractFailure('disk ordinary work scales with unrelated input',evidence)
    return evidence
