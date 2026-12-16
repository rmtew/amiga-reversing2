"""Declared runtime geometry through normal current Restore, not guest allocation."""
import shutil
import tempfile
from pathlib import Path

from amiga_reversing.disasm.binary_source import write_source_descriptor
from tests.restore_workflow.cases import OperationRefusal, check
from tests.restore_workflow.fixture import ROOT, fresh_server, project_fixture
from tests.test_bootstrap_layouts import build
from tests.test_runtime_allocation_plan import definition


def _exercise(parent,fixture,metadata,data,*,disk,temporary,unresolved=False):
    c=type(parent)(parent.origin,fixture);c.requests=parent.requests
    bindings={'member_id':'main'} if disk else {}
    state=c.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))
    if disk:
        state=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=state['revision'])
    head=state['revision'];source=c.call('export',revision=head)
    source=source['package'] if disk else source['source_text']
    def plan(**extra):
        return c.call('allocation_plan',expected_revision=head,**bindings,region_id='body',layout_id='diagnostic',**extra)
    result=plan()
    reference=build(temporary,metadata,data)
    try:
        clean=reference.runtime_allocation_plan('body','diagnostic')
        check(result['plan']==clean,'current planner differs from untimed clean analysis: '+repr((result['plan'],clean)))
        check(result['revision']==head and result['source_definitions_changed'] is False and result['runtime_observation'] is False,'plan lost immutable subject or invented runtime evidence')
        if unresolved:
            check(result['plan']['status']=='refused' and result['plan']['reason']=='unresolved_runtime_pointer_site','unknown pointer obligation was fabricated or lost')
        else:
            check(result['plan']['status']=='bounded_allocation_candidate','real declared allocation candidate absent')
            check(result['plan']['fixups']==[dict(source_section_index=0,source_offset=8,width=4,encoding='absolute_long_data',address_domain='runtime_only',region_offset=0,staged_value=0x7f0)],'known source pointer was not the actual native fixup')
            actual=plan(actual_base=0xf568)['plan']
            check(actual==reference.runtime_allocation_plan('body','diagnostic',0xf568),'returned-base geometry differs from clean planner')
            check(actual['status']=='actual_placement_valid','valid claimed base refused')
            regions=actual['layout']['items'][0]['regions']
            check(next(r for r in regions if r['region_id']=='body')['runtime_address']==0xf568,'actual declared placement is missing')
            refused=plan(actual_base=0x59e8)['plan']
            check(refused['status']=='refused' and refused['reason']=='unrelated_region_overlap','overlap was admitted')
    finally:reference.close()
    for invalid in ({'actual_base':True},{'actual_base':0x1000000},{'hidden_override':True}):
        try:plan(**invalid)
        except OperationRefusal:pass
        else:raise AssertionError('invalid or hidden plan options admitted')
    try:c.call('allocation_plan',expected_revision='f'*64,**bindings,region_id='body',layout_id='diagnostic')
    except OperationRefusal as error:check('stale' in str(error),'wrong stale failure')
    else:raise AssertionError('stale plan was accepted')
    if disk:
        other=c.call('allocation_plan',expected_revision=head,member_id='overlay',region_id='body',layout_id='diagnostic')
        check(other['plan']['status']=='refused' and other['plan']['reason']=='unknown_region_or_layout','independent overlay borrowed main owner policy')
        try:c.call('allocation_plan',expected_revision=head,member_id='return_view',region_id='body',layout_id='diagnostic')
        except OperationRefusal:pass
        else:raise AssertionError('partial linked view silently planned whole owner')
    after=c.call('export',revision=head)
    check(c.ready()['revision']==head and (after['package'] if disk else after['source_text'])==source,'read-only planning changed source/current definitions')
    with fresh_server() as (origin,work):
        reopened=type(c)(origin,fixture);reopened.requests=c.requests
        check(reopened.call('allocation_plan',expected_revision=head,**bindings,region_id='body',layout_id='diagnostic')['plan']==result['plan'],'plan changed on fresh process reopen')
    check(not any(work.values()),'planner reopen replayed history or rediscovered whole member')
    return {'mode':'disk' if disk else 'raw','unresolved':unresolved,'clean_equal':True,'fresh_equal':True,'readonly_source_exact':True}


def allocation_plans(parent):
    samples=[]
    with tempfile.TemporaryDirectory() as folder:
        for index,(disk,unresolved) in enumerate(((False,False),(True,False),(False,True))):
            private=Path(folder)/str(index);private.mkdir()
            data,metadata=definition(unresolved_value=0x800 if unresolved else None)
            metadata['memory_layouts'][0].update(placements=[],bootstrap_variant='native')
            metadata.pop('selected_memory_layout_id',None)
            for family in ('seeded_entities','target_equates','execution_views'):
                for ordinal,row in enumerate(metadata.get(family,[])):
                    row.update(seed_origin='manual_analysis',review_status='seeded',citation='Public declared allocation fixture.')
                    if family=='execution_views':row['name']='allocation_view_'+str(ordinal)
            # The native-only fixture accepts shorthand; the normal metadata
            # boundary requires complete authored provenance before admission.
            import json

            from amiga_reversing.disasm.target_metadata import (
                TargetMetadata,
                target_metadata_json_payload,
            )
            base=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
            TargetMetadata.from_dict(json.loads(json.dumps({**base,**metadata})))

            source=private/'fixture.s';source.write_text(' SECTION code,code\n ORG 0\n'+''.join(' DC.B '+','.join('$%02X'%b for b in data[i:i+16])+'\n' for i in range(0,len(data),16)))
            if not disk:
                with project_fixture(source_path=source,metadata_fields=metadata) as fixture:
                    write_source_descriptor(fixture['root'],{'kind':'raw_binary','path':str(fixture['original']),
                        'address_model':'runtime_absolute','load_address':0,'entrypoint':0,'code_start_offset':0})
                    samples.append(_exercise(parent,fixture,metadata,data,disk=False,temporary=private,unresolved=unresolved))
            else:
                from tests.test_disk_set import fixture as disk_fixture
                root=Path(tempfile.mkdtemp(prefix='restore_alloc_',dir=ROOT/'targets'));root.rmdir()
                try:
                    _,root,paths,_=disk_fixture(private,project_root=ROOT,target_name=root.name,main_text=source.read_text(),main_data=data,
                        return_offset=4,main_metadata=metadata,context_overrides={
                            'main':{'load_address':0,'entrypoint':0},'overlay':{'load_address':0,'entrypoint':0},
                            'return_view':{'load_address':4,'entrypoint':4}})
                    samples.append(_exercise(parent,{'root':root,'target':root.name,'media_paths':paths,'admission_member_id':'main'},metadata,data,disk=True,temporary=private))
                finally:shutil.rmtree(root,ignore_errors=True)
    return {'native_candidate_and_actual_geometry':True,'clean_agreement':True,'fresh_reopen':True,
            'readonly_and_exact_inverse':True,'scope_and_stale_refused':True,'samples':samples,
            'scope':'Canonical owner declared geometry only; no runtime allocator observation, patch or derived-image admission.'}
