"""Distinct retained definitions; no green from dispatch or legacy-only tests.

The definitions query below is an explicit required normal read of authored
current state, not an optional diagnostic. cff85898 does not yet implement it.
The source/native-consumer assertions remain separate from persisted records.
"""
import contextlib
import tempfile
from pathlib import Path

from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
from tests.restore_workflow.cases import (
    check,
    clean_reopen_agreement,
    mutate,
    source,
    undo,
)
from tests.restore_workflow.fixture import ROOT, fresh_server, project_fixture


def definition(session,path,identity):
    result=session.call('query',kind='definitions',path='policy/'+path)
    check(result.get('available') is True and isinstance(result.get('items'),list),'current definitions are unavailable, not an empty known set')
    rows=[r for r in result['items'] if all(r.get(k)==v for k,v in identity.items())]
    check(len(rows)==1,'authored definition does not have one current owner')
    return rows[0]


def persisted(session,path,identity,expected):
    current=definition(session,path,identity)
    check(all(current.get(k)==v for k,v in expected.items()),'saved current definition differs from the authored effect')
    rendered=source(session)
    with fresh_server() as (origin,work):
        reopened=type(session)(origin,session.fixture);reopened.requests=session.requests
        check(definition(reopened,path,identity)==current,'definition did not survive fresh process reopen')
        check(source(reopened)==rendered,'source changed across reopen')
    check(not any(work.values()),'ordinary definition reopen replayed or rediscovered analysis')
    return current


def act(session,command,parameters):
    # Reuse the real metadata codec to distinguish invalid test authoring from
    # an unsupported replacement route. It never saves or projects facts.
    target_catalog_manual_payload(command,parameters)
    return mutate(session,command,parameters)


def probe_constant(session,symbol,value):
    """Consume the exported constant using the existing assembler, not regex."""
    from amiga_reversing.disasm.c_backend import (
        assemble_platform_source_text_with_c_backend,
    )
    # Raw exports have one section. Keep the appended probe there; adding
    # a second section fails before the symbol/value assertion is exercised.
    text=source(session)+'\n DC.L '+symbol+'\n'
    actual,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    check(actual==session.fixture['raw']+int(value).to_bytes(4,'big'),'exported declaration has the wrong actual value')


def equates(session):
    before=source(session);actions=[]
    for command,args,name,value in [
        ('target.equate.add',{'name':'contract_rate','value':17},'contract_rate',17),
        ('target.equate.edit',{'name':'contract_rate','value':19},'contract_rate',19),
        ('target.equate.represent',{'name':'contract_rate','value':19,'value_representation':'binary'},'contract_rate',19),
        ('target.equate.rename',{'previous_name':'contract_rate','name':'renamed_rate'},'renamed_rate',19)]:
        result=act(session,command,args);actions.append(result['action'])
        persisted(session,'target_equates',{'name':name},{'value':value})
        probe_constant(session,name,value);clean_reopen_agreement(session)
    removed=act(session,'target.equate.remove',{'name':'renamed_rate'});actions.append(removed['action'])
    check('renamed_rate' not in source(session),'removed equate still emitted')
    for action in reversed(actions):undo(session,action)
    check(source(session)==before,'equate exact inverse failed')
    return {'value_probe':True,'fresh_definition_and_source':True,'exact_inverse':True}


def rsset(session):
    before=source(session);actions=[]
    for command,parameters,symbol,size in [
        ('target.rsset_region.add',{'offset':0,'symbol':'contract_slot','size':2},'contract_slot',2),
        ('target.rsset_region.edit',{'offset':0,'symbol':'contract_slot','size':4},'contract_slot',4),
        ('target.rsset_region.rename',{'offset':0,'symbol':'renamed_slot','size':4},'renamed_slot',4)]:
        changed=act(session,command,parameters);actions.append(changed['action'])
        persisted(session,'rsset_layout_regions',{'offset':0},{'symbol':symbol,'size':size})
        probe_constant(session,symbol,0);clean_reopen_agreement(session)
    deleted=act(session,'target.rsset_region.remove',{'offset':0});actions.append(deleted['action'])
    check('renamed_slot' not in source(session),'removed RSSET slot remains')
    for action in reversed(actions):undo(session,action)
    check(source(session)==before,'RSSET inverse lost layout/source')
    return {'width_and_symbol':True,'fresh_definition_and_source':True,'exact_inverse':True}


def layout_metadata(session):
    before=source(session)
    owner=act(session,'target.data_block.layout.create',{'layout_id':'contract_values','hunk':0,
        'source_start':28,'source_end':36,'name':'contract_values','default_unit':'word'})
    element=act(session,'target.data_block.element.set',{'layout_id':'contract_values','offset':0,'width':2,'kind':'scalar'})
    role=act(session,'target.data_block.layout.describe',{'layout_id':'contract_values','role':'Two consecutive public word pairs.'})
    persisted(session,'data_block_layouts',{'layout_id':'contract_values'},{'role':'Two consecutive public word pairs.'})
    renamed=act(session,'target.data_block.elements.rename',{'renames':[{'layout_id':'contract_values','offset':0,'name':'contract_first'}]})
    layout=definition(session,'data_block_layouts',{'layout_id':'contract_values'})
    check(any(e.get('offset')==0 and e.get('name')=='contract_first' for e in layout['elements']),'element name not stored at exact boundary')
    clean_reopen_agreement(session)
    for result in (renamed,role,element,owner):undo(session,result['action'])
    check(source(session)==before,'layout metadata inverse failed')
    return {'record_identity':True,'clean_reopen':True,'exact_inverse':True}


def element_reference(session):
    before=source(session)
    owner=act(session,'target.data_block.layout.create',{'layout_id':'contract_receiver','hunk':0,
        'source_start':40,'source_end':44,'name':'contract_receiver','default_unit':'long'})
    element=act(session,'target.data_block.element.set',{'layout_id':'contract_receiver','offset':0,'width':4,'kind':'scalar'})
    args={'layout_id':'contract_receiver','offset':0,'width':4,'reference_kind':'absolute',
          'target_hunk':0,'target_offset':28,'source_value':0x101c,'runtime_address':0x101c}
    result=act(session,'target.data_block.element.interpret_ref',args)
    refs=session.call('query',kind='references',source_offset=28,direction='incoming')
    check(any(r.get('source_offset')==40 and r.get('target_offset')==28 for r in refs['items']),
          'exact original pointer value did not produce its actual target')
    clean_reopen_agreement(session)
    from tests.restore_workflow.cases import OperationRefusal
    try:act(session,'target.data_block.element.interpret_ref',{**args,'source_value':0x101e,'runtime_address':0x101e})
    except OperationRefusal:pass
    else:raise AssertionError('mismatched source literal was accepted as a pointer')
    for changed in (result,element,owner):undo(session,changed['action'])
    check(source(session)==before,'pointer interpretation inverse failed')
    return {'exact_source_value_and_target':True,'mismatched_literal_refused':True,'clean_reopen':True,'exact_inverse':True}


@contextlib.contextmanager
def pointer_fixture(parent):
    # The original bytes name a concrete external address. No guest memory or
    # runtime observation is invented by this source fixture.
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'source.s'
        path.write_text(' SECTION code,code\n ORG $1000\n lea $3000.l,a0\n move.w 2(a0),d0\n rts\n dc.w $1111,$2222,$3333,$4444\n')
        with project_fixture(source_path=path) as fixture:
            session=type(parent)(parent.origin,fixture);session.requests=parent.requests
            session.call('state',migrate_current_definitions=True);session.ready()
            yield session


def observed_ranges(parent):
    with pointer_fixture(parent) as session:
        before=source(session)
        record=act(session,'target.custom_struct.add',{'name':'ContractPair','size':4,'fields':[
            {'name':'first','type':'WORD','offset':0,'size':2},{'name':'second','type':'WORD','offset':2,'size':2}]})
        named=act(session,'target.runtime_data_range.add',{'runtime_data_range_id':'contract_range','runtime_address':0x3000,
            'size':8,'element_count':2,'element_stride':4,'struct_name':'ContractPair','name':'contract_external',
            'observation_provenance':'Public synthetic typed interval, not natural runtime evidence.'})
        check('ContractPair_second(a0)' in source(session),'range did not reach the actual displaced reader')
        persisted(session,'runtime_data_ranges',{'runtime_data_range_id':'contract_range'},
                  {'runtime_address':0x3000,'size':8,'element_count':2,'element_stride':4})
        removed=act(session,'target.runtime_data_range.remove',{'runtime_data_range_id':'contract_range','runtime_address':0x3000})
        check('ContractPair_second(a0)' not in source(session),'range removal left its pointee in the reader')
        for value in (removed,named,record):undo(session,value['action'])
        check(source(session)==before,'range inverse failed')
        return {'actual_displaced_reader':True,'retraction':True,'fresh_definition_and_source':True,'exact_inverse':True}


def views(parent,*,observation=False):
    with pointer_fixture(parent) as session:
        before=source(session)
        # Source coordinates 12..20 contain the known public word table.
        record=act(session,'target.custom_struct.add',{'name':'ContractPair','size':4,'fields':[
            {'name':'first','type':'WORD','offset':0,'size':2},{'name':'second','type':'WORD','offset':2,'size':2}]})
        owner=act(session,'target.data_block.layout.create',{'layout_id':'contract_table','hunk':0,
            'source_start':12,'source_end':20,'name':'contract_table','default_unit':'word'})
        bound=act(session,'target.data_block.element.set',{'layout_id':'contract_table','offset':0,'width':8,'kind':'array',
            'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'ContractPair'})
        stem='runtime_observation_view' if observation else 'execution_view'
        family='runtime_observation_views' if observation else 'execution_views'
        args={'execution_view_id':'contract_view','source_start':12,'source_end':20,'base_addr':0x3000,'name':'contract_copy'}
        added=act(session,'target.'+stem+'.add',args)
        persisted(session,family,{'execution_view_id':'contract_view'},{'source_start':12,'source_end':20,'base_addr':0x3000})
        text=source(session)
        check('ContractPair_second(a0)' in text,
              'admitted pointer-address view did not reach its exact displaced reader')
        def current_field_reference():
            refs=session.call('query',kind='references',source_offset=6,direction='outgoing')['items']
            return any(r['symbol']=='ContractPair_second' and r['provenance']=='typed_operand' for r in refs)
        check(current_field_reference(),'view source has no corresponding accepted operand reference')
        named=session.call('query',kind='references',symbol='ContractPair_second',direction='both')['items']
        check(any(r['source_offset']==6 for r in named),'complete selected-name reference enumeration lost the reader')
        actions=[added['action']]
        if not observation:
            changed=act(session,'target.execution_view.edit',{**args,'base_addr':0x4000});actions.append(changed['action'])
            check('ContractPair_second(a0)' not in source(session),'changing view left stale pointer interpretation')
            check(not current_field_reference(),'changing view left a stale accepted operand reference')
        current_view=definition(session,family,{'execution_view_id':'contract_view'})
        removed=act(session,'target.'+stem+'.remove',{k:current_view[k] for k in ('execution_view_id','source_start','source_end','base_addr')});actions.append(removed['action'])
        check(not any(v.get('execution_view_id')=='contract_view' for v in session.call('query',kind='definitions',path='policy/'+family)['items']),
              'view removal did not withdraw current definition')
        check(not current_field_reference(),'view removal retained an accepted operand reference')
        for action in reversed(actions):undo(session,action)
        for value in (bound,owner,record):undo(session,value['action'])
        check(source(session)==before,'view exact inverse failed')
        control=view_control_authority(parent,observation=observation)
        return {'view_persistence':True,'control_authority':control,'consumer_and_retraction':True,'exact_inverse':True}


def memory_regions(parent):
    with pointer_fixture(parent) as session:
        before=source(session)
        args={'region_id':'contract_area','name':'contract_area','runtime_address':0x3000,'size':8,
              'alignment':2,'source_domain':'runtime_only','memory_class':'cpu_ram','lifetime':'persistent','dma_access':'none'}
        added=act(session,'target.memory_region.add',args)
        facts=session.call('query',kind='memory_regions')
        rows=[r for r in facts['items'] if r.get('region_id')=='contract_area']
        check(len(rows)==1 and rows[0]['references'],'region definition did not acquire real native references')
        check(any(r.get('region_offset')==0 for r in rows[0]['references']),'concrete LEA root is missing')
        changed=act(session,'target.memory_region.update',{**args,'size':16})
        persisted(session,'memory_regions',{'region_id':'contract_area'},{'size':16,'runtime_address':0x3000})
        clean_reopen_agreement(session)
        undo(session,changed['action']);undo(session,added['action'])
        check(source(session)==before,'memory region inverse changed source')
        check(not any(r.get('region_id')=='contract_area' for r in session.call('query',kind='memory_regions')['items']),
              'region inverse retained native reference domain')
        return {'real_native_reference':True,'definition_update_and_reopen':True,'exact_inverse':True}


def hardware_inputs(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'source.s';path.write_text(' SECTION code,code\n ORG $1000\n move.w (a0),d0\n rts\n')
        with project_fixture(source_path=path) as fixture:
            session=type(parent)(parent.origin,fixture);session.requests=parent.requests
            session.call('state',migrate_current_definitions=True)
            before=source(session)
            indexed={'base_symbol':'_custom','index_register':'D0','stride':2,'index_values':[0,1]}
            added=act(session,'target.code.hardware_indexed_input.add',{'hunk':0,'addr':0,'register':'A0',
                'hardware_indexed':indexed,'note':'Explicit public finite input domain, not a natural execution claim.'})
            inputs=session.call('query',kind='instruction_inputs',source_offset=0)
            check(inputs.get('available') is True,'converged indexed input unavailable; omission is not unknown proof')
            row=next((r for r in inputs['items'] if r.get('register')=='A0'),None)
            check(row is not None and row.get('hardware_indexed')==indexed,'actual finite hardware input domain differs')
            check(row.get('struct_name') is None and row.get('source_target') is None,'hardware domain invented a source pointee')
            persisted(session,'entry_register_seeds',{'entry_offset':0,'register':'A0'},{'hardware_indexed':indexed})
            removed=act(session,'target.code.register_seed.remove',{'register_seed_id':added['action']['register_seed']['register_seed_id']})
            check(source(session)==before,'hardware input removal changed original code')
            undo(session,removed['action']);undo(session,added['action'])
            check(source(session)==before,'indexed-input exact inverse failed')
            return {'actual_converged_domain':True,'no_invented_pointee':True,'reopen':True,'exact_inverse':True}


@contextlib.contextmanager
def asset_fixture(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'source.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dcb.b 512,$a5\n')
        metadata={'seeded_entities':[{'hunk':0,'addr':2,'end':514,'name':'contract_asset','type':'data',
            'subtype':'opaque_data','unit':'byte','seed_origin':'manual_analysis','review_status':'seeded',
            'citation':'Public intentional asset; all 512 bytes are known synthetic fill.'}]}
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
            session=type(parent)(parent.origin,fixture);session.requests=parent.requests
            session.call('state',migrate_current_definitions=True)
            yield session


def asset_records(exported):
    from amiga_reversing.disasm.source_package import validate_source_package
    files=validate_source_package(exported['package'])
    records=[r for r in exported['package']['manifest']['files'] if r['kind']=='asset']
    check(len(records)==1 and records[0]['size']==512,'intentional asset inventory differs')
    check(files[records[0]['path']]==b'\xa5'*512,'exported asset content differs from original public bytes')
    check('INCBIN' in exported['source_text'].upper(),'asset descriptor is not consumed by source')
    return records


def source_assets(parent):
    with asset_fixture(parent) as session:
        before=session.call('export',binary_assets=True)
        original=asset_records(before)
        renamed=mutate(session,'label.rename',{'name':'renamed_asset'},offset=2,row_kind='label')
        after=session.call('export',binary_assets=True)
        changed=asset_records(after)
        check(changed[0]['path']!=original[0]['path'] and changed[0]['name']=='renamed_asset','asset head rename did not rename its owned path')
        check({k:v for k,v in changed[0].items() if k not in {'path','name'}}=={k:v for k,v in original[0].items() if k not in {'path','name'}},
              'asset rename changed coordinates, payload identity or provenance')
        with fresh_server() as (origin,_):
            reopened=type(parent)(origin,session.fixture);reopened.requests=session.requests
            check(reopened.call('export',binary_assets=True)['package']==after['package'],'fresh asset tree differs')
        proof=session.call('verify',expected_revision=after['revision'],binary_assets=True)
        check(proof.get('exact') is True and proof.get('source_package_sha256')==after['package']['sha256'],
              'verification did not certify the actual frozen exported source/asset tree')
        undo(session,renamed['action'])
        check(session.call('export',binary_assets=True)['package']==before['package'],'asset tree exact inverse failed')
        return {'owned_path_rename':True,'coordinates_and_bytes_unchanged':True,'fresh_tree':True,
                'normal_independent_frozen_tree':True,'exact_inverse':True}


def output_policy(parent):
    with asset_fixture(parent) as session:
        before=source(session)
        policy=act(session,'target.source_output.configure',{'mode':'binary_assets','minimum_asset_size':256})
        default=session.call('export')
        asset_records(default)
        persisted(session,'source_output_policy',{}, {'mode':'binary_assets','minimum_asset_size':256})
        inline=act(session,'target.source_output.configure',{'mode':'inline','minimum_asset_size':256})
        check('INCBIN' not in source(session).upper(),'inline policy still exports binary asset references')
        undo(session,inline['action']);undo(session,policy['action'])
        check(source(session)==before,'presentation-policy inverse did not restore exact source')
        return {'actual_default_export_changes':True,'fresh_policy':True,'exact_inverse':True}


def view_control_authority(parent,*,observation):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'control.s'
        path.write_text(' SECTION code,code\n ORG $1000\n jsr $5000.l\n rts\n moveq #9,d0\n rts\n')
        with project_fixture(source_path=path) as fixture:
            session=type(parent)(parent.origin,fixture);session.requests=parent.requests
            session.call('state',migrate_current_definitions=True)
            before=source(session)
            stem='runtime_observation_view' if observation else 'execution_view'
            args={'execution_view_id':'contract_control','source_start':8,'source_end':12,'base_addr':0x5000,'name':'contract_control'}
            check(session.call('query',kind='instructions',source_offset=8,end_offset=12)['items']==[],
                  'unmapped call had already admitted its target')
            saved=act(session,'target.'+stem+'.add',args)
            instructions=session.call('query',kind='instructions',source_offset=8,end_offset=12)['items']
            check(instructions==[] if observation else [r['bytes'] for r in instructions]==['7009','4e75'],
                  'observation-only evidence admitted code, or execution mapping failed to admit its real call target')
            undo(session,saved['action'])
            check(source(session)==before,'view control inverse left reachable code/references')
            return {'observed_pointer_evidence_does_not_admit_code':observation,'actual_static_call_target':not observation}
