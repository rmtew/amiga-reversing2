"""One normal selection family; asset packaging never invents pointer semantics."""
import tempfile
from pathlib import Path
from tests.restore_workflow.fixture import project_fixture,fresh_server
from tests.restore_workflow.cases import check,source,mutate,undo,OperationRefusal,clean_reopen_agreement
from tests.restore_workflow.record_ranges import request
from amiga_reversing.disasm.source_package import validate_source_package

ROLES=('bitmap','sound_sample','opaque_data','sprite','copper_list','palette','pointer_table','audio_table')
ASSETS={'bitmap','sound_sample','opaque_data'}
ASM=' SECTION code,code\n ORG $1000\n lea payload(pc),a0\n lea pointers(pc),a1\n lea adjacent(pc),a2\n rts\npayload:\n dc.b $10,$0E,$00,$00,1,2,3,4,5,6,7,8,9,10,11,12\npointers:\n dc.l payload,0,$F0000000\nadjacent:\n dc.w $1234,$5678\n'


def asset_pointer_selections(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'selections.s';path.write_text(ASM)
        fields={'seeded_entities':[dict(type='data',hunk=0,addr=a,end=b,unit='byte',subtype='raw',name=n,
            seed_origin='manual_analysis',review_status='seeded',citation='Public literal extent and real address reader.')
            for a,b,n in ((14,30,'Payload'),(30,42,'PointerCells'),(42,46,'Neighbour'))]}
        with project_fixture(source_path=path,metadata_fields=fields) as f:
            c=type(parent)(parent.origin,f);c.requests=parent.requests
            c.call('state',migrate_current_definitions=True);base=c.ready()['revision'];original=source(c)
            adjacent=mutate(c,'target.data_block.layout.create',dict(layout_id='neighbour',hunk=0,source_start=42,source_end=46,name='Neighbour',default_unit='word'))
            before=source(c);owner=c.call('query',kind='definitions',path='policy/data_block_layouts')['items']
            assertions=c.call('query',kind='definitions',path='policy/seeded_entities')['items']
            baseline=c.call('export',binary_assets=True,minimum_asset_size=1)['package']
            check(not assets(baseline),'unclassified raw literals became stored assets')
            proofs=[]
            for mode in ('row','range'):
                for role in ROLES:
                    start,end=(30,42) if role in ('pointer_table','audio_table') else (14,30)
                    row=c.call('inspect',source_offset=start,row_kind='data')
                    check(row['source_definition_row']['end_offset']==end,'fixture not an exact selected data row')
                    args=(request(c,start,end,mode+'.seed.data.'+role,{}) if mode=='range' else
                        dict(expected_revision=row['revision'],command_id=mode+'.seed.data.'+role,context=row['commands']['context'],parameters={},
                             evidence={'reason':'Explicit public format declaration; no hardware use asserted.','evidence_refs':[row['locator']['row_key']]}))
                    for bad in ({'unit':'byte'},{'data_role':'raw'},{'addr':42},{'end':46},{'encoding':'ascii'}):
                        refuse(c,{**args,'parameters':bad},'hidden role/extent override')
                    saved=c.complete(c.call('interpret',**args));text=source(c)
                    entity=next(r for r in c.call('query',kind='definitions',path='policy/seeded_entities')['items'] if r['addr']==start)
                    check(entity['subtype']==role and entity['unit']==('pointer' if role in ('pointer_table','audio_table') else 'word' if role in ('copper_list','palette') else 'byte'),'scoped role/unit lost')
                    check(entity['end']==end and entity['name']==('PointerCells' if start==30 else 'Payload'),'selection changed extent or authored name')
                    package=c.call('export',binary_assets=True,minimum_asset_size=1)['package'];files=validate_source_package(package);records=assets(package)
                    if role in ASSETS:
                        check(len(records)==1,'exact stored asset missing or another owner packaged')
                        asset=records[0]
                        check(asset['source_offset']==14 and asset['size']==16 and files[asset['path']]==f['raw'][14:30],'asset lost original coordinates or bytes')
                        check('INCBIN' in files[package['manifest']['source']].decode().upper(),'asset not consumed by source')
                    else:check(not records,'role was promoted to an opaque asset without native admission')
                    if role=='pointer_table':
                        check('dc.l Payload,$00000000,$F0000000' in text,'stored target did not resolve or unknown pointer was fabricated')
                    elif role=='audio_table':
                        check('dc.l Payload' not in text,'audio role invented pointer identity')
                    if start==14:check('dc.l Payload' not in text,'opaque bytes invented a pointer reference')
                    check(c.call('query',kind='definitions',path='policy/data_block_layouts')['items']==owner,'selection changed adjacent physical owner')
                    for old in assertions:
                        if old['addr']==start:continue
                        check(old in c.call('query',kind='definitions',path='policy/seeded_entities')['items'],'unrelated assertion changed')
                    refuse(c,args,'stale selection')
                    clean_reopen_agreement(c)
                    with fresh_server() as (origin,counts):
                        fresh=type(c)(origin,c.fixture)
                        check(fresh.call('export',binary_assets=True,minimum_asset_size=1)['package']==package,'fresh package differs')
                    check(not any(counts.values()),'fresh asset export replayed/discovered analysis')
                    if mode=='row':
                        proof=c.call('verify',expected_revision=c.ready()['revision'],binary_assets=True,minimum_asset_size=1)
                        check(proof['exact'] and proof['framework_exact'] and proof['source_package_sha256']==package['sha256'],'independent exact package rebuild failed')
                        proofs.append({'role':role,'exact':True,'package':package['sha256']})
                    undo(c,saved['action']);check(source(c)==before and c.call('export',binary_assets=True,minimum_asset_size=1)['package']==baseline,'selection inverse not exact')
            protected=request(c,42,46,'range.seed.data.opaque_data',{})
            refuse(c,protected,'physical owner replacement')
            check(source(c)==before,'protected owner refusal changed source')
            undo(c,adjacent['action']);check(c.ready()['revision']==base and source(c)==original,'owner inverse differs')
    return dict(distinct_semantics=True,exact_assets=True,native_pointers=True,bounds_and_stale=True,adjacent_owner=True,fresh_inverse=True,independent_rebuild=proofs,disk_owner_route=False,
        scope='Authored formats only: no bitmap dimensions, sample playback, sprite/Copper grammar, or inferred audio pointers.')


def assets(package):return [r for r in package['manifest']['files'] if r['kind']=='asset']


def refuse(c,args,reason):
    revision=c.ready()['revision']
    try:c.complete(c.call('interpret',**args))
    except OperationRefusal:pass
    else:raise AssertionError('accepted '+reason)
    check(c.ready()['revision']==revision,'refusal mutated HEAD: '+reason)
