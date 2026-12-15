"""One shared selection loop; distinct current/native string representations."""
import tempfile
import shutil
from pathlib import Path

from tests.restore_workflow.fixture import ROOT,project_fixture,fresh_server,disk_session_fixture
from tests.restore_workflow.cases import source,mutate,undo,check,OperationRefusal,clean_reopen_agreement
from tests.restore_workflow.record_ranges import selection,request

ROLES=('string','named_string','length_prefixed_string','string_control_stream')
ASM=' SECTION code,code\n ORG $1000\n lea plain(pc),a0\n lea counted(pc),a1\n lea stream(pc),a2\n lea adjacent(pc),a3\n rts\nplain:\n dc.b $41,$22,$42,0,1,$FF\ncounted:\n dc.b 65,"'+('X'*65)+'"\nstream:\n dc.b 1,"HI",13,"BY",$FF,0\nadjacent:\n dc.w $1234,$5678\n'
RANGES=((18,24),(24,90),(90,98),(98,102))


def string_selections(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'strings.s';path.write_text(ASM)
        fields={'seeded_entities':[{'type':'data','hunk':0,'addr':a,'end':b,'unit':'byte','subtype':'raw',
                'seed_origin':'manual_analysis','review_status':'seeded','citation':'Explicit public literal extent.',
                **({'name':'ExistingText'} if a==18 else {})} for a,b in RANGES]}
        with project_fixture(source_path=path,metadata_fields=fields) as f:
            c=type(parent)(parent.origin,f);c.requests=parent.requests
            c.call('state',migrate_current_definitions=True);base=c.ready()['revision'];original=source(c)
            neighbour=mutate(c,'target.data_block.layout.create',{'layout_id':'adjacent','hunk':0,'source_start':98,'source_end':102,'name':'AdjacentWords','default_unit':'word'})
            before=source(c);owner=c.call('query',kind='definitions',path='policy/data_block_layouts')['items']
            assertions=c.call('query',kind='definitions',path='policy/seeded_entities')['items']
            for mode in ('row','range'):
                for role in ROLES:
                    start,end=(24,90) if role=='length_prefixed_string' else (90,98) if role=='string_control_stream' else (18,24)
                    row=c.call('inspect',source_offset=start,row_kind='data')
                    check(row['source_definition_row']['end_offset']==end,'fixture does not expose the intended exact data unit')
                    if mode=='range':args=request(c,start,end,mode+'.seed.data.'+role,{},member=None)
                    else:args=dict(expected_revision=row['revision'],command_id=mode+'.seed.data.'+role,context=row['commands']['context'],parameters={},evidence={'reason':'Exact literal bytes and real PC-relative consumer.','evidence_refs':[row['locator']['row_key']]})
                    if role=='named_string':args['parameters']={'name':'HumanText',**({'end':21} if mode=='range' else {})}
                    for bad in ({'unit':'word'},{'data_role':'opaque_data'},{'encoding':'utf8'},{'addr':98},*([{'end':103}] if mode=='range' and role=='named_string' else [])):
                        revision=c.ready()['revision']
                        try:c.complete(c.call('interpret',**{**args,'parameters':{**args['parameters'],**bad}}))
                        except OperationRefusal:pass
                        else:raise AssertionError('hidden string defaults or source extent accepted')
                        check(c.ready()['revision']==revision,'refused string selection changed HEAD')
                    if role=='named_string':
                        for incomplete in ({},*([{'name':'MissingEnd'},{'name':'BadEnd','end':True}] if mode=='range' else [])):
                            try:c.complete(c.call('interpret',**{**args,'parameters':incomplete}))
                            except OperationRefusal:pass
                            else:raise AssertionError('named-string schema requirement was ignored')
                    saved=c.complete(c.call('interpret',**args));text=source(c)
                    entity=next(r for r in c.call('query',kind='definitions',path='policy/seeded_entities')['items'] if r['addr']==start)
                    expected_role='string' if role=='named_string' else role
                    check(entity['subtype']==expected_role and entity['unit']=='byte','string role/unit collapsed')
                    check(entity['encoding']==(None if role=='string_control_stream' else 'ascii'),'control stream invented an ASCII contract')
                    check(entity['end']==(21 if role=='named_string' and mode=='range' else end),'string escaped or lost its selected extent')
                    if role=='string':check(entity['name']=='ExistingText','plain classification erased an authored name')
                    if role=='named_string':check('HumanText:' in text and 'HumanText(pc),a0' in text,'named string failed its real consumer')
                    elif role=='length_prefixed_string':check('dc.b $41,"'+('X'*65)+'"' in text,'length prefix lost its numeric prefix and quoted payload')
                    elif role=='string_control_stream':check('$01,$48,$49,$0D,$42,$59,$FF,$00' in text,'control stream was flattened to ordinary ASCII')
                    else:check('"A"' in text and '$22' in text and '"B"' in text,'plain string lost quoting/escape semantics')
                    check(c.call('query',kind='definitions',path='policy/data_block_layouts')['items']==owner,'string edit changed adjacent owner')
                    prior_by_addr={r['addr']:r for r in assertions}
                    for a,b in RANGES:
                        if a==start:continue
                        current=next(r for r in c.call('query',kind='definitions',path='policy/seeded_entities')['items'] if r['addr']==a)
                        check(current==prior_by_addr[a],'string edit changed unrelated literal assertion')
                    try:c.call('interpret',**args)
                    except OperationRefusal:pass
                    else:raise AssertionError('stale string selection accepted')
                    clean_reopen_agreement(c)
                    if mode=='row' or (mode=='range' and role=='named_string'):
                        proof=c.call('verify',expected_revision=c.ready()['revision']);check(proof['exact'] and proof['framework_exact'],'string source failed independent assembly')
                    undo(c,saved['action']);check(source(c)==before,'string inverse changed source')
            protected=request(c,98,102,'range.seed.data.named_string',{'name':'MustNotReplaceOwner','end':102})
            revision=c.ready()['revision']
            try:c.complete(c.call('interpret',**protected))
            except OperationRefusal:pass
            else:raise AssertionError('string selection replaced a physical owner')
            check(c.ready()['revision']==revision and source(c)==before,'owner refusal changed state')
            undo(c,neighbour['action']);check(c.ready()['revision']==base and source(c)==original,'string workflow inverse not exact')
    disk_route(parent)
    return dict(distinct_semantics=True,native_source=True,bounds_and_stale=True,adjacent_owner=True,fresh_inverse=True,disk_data_route=True,
                scope='Authored literal-format declarations, not proof of runtime string grammar or terminator interpretation.')


def disk_route(parent):
    from tests.test_disk_set import fixture
    from amiga_reversing.disasm.source_package import validate_source_package
    with tempfile.TemporaryDirectory() as folder:
        root=Path(tempfile.mkdtemp(prefix='restore_strings_',dir=ROOT/'targets'));root.rmdir()
        _,root,paths,_=fixture(Path(folder),project_root=ROOT,target_name=root.name)
        try:
            c=type(parent)(parent.origin,disk_session_fixture(root,paths,member_id='palette'));c.requests=parent.requests
            c.call('state',migrate_current_definitions=True,media_paths=paths);base=c.ready()['revision'];before=c.call('export',revision=base)['package']
            args=request(c,0,4,'range.seed.data.named_string',{'name':'PaletteText','end':4},member='palette')
            saved=c.complete(c.call('interpret',**args),member_id='palette')
            current=c.call('export',revision=c.ready()['revision'])['package'];a,b=validate_source_package(before),validate_source_package(current)
            check(a['main.s']==b['main.s'] and a['overlay.s']==b['overlay.s'] and b'PaletteText:' in b['palette.s'],'disk string escaped canonical data owner')
            with fresh_server() as (origin,counts):
                fresh=type(c)(origin,c.fixture);check(fresh.call('export',revision=c.ready()['revision'])['package']==current,'disk string changed after reopen')
            check(not any(counts.values()),'disk string reopen repeated analysis')
            c.call('rollback',member_id='palette',expected_revision=c.ready()['revision'],action_id=saved['action']['action_id'])
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==before,'disk string inverse differs')
        finally:shutil.rmtree(root,ignore_errors=True)
