"""Code-entry selections use native reachability, not a second decoder."""
import copy
import hashlib
import json
import tempfile
import shutil
from pathlib import Path
from urllib.parse import urlencode
from amiga_reversing.disasm.restoration_client import RestorationClient,RestorationClientError
from tests.restore_workflow.fixture import ROOT,project_fixture,fresh_server
from tests.restore_workflow.cases import check,source,mutate,undo,OperationRefusal,clean_reopen_agreement

ASM=' SECTION code,code\n ORG $1000\n rts\ncandidate:\n lea values(pc),a0\n jsr helper(pc)\n rts\nhelper:\n move.w (a0),d0\n rts\nvalues:\n dc.w $1234,$5678\nneighbour:\n dc.w $1111,$2222\n'
FIELDS={'seeded_code_labels':[dict(hunk=0,addr=a,name=n,seed_origin='manual_analysis',review_status='seeded',citation='Public source entry point, not accepted code.') for a,n in ((0,'fixture_entry'),(2,'Candidate'))],
 'seeded_entities':[dict(hunk=0,addr=a,end=b,name=n,unit='word',type='data',subtype='raw',seed_origin='manual_analysis',review_status='seeded',citation='Public literal extent.') for a,b,n in ((16,20,'Values'),(20,24,'Neighbour'))]}


def selected(c,mode,*,member=None,offset=2,kind='label',extra=None):
    routing={} if member is None else {'member_id':member}
    row=c.call('inspect',source_offset=offset,row_kind=kind,**routing);rows=[row]
    if extra:rows.append(c.call('inspect',source_offset=extra[0],row_kind=extra[1],**routing))
    if mode=='range':
        client=RestorationClient(c.origin);client.call(c.fixture['target'],'state')
        page=client._request('/api/projects/'+c.fixture['target']+'/commands?'+urlencode({'context':'range','locators':json.dumps([r['locator'] for r in rows]),**routing}))['data']
    else:page=row['commands']
    action=next(a for a in page['commands'] if a['command_id']==mode+'.seed.code')
    return dict(**routing,expected_revision=row['revision'],command_id=action['command_id'],context=action['target_context'],parameters={},
        evidence={'reason':'Exact public source entry; native discovery must establish code and references.','evidence_refs':[r['locator']['row_key'] for r in rows]})


def refuse(c,args,reason):
    revision=c.ready()['revision']
    try:c.complete(c.call('interpret',**args),**({'member_id':args['member_id']} if 'member_id' in args else {}))
    except OperationRefusal:pass
    else:raise AssertionError('accepted '+reason)
    check(c.ready()['revision']==revision,'refusal changed HEAD: '+reason)


def code_selections(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'code.s';path.write_text(ASM)
        with project_fixture(source_path=path,metadata_fields=FIELDS) as f:
            c=type(parent)(parent.origin,f);c.requests=parent.requests;c.call('state',migrate_current_definitions=True)
            original=source(c);base=c.ready()['revision']
            owner=mutate(c,'target.data_block.layout.create',dict(layout_id='neighbour',hunk=0,source_start=20,source_end=24,name='Neighbour',default_unit='word'))
            before=source(c);physical=c.call('query',kind='definitions',path='policy/data_block_layouts')['items'];data=c.call('query',kind='definitions',path='policy/seeded_entities')['items']
            check(not instructions(c),'fixture body was already admitted')
            for mode in ('row','range'):
                args=selected(c,mode)
                for hidden in ({'addr':4},{'end':24},{'seed_kind':'data'},{'unit':'word'},{'name':'IgnoredRename'}):refuse(c,{**args,'parameters':hidden},'hidden code selection override')
                bad=copy.deepcopy(args);key='locator' if mode=='row' else 'locators'
                locator=bad['context'][key] if mode=='row' else bad['context'][key][0];locator['start_offset']=3
                refuse(c,bad,'instruction-interior source offset')
                saved=c.complete(c.call('interpret',**args));text=source(c)
                check(instructions(c)=={2,6,10,12,14},'root did not discover exact caller/callee closure')
                incoming=c.call('query',kind='references',source_offset=12,direction='incoming')['items']
                check(any(r['source_offset']==6 for r in incoming),'actual call reference missing')
                values=c.call('query',kind='references',source_offset=16,direction='incoming')['items']
                check(any(r['source_offset']==2 for r in values),'actual data address reference missing')
                check('jsr' in text and 'move.w (a0),d0' in text,'accepted native code not rendered')
                check(c.call('query',kind='definitions',path='policy/data_block_layouts')['items']==physical and c.call('query',kind='definitions',path='policy/seeded_entities')['items']==data,'code root changed independent data ownership')
                refuse(c,args,'stale code source selection')
                clean_reopen_agreement(c)
                proof=c.call('verify',expected_revision=c.ready()['revision']);check(proof['exact'] and proof['framework_exact'],'selected code failed independent rebuild')
                # Existing accepted instructions also have a legal entry boundary.
                second=selected(c,mode,offset=12,kind='instruction',extra=(14,'instruction') if mode=='range' else None);extra=c.complete(c.call('interpret',**second))
                check(instructions(c)=={2,6,10,12,14},'second accepted root changed code boundaries')
                undo(c,extra['action']);check(source(c)==text,'accepted-root inverse differs')
                undo(c,saved['action']);check(source(c)==before and not instructions(c),'root inverse retained code or changed unrelated source')
            # A data declaration or a physical-owner label cannot be promoted by the code entry codec.
            for mode in ('row','range'):
                refuse(c,selected(c,mode,offset=16,kind='data'),'data selection as a code root')
                refuse(c,selected(c,mode,offset=20,kind='label'),'physical owner as a code root')
            # Repeated locators do not define an unambiguous code entry range.
            args=selected(c,'range');args['context']['locators']*=2;args['evidence']['evidence_refs']*=2
            refuse(c,args,'duplicate range locators')
            undo(c,owner['action']);check(c.ready()['revision']==base and source(c)==original,'complete code-selection inverse differs')
    disk_route(parent)
    return dict(accepted_code=True,actual_references=True,owner_isolation=True,explicit_refusals=True,fresh_inverse=True,independent_rebuild=True,disk_route=True,
        scope='An entry assertion invokes ordinary native reachability; a range does not assert that all its bytes are instructions. No runtime execution claimed.')


def instructions(c,member=None):return {r['source_offset'] for r in c.call('query',kind='instructions',source_offset=2,end_offset=16,**({} if member is None else {'member_id':member}))['items']}


def disk_route(parent):
    from tests.test_disk_set import fixture
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from amiga_reversing.disasm.source_package import validate_source_package
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    with tempfile.TemporaryDirectory() as folder:
        root=Path(tempfile.mkdtemp(prefix='restore_code_',dir=ROOT/'targets'));root.rmdir()
        raw,_=assemble_platform_source_text_with_c_backend('amiga-raw',ASM,project_root=ROOT)
        _,root,paths,_=fixture(Path(folder),main_data=raw,main_text=ASM,return_offset=10,main_metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())),**FIELDS},project_root=ROOT,target_name=root.name)
        try:
            c=type(parent)(parent.origin,{'root':root,'target':root.name});c.requests=parent.requests;c.call('state',migrate_current_definitions=True,member_id='main',media_paths=paths)
            base=c.ready()['revision'];before=c.call('export',revision=base)['package'];files=validate_source_package(before)
            args=selected(c,'row',member='main');refuse(c,{**args,'member_id':'overlay'},'same-address overlay redirection')
            saved=c.complete(c.call('interpret',**args),member_id='main');current=c.call('export',revision=c.ready()['revision'])['package'];after=validate_source_package(current)
            check(after['overlay.s']==files['overlay.s'] and after['palette.s']==files['palette.s'],'code selection changed another canonical owner')
            check(instructions(c,'main')=={2,6,10,12,14},'disk code root not admitted in canonical owner')
            with fresh_server() as (origin,counts):
                fresh=type(c)(origin,c.fixture);check(fresh.call('export',revision=c.ready()['revision'])['package']==current,'disk code source differs after reopen')
            check(not any(counts.values()),'disk code reopen repeated analysis')
            proof=c.call('verify',expected_revision=c.ready()['revision'])
            check(proof['exact'] and proof['coverage']['complete'],'disk code-root rebuild incomplete')
            check({k:v['sha256'] for k,v in proof['media'].items()}=={k:hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in paths.items()},'code-root media/opaque tail differs')
            c.call('rollback',member_id='main',expected_revision=c.ready()['revision'],action_id=saved['action']['action_id'])
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==before,'disk code inverse differs')
        finally:shutil.rmtree(root,ignore_errors=True)
