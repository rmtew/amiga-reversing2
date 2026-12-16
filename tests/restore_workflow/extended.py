from tests.restore_workflow.fixture import disk_session_fixture
"""Genuine disk data-owner difference; shared reducers otherwise use core cases."""
import contextlib
import shutil
import tempfile
from pathlib import Path

from tests.restore_workflow.cases import ContractFailure, OperationRefusal, check
from tests.restore_workflow.fixture import ROOT, fresh_server
from tests.test_disk_set import fixture as disk_fixture


def data_owner(parent):
    with tempfile.TemporaryDirectory() as folder:
        directory=Path(tempfile.mkdtemp(prefix='restore_data_owner_',dir=ROOT/'targets'));directory.rmdir()
        try:
            _,_,paths,_=disk_fixture(Path(folder),project_root=ROOT,target_name=directory.name)
            fixture=disk_session_fixture(directory,paths)
            session=type(parent)(parent.origin,fixture);session.requests=parent.requests
            initial=session.call('state',migrate_current_definitions=True,media_paths=paths)
            before=session.call('export')['package']
            check(session.call('query',kind='instructions',member_id='palette')['items']==[],
                  'data-only owner was given an executable entry')
            try:row=session.call('inspect',member_id='palette',source_offset=0,row_kind='data')
            except OperationRefusal as exc:
                raise ContractFailure('normal data-owner browse is unavailable; atomic data save not qualified',
                    {'first_missing_edge':'inspect palette data at source 0','refusal':str(exc),
                     'admission_passed':True,'data_instructions_empty':True}) from exc
            check(row['canonical_owner']=='palette','data owner was mapped to code or overlay')
            context=row['target_context'];evidence={'reason':'One actual four-byte data record.',
                'evidence_refs':[row['locator']['row_key']]}
            definitions=[('target.custom_struct.add',{'name':'PalettePair','size':4,'fields':[
                {'name':'first','type':'WORD','offset':0,'size':2},{'name':'second','type':'WORD','offset':2,'size':2}]}),
                ('target.data_block.layout.create',{'layout_id':'palette_pair','hunk':0,'source_start':0,'source_end':4,
                    'name':'palette_record','default_unit':'word'}),
                ('target.data_block.element.set',{'layout_id':'palette_pair','offset':0,'width':4,'kind':'array',
                    'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'PalettePair'})]
            result=session.complete(session.call('interpret_batch',member_id='palette',expected_revision=initial['revision'],
                entries=[{'command_id':command,'parameters':parameters,'context':context,'evidence':evidence}
                         for command,parameters in definitions]),member_id='palette')
            now=session.call('state')
            check(now['owners']['palette']!=initial['owners']['palette'],'data owner save did not persist')
            check(all(now['owners'][k]==v for k,v in initial['owners'].items() if k!='palette'),'data save changed code owners')
            exported=session.call('export')
            from amiga_reversing.disasm.source_package import validate_source_package
            files=validate_source_package(exported['package'])
            check('palette_record' in files['palette.s'].decode(),'record owner absent from source')
            # Direct current facts are the independent oracle, not a substitute
            # for the normal save/export above. Empty optional diagnostics fail.
            from amiga_reversing.disasm import restoration_current_disk as disk
            from amiga_reversing.tools import definition_checkpoint as dc
            from amiga_reversing.tools import definition_resources as resources
            with resources.operation():
                project,values,_=disk._open(directory,{},ROOT)
                source=project.plan._member_source('palette',values)
                owner=project.open_owner('palette',source.path);document=owner.document()
                check(document['context']['entry_address'] is None and not document['definitions']['spans'],
                      'typed data save invented code')
                units=[u for u in document['source_selections'] if u['source_offset']==0]
                check(units and units[0]['kind']=='structured_data' and 'PalettePair' in str(units[0].get('selected_owner')),
                      'saved native source unit is not the actual typed record')
                clean,artifact,_=dc.migrate(source.path,document['policy'],member='palette',source_revision='clean-data-owner',
                    load_address=0x2000,entry_address=None,capture_source_definitions=True)
                with contextlib.closing(artifact):text=artifact.inline_source_text_with_profile()[0]
                check(files['palette.s'].decode().replace('\r\n','\n').endswith(text.replace('\r\n','\n')),'data source differs from clean native projection')
                check(clean['source_selections']==document['source_selections'],'data facts differ from clean native analysis')
            with fresh_server() as (origin,work):
                fresh=type(parent)(origin,fixture);fresh.requests=parent.requests
                check(fresh.call('export')['package']==exported['package'],'typed data owner lost after fresh reopen')
            check(not any(work.values()),'data owner fresh reopen replayed or discovered code')
            proof=session.call('verify',expected_revision=now['revision'])
            check(proof['exact'] and proof['coverage']['complete'],'typed data source/media did not independently rebuild')
            try:session.call('rollback',member_id='main',expected_revision=now['revision'],action_id=result['actions'][0]['action_id'])
            except OperationRefusal:pass
            else:raise AssertionError('wrong-owner data inverse accepted')
            inverse=session.call('rollback',member_id='palette',expected_revision=now['revision'],action_id=result['actions'][0]['action_id'])
            check(inverse['revision']==initial['revision'] and session.call('export')['package']==before,'data inverse was not exact')
            return {'data_only_typed_source':True,'fresh_reopen':True,'shared_native_clean_agreement':True,
                    'no_code_root':True,'independent_whole_media':True,'wrong_owner_refused':True,'exact_inverse':True}
        finally:shutil.rmtree(directory)


def member_input(parent):
    """Member proof is useful but may never certify unavailable disk media."""
    from tests.restore_workflow.cases import OperationRefusal
    with tempfile.TemporaryDirectory() as folder:
        directory=Path(tempfile.mkdtemp(prefix='restore_member_mode_',dir=ROOT/'targets'));directory.rmdir()
        try:
            _,_,paths,_=disk_fixture(Path(folder),project_root=ROOT,target_name=directory.name)
            fixture=disk_session_fixture(directory,paths)
            session=type(parent)(parent.origin,fixture);session.requests=parent.requests
            state=session.call('state',migrate_current_definitions=True,media_paths=paths)
            main=Path(folder)/'main.bin';main.write_bytes(bytes.fromhex('70074e75'))
            view=Path(folder)/'view.bin';view.write_bytes(bytes.fromhex('4e75'))
            for value in paths.values():Path(value).unlink()
            bindings={'input_mode':'member','member_paths':{'main':str(main)},'member_id':'return_view'}
            inspected=session.call('inspect',source_offset=0,**bindings)
            check(inspected['canonical_owner']=='main' and inspected['instructions']['items'][0]['bytes']=='4e75',
                  'member mode did not resolve the complete owner and linked view')
            proof=session.call('verify_member',expected_revision=state['revision'],**bindings)
            check(proof.get('verification_scope')=='member' and proof.get('media_verification')=='not_performed'
                  and proof.get('media_exact') is None,'member-only proof claimed unavailable media identity')
            check(proof['members']['main']['native_exact'] and proof['members']['main']['vasm_exact'],
                  'member source was not independently rebuilt')
            for bad in ({'return_view':str(view)}, {'overlay':str(main)}):
                try:session.call('inspect',source_offset=0,member_id='return_view',input_mode='member',member_paths=bad)
                except OperationRefusal:pass
                else:raise AssertionError('partial child or wrong owner file accepted')
            try:session.call('verify',expected_revision=state['revision'],**bindings)
            except OperationRefusal:pass
            else:raise AssertionError('member-only inputs certified the full disk')
            return {'linked_owner_file':True,'independent_member_build':True,'wrong_owner_and_partial_refused':True,
                    'no_media_claim':True}
        finally:shutil.rmtree(directory)


def normal_atomic_publication(session):
 from unittest.mock import patch

 from amiga_reversing.tools.definition_components import CurrentDefinitions
 initial=session.call('state');original=session.call('export')['package']
 def edit(text):
  row=session.call('inspect',member_id='main',source_offset=0)
  return session.call('interpret',member_id='main',expected_revision=row['revision'],command_id='comment.edit',
   context=row['commands']['context'],parameters={'text':text},evidence={'reason':'Atomic publication control.','evidence_refs':[row['locator']['row_key']]})
 seed=edit('Complete baseline before interruption.')
 baseline=session.call('state');basepackage=session.call('export')['package']
 from amiga_reversing.tools.definition_append_store import AppendStore
 append=initial.get('storage_backend')=='append-first'
 owner_type=AppendStore if append else CurrentDefinitions
 method='commit' if append else 'replace_comment'
 replace=getattr(owner_type,method)
 stages=('data_synced','head_synced','checked','replaced') if append else ('objects_durable','manifest_durable','head_pending_durable','head_published')
 seen=[]
 for stage in stages:
  def wrapped(current,*args,stage=stage,**kwargs):
   existing=kwargs.get('gate',lambda phase:None)
   def fault(event):
    existing(event)
    if event==stage:seen.append(event);raise InterruptedError('normal-route-'+event)
   return replace(current,*args,**{**kwargs,'gate' if append else 'fault':fault})
  with patch.object(owner_type,method,wrapped):
   try:edit('Only a complete new revision may be visible.')
   except OperationRefusal as exc:check('normal-route-'+stage in str(exc),'failure was not injected at writer stage')
   else:raise AssertionError('interruption did not reach normal writer')
  state=session.call('state')
  if stage!=('replaced' if append else 'head_published'):check(state['revision']==baseline['revision'] and state['owners']==baseline['owners'] and session.call('export')['package']==basepackage,'partial state exposed')
  else:
   check(state['revision']!=baseline['revision'] and state['owners']['main']!=baseline['owners']['main'],'post-publication state absent')
   check(all(state['owners'][k]==v for k,v in baseline['owners'].items() if k!='main'),'sibling exposed changed state')
   check('Only a complete new revision may be visible.' in str(session.call('inspect',member_id='main',source_offset=0)),'new state incomplete')
   with fresh_server() as (origin,work):
    reopened=type(session)(origin,session.fixture);reopened.requests=session.requests
    fresh=reopened.call('state')
    check(fresh['revision']==state['revision'] and fresh['owners']==state['owners'],'interrupted publication did not survive fresh reopen')
    check('Only a complete new revision may be visible.' in str(reopened.call('inspect',member_id='main',source_offset=0)),'fresh publication incomplete')
   check(not any(work.values()),'interruption recovery replayed analysis')
   edit('Complete baseline before interruption.')
   check(session.call('state')['revision']==baseline['revision'],'normal restore not exact')
 session.call('rollback',member_id='main',expected_revision=baseline['revision'],action_id=seed['action']['action_id'])
 check(session.call('state')['revision']==initial['revision'] and session.call('export')['package']==original,'atomic fixture did not restore')
 check(seen==list(stages),'publication stages not fully exercised')
 return {'normal_cli':True,'stages':seen,'exact_inverse':True}

