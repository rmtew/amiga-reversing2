"""One normal owner must support analysis and source naming without re-admission.

This is a replacement contract, not a second application or an xfail. The
canonical arm stays red until its ordinary readers and semantic writer compose.
The existing raw fixture, native admission, Session and clean oracle are reused.
"""
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_current as normal
from amiga_reversing.tools import definition_components as cc, source_symbol_program as symbols
from tests.restore_workflow.cases import OperationRefusal, clean_reopen_agreement, mutate, source, undo
from tests.restore_workflow.fixture import ROOT, fresh_server
from tests.restore_workflow.run import Session
from tests.test_restore_local_code_label import admitted_code_owner


@pytest.mark.parametrize('canonical',[False,True],ids=['source-routes-v2','canonical-symbols'])
def test_one_admitted_owner_supports_the_ordinary_source_session(tmp_path,canonical,record_property):
    failures=[];results={};accepted=[]
    with admitted_code_owner(tmp_path,canonical=canonical) as (c,f,current,admission):
        base=current.revision;before=source(c)
        family_roots={name:current.manifest['groups'].dependency_identity(name)
                      for name in current.manifest['groups'] if name.startswith(('source_type_inputs/','source_routine_boundaries/'))}
        assert 'named_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        assert 'Pair_second' in c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
        results['source_routing_profile']=current.manifest.get('source_routing','legacy-literal')
        def no_admission(*args,**kwargs):raise AssertionError('ordinary session attempted a second admission')
        with patch.object(symbols,'capture',no_admission),patch.object(cc,'import_current',no_admission):
            try:
                refs=c.call('query',kind='references',source_offset=0,direction='outgoing')
                assert any(r.get('target_offset')==6 and r['symbol']=='named_helper' for r in refs['items'])
                results['references']=True
            except OperationRefusal as error:
                failures.append('ordinary references: '+str(error));results['references']=False
            scalar_base=c.ready()['revision']
            try:
                change=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
                accepted.append(change['action'])
                text=c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
                assert 'Pair_value' in text and 'Pair_second' not in text
                results['scalar_dependent_operand']=True
            except OperationRefusal as error:
                assert c.ready()['revision']==scalar_base,'refused semantic edit partially published'
                failures.append('ordinary scalar save: '+str(error));results['scalar_dependent_operand']=False
            try:
                change=mutate(c,'label.rename',{'name':'renamed_helper'},offset=6,row_kind='label')
                accepted.append(change['action'])
                assert 'renamed_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
                results['code_rename']=True
            except OperationRefusal as error:
                failures.append('ordinary code rename: '+str(error));results['code_rename']=False
            changed_source=source(c)
        # Full semantic reference and fresh process are outside ordinary work.
        clean_reopen_agreement(c)
        with fresh_server() as (origin,_):
            fresh=Session(origin,f)
            with patch.object(symbols,'capture',no_admission),patch.object(cc,'import_current',no_admission):
                assert source(fresh)==changed_source
                assert fresh.ready()['revision']==c.ready()['revision']
        with patch.object(symbols,'capture',no_admission),patch.object(cc,'import_current',no_admission):
            for action in reversed(accepted):undo(c,action)
            assert c.ready()['revision']==base and source(c)==before
        reopened=normal.open_current(f['root'],project_root=ROOT)
        assert {name:reopened.manifest['groups'].dependency_identity(name) for name in family_roots}==family_roots
        evidence={'candidate_mode':'canonical-symbols' if canonical else 'source-routes-v2',
                  'base_revision':base,'admission':admission,'existing_type_or_routine_proof_count':len(family_roots),
                  'original_sha256':hashlib.sha256(f['raw']).hexdigest(),'results':results,
                  'fresh_reopen_export':True,'exact_inverse':True,'no_second_admission':True,'failures':failures}
        if dest:=os.environ.get('RESTORE_UNIFIED_SOURCE_RECEIPTS'):
            p=Path(dest);p.mkdir(parents=True,exist_ok=True)
            (p/(evidence['candidate_mode']+'.json')).write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
        record_property('unified_source',evidence)
        assert failures==[],failures


def test_unclassified_tail_cannot_enter_the_unified_name_model(tmp_path):
    from tests.test_restore_control_writer_work import workload
    from tests.restore_workflow.fixture import project_fixture,real_server
    text,metadata,_=workload(0,0);path=tmp_path/'unclassified.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        current=normal.open_current(f['root'],project_root=ROOT);before=source(c)
        with pytest.raises(ValueError,match='body producer unsupported'):
            symbols.capture(current.document())
        assert c.ready()['revision']==current.revision and source(c)==before
        assert 'source_globals/symbol_program' not in normal.open_current(f['root'],project_root=ROOT).manifest['groups']
