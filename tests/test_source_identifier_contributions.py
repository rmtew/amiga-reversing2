"""Native-owned identifier contributions are definitions, not a reverse cache."""
import copy
import json

import pytest

from tests.restore_workflow.run import Session
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
from tests.restore_workflow.cases import mutate, undo, source, clean_reopen_agreement
from amiga_reversing.disasm import restoration_current as normal

ASM=' SECTION code,code\n ORG $1000\n lea values(pc),a0\n rts\nvalues:\n dc.w 1\nreader:\n lea values(pc),a1\n rts\n'
SCHEMA='native-source-identifiers-v1'


def document(f):
    current=normal.open_current(f['root'],project_root=ROOT)
    return current,current.document()


def require_records(doc):
    contract=doc['source_globals'].get('identifier_contract')
    assert contract and contract['schema']==SCHEMA, 'native contribution contract missing'
    assert contract['coverage']=='partial', 'unqualified producers cannot grant rename permission'
    units={r['source_offset']:r for r in doc['source_selections']}
    assert all('identifier_contribution' in r for r in units.values())
    assert units[0]['identifier_contribution']['state']=='complete'
    use=units[0]['identifier_contribution']['uses']
    assert len(use)==1 and use[0]['symbol_id']==['source-label',0,6]
    assert use[0]['owner']=='self' and use[0]['namespace']=='source-global'
    assert units[4]['identifier_contribution']['state']=='complete'
    assert units[4]['identifier_contribution']['uses']==[]
    assert units[6]['identifier_contribution']['state']=='unknown'
    label=next(r for r in doc['source_globals']['labels'] if r['source_offset']==6)
    defined=label['identifier_definition']
    assert defined['state']=='complete' and defined['symbol_id']==use[0]['symbol_id']
    assert defined['spelling']==use[0]['spelling']==label['name']
    assert defined['owner']=='self' and defined['namespace']=='source-global'
    return units,label


def test_native_contribution_records_follow_normal_writer_lifecycle(tmp_path,record_property):
    path=tmp_path/'names.s';path.write_text(ASM)
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];baseline=source(c)
        current,doc=document(f);units,label=require_records(doc)
        original=copy.deepcopy(doc)
        added=mutate(c,'target.code.seed',{'hunk':0,'addr':8,'name':'reader'})
        _,doc=document(f);units,label=require_records(doc)
        assert units[8]['identifier_contribution']['state']=='complete'
        assert units[8]['identifier_contribution']['uses'][0]['symbol_id']==['source-label',0,6]
        named=mutate(c,'label.rename',{'name':'renamed_values'},offset=6,row_kind='label')
        _,doc=document(f);units,label=require_records(doc)
        assert units[0]['identifier_contribution']['uses'][0]['spelling']=='renamed_values'
        assert units[8]['identifier_contribution']['uses'][0]['spelling']=='renamed_values'
        clean_reopen_agreement(c)
        undo(c,named['action']);undo(c,added['action'])
        current,doc=document(f);require_records(doc)
        assert current.revision==base and doc==original and source(c)==baseline
        # Same emitter and independent original-byte rebuild, once for this slice.
        proof=c.call('verify',expected_revision=base)
        assert proof['exact'] and proof['framework_exact']
        record_property('identifier_record_lifecycle',{'exact_inverse':True,'native_and_independent_exact':True,
            'serialized_contribution_bytes':sum(len(json.dumps(u['identifier_contribution'],sort_keys=True)) for u in doc['source_selections']),
            'renamed_scope':named['job']['reconciliation']['ordinary_work']})


@pytest.mark.parametrize('damage',['missing','stale_use','stale_name','owner','promote_coverage'])
def test_atomic_writer_refuses_invalid_contribution_contract(tmp_path,damage):
    path=tmp_path/'names.s';path.write_text(ASM)
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        current,doc=document(f);require_records(doc)
        changed=copy.deepcopy(doc)
        if damage=='missing':changed['source_selections'][0].pop('identifier_contribution')
        elif damage=='stale_use':changed['source_selections'][0]['identifier_contribution']['uses']=[]
        elif damage=='stale_name':next(r for r in changed['source_globals']['labels'] if r['source_offset']==6)['identifier_definition']['spelling']='invented'
        elif damage=='owner':changed['member']='another-owner'
        else:changed['source_globals']['identifier_contract']['coverage']='complete'
        with pytest.raises(ValueError):
            current.prepare_update(changed).commit()
        assert current.store.resolve_head()==base
