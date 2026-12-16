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
    label=next(r for r in doc['source_globals']['labels'] if r.get('source_offset',0)==6)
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
        import os
        byte_proof=None
        if os.environ.get('RESTORE_IDENTIFIER_FINAL_VERIFY')=='1':
            proof=c.call('verify',expected_revision=base)
            assert proof['exact'] and proof['framework_exact']
            byte_proof={'exact':proof['exact'],'framework_exact':proof['framework_exact'],'receipt_id':proof['receipt_id']}
        record_property('identifier_record_lifecycle',{'exact_inverse':True,'independent_byte_proof':byte_proof,
            'serialized_contribution_bytes':sum(len(json.dumps(u['identifier_contribution'],sort_keys=True)) for u in doc['source_selections']),
            'renamed_scope':named['job']['reconciliation']['ordinary_work']})


@pytest.mark.parametrize('damage',['missing','stale_use','stale_name','owner','promote_coverage','drop_contract','foreign_use_owner','foreign_namespace'])
def test_atomic_writer_refuses_invalid_contribution_contract(tmp_path,damage):
    path=tmp_path/'names.s';path.write_text(ASM)
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        current,doc=document(f);require_records(doc)
        changed=copy.deepcopy(doc)
        if damage=='missing':changed['source_selections'][0].pop('identifier_contribution')
        elif damage=='stale_use':changed['source_selections'][0]['identifier_contribution']['uses']=[]
        elif damage=='stale_name':next(r for r in changed['source_globals']['labels'] if r.get('source_offset',0)==6)['identifier_definition']['spelling']='invented'
        elif damage=='owner':changed['member']='another-owner'
        elif damage=='foreign_use_owner':changed['source_selections'][0]['identifier_contribution']['uses'][0]['owner']='overlay'
        elif damage=='foreign_namespace':changed['source_selections'][0]['identifier_contribution']['uses'][0]['namespace']='runtime-global'
        elif damage=='drop_contract':changed['source_globals'].pop('identifier_contract')
        else:changed['source_globals']['identifier_contract']['coverage']='complete'
        from amiga_reversing.tools import definition_checkpoint as dc
        changed=dc.seal(changed)  # Reach the contribution guard, not envelope corruption.
        message='immutable subject' if damage=='owner' else 'identifier|namespace|coverage'
        with pytest.raises(ValueError,match=message):
            current.prepare_update(changed).commit()
        assert current.store.resolve_head()==base


def test_unknown_domain_and_native_scratch_are_explicit(tmp_path,record_property):
    from amiga_reversing.tools import source_identifier_records as identifiers
    from amiga_reversing.tools.definition_resources import retained_size
    path=tmp_path/'names.s';path.write_text(ASM)
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        current,doc=document(f);units,_=require_records(doc)
        dll=identifiers._dll(current.manifest['header']);profile={}
        assert identifiers.instruction(dll,current.raw,units[0],profile=profile)['state']=='complete'
        changed=copy.deepcopy(units[0])
        changed['instruction_definition']['display_operands'][0]['symbol_ref']['name_provenance']=1
        result=identifiers.instruction(dll,current.raw,changed)
        assert result['state']=='unknown' and result['uses']==[]
        assert result!=units[4]['identifier_contribution']
        definition=identifiers.label(dll,{'source_offset':6,'name':'.local'})
        assert definition['state']=='unknown' and definition['namespace'] is None and definition['symbol_id'] is None
        import ctypes as C
        from amiga_reversing.tools import source_definition_records as sr
        invalid=sr.Label()
        C.memset(C.addressof(invalid)+sr.Label.name.offset,65,96)
        out=C.c_void_p()
        assert dll.m68k_render_source_label_identifier_json_alloc(C.byref(invalid),C.byref(out))!=0
        assert not out.value
        record_property('native_identifier_storage',{'native_check_scratch':profile,
            'retained_contribution_python_bytes':retained_size(units[0]['identifier_contribution']),
            'scope':'Scratch capacity/output request, not total process RSS or complete allocator counts. No native solver-node storage was added.'})


def test_scoped_field_reinterpretation_retains_partial_contract(tmp_path):
    from tests.restore_workflow.fixture import nominal_pair_metadata
    path=tmp_path/'field.s';path.write_text(' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n')
    with project_fixture(source_path=path,metadata_fields=nominal_pair_metadata()) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        original=source(c)
        assert 'Pair_second' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        assert document(f)[1]['source_selections'][0]['identifier_contribution']['state']=='unknown'
        changed=mutate(c,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        current,doc=document(f)
        assert doc['source_globals']['identifier_contract']['coverage']=='partial'
        assert doc['source_selections'][0]['identifier_contribution']['state']=='complete'
        assert doc['source_selections'][0]['identifier_contribution']['uses']==[]
        from amiga_reversing.tools.source_identifier_records import validate_document
        validate_document(doc,current.raw)
        assert '2(a0)' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==original


@pytest.mark.parametrize('extra',[0,64])
def test_contribution_publication_cost_with_fixed_touch(tmp_path,extra,record_property):
    from tests.restore_workflow.scope import measured,set_phase
    path=tmp_path/'scale.s';path.write_text(ASM+''.join(' moveq #0,d3\n rts\n' for _ in range(extra)))
    fields={'seeded_code_entrypoints':[dict(hunk=0,addr=14+4*n,name='extra_'+str(n),seed_origin='manual_analysis',review_status='seeded',citation='Independent public root.') for n in range(extra)]}
    with project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        current,doc=document(f);require_records(doc)
        stripped=copy.deepcopy(doc)
        stripped['source_globals'].pop('identifier_contract')
        for r in stripped['source_globals']['labels']:r.pop('identifier_definition')
        for r in stripped['source_selections']:r.pop('identifier_contribution')
        from amiga_reversing.tools import definition_checkpoint as dc
        metadata_delta=len(dc.canonical(doc))-len(dc.canonical(stripped))
        set_phase('identifier_rename')
        with measured() as work:
            changed=mutate(c,'label.rename',{'name':'cost_values'},offset=6,row_kind='label')
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert c.ready()['revision']==base
        record_property('identifier_publication_cost',{'unrelated_code':extra,'serialized_metadata_delta_bytes':metadata_delta,
            'rename':changed['job']['reconciliation']['ordinary_work'],
            'actual_work':{p:{k:v for k,v in row.items() if isinstance(v,(int,float))} for p,row in work.items() if p!='__coverage__'},
            'claim':'No fixed-touch savings or bounded rename permission; this measures the new contract cost on the retained broad fallback.'})


def test_legacy_shape_is_unknown_and_exact_inverse_can_restore_it(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc, definition_components as cc
    path=tmp_path/'legacy.s';path.write_text(ASM)
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        current,legacy=document(f)
        legacy['source_globals'].pop('identifier_contract')
        for row in legacy['source_globals']['labels']:row.pop('identifier_definition')
        for row in legacy['source_selections']:row.pop('identifier_contribution')
        legacy['source_definition_admission_sha256']=dc.sha(dc.canonical({k:legacy[k] for k in ('source_globals','source_selections','source_presentation')}))
        # Explicit legacy-shape admission in this current engine, not an engine
        # identity waiver or an automatic rewrite during read-only reopen.
        old=cc.import_current(current.store,dc.seal(legacy),current.original,expected_parent=current.revision)
        baseline=source(c)
        assert 'source_globals/identifier_contract' not in old.manifest['groups']
        named=mutate(c,'label.rename',{'name':'legacy_values'},offset=6,row_kind='label')
        assert document(f)[1]['source_globals']['identifier_contract']['coverage']=='partial'
        undo(c,named['action'])
        restored,doc=document(f)
        assert restored.revision==old.revision and 'identifier_contract' not in doc['source_globals']
        assert source(c)==baseline


@pytest.mark.parametrize('family',['data_owner','disk_named_range'])
def test_native_identifier_empty_family_transition_normal_workflow(tmp_path,monkeypatch,family,record_property):
    from amiga_reversing.tools import source_identifier_records as identifiers
    transitions=[];validate=identifiers.validate_changes
    def observed(base,changes,removed,**kw):
        for name in ('source_selections','source_globals/labels'):
            old=base.manifest['groups'].get(name)
            # First contract admission also validates unchanged producer
            # families; a label-free owner legitimately has scalar [] here.
            new=changes.get(name,old if 'source_globals/identifier_contract' not in base.manifest['groups'] else None)
            if old and new and (old['kind']=='value' or new['kind']=='value'):
                empty=old if old['kind']=='value' else new
                transitions.append({'family':name,'before':old['kind'],'after':new['kind'],
                    'empty_payload':base._chunk(name,empty['object'])})
        return validate(base,changes,removed,**kw)
    monkeypatch.setattr(identifiers,'validate_changes',observed)
    with real_server() as origin:
        if family=='data_owner':
            from tests.restore_workflow.extended import data_owner
            result=data_owner(Session(origin,{'root':ROOT/'targets'/'unused','target':'unused'}))
            assert result['independent_whole_media'] and result['exact_inverse']
        else:
            from tests.restore_workflow.string_selections import disk_route
            disk_route(Session(origin,{'root':ROOT/'targets'/'unused','target':'unused'}))
        record_property('empty_identifier_transitions',{'case':family,'transitions':transitions})
        assert transitions and all(row['empty_payload']==[] for row in transitions)


@pytest.mark.parametrize('payload',[None,{},[{'unqualified':'producer'}]])
def test_scalar_identifier_family_must_authenticate_as_exact_empty_list(payload,monkeypatch):
    from types import SimpleNamespace
    from amiga_reversing.tools import source_identifier_records as identifiers
    contract={'kind':'value','object':{'sha256':'contract'}};scalar={'kind':'value','object':{'sha256':'scalar'}}
    base=SimpleNamespace(manifest={'header':{},'groups':{'source_globals/identifier_contract':contract,
        'source_globals/labels':scalar}},raw=b'')
    base._chunk=lambda name,descriptor:identifiers.CONTRACT if name=='source_globals/identifier_contract' else payload
    monkeypatch.setattr(identifiers,'_dll',lambda _:object())
    with pytest.raises(ValueError,match='empty|producer'):
        identifiers.validate_changes(base,{'source_globals/labels':scalar},())
