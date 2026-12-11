"""Mixed native source universe: a red bound, with a discriminating omission oracle.

No fast rename or candidate certificate is manufactured here. Native capture and
normal saves remain the only producers; this fixture includes a real non-code
pointer expression plus nominal source declarations as well as instructions.
"""
import copy
import os
from contextlib import contextmanager

import pytest

from tests.restore_workflow.fixture import ROOT, project_fixture, real_server, fresh_server, nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate, undo, source, clean_reopen_agreement
from tests.restore_workflow.scope import measured, set_phase
from amiga_reversing.disasm import restoration_current as normal
from amiga_reversing.tools import definition_checkpoint as dc, source_definition_records as sr
from amiga_reversing.tools.source_identifier_records import validate_document

ASM=' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n lea values(pc),a1\n rts\nvalues: dc.w 1\nptr: dc.l values\n'


@contextmanager
def mixed_owner(tmp_path, extra=0):
    path=tmp_path/'mixed.s'
    path.write_text(ASM+''.join(' moveq #0,d3\n rts\n' for _ in range(extra)))
    fields=nominal_pair_metadata()
    fields['seeded_entities']=[dict(type='data',hunk=0,addr=a,end=b,unit=u,subtype=s,name=n,
        seed_origin='manual_analysis',review_status='seeded',citation='Exact public data extent.')
        for a,b,u,s,n in [(10,12,'word','raw','Values'),(12,16,'pointer','pointer_table','PointerCells')]]
    fields['seeded_code_entrypoints']=[dict(hunk=0,addr=16+4*n,name='extra_'+str(n),
        seed_origin='manual_analysis',review_status='seeded',citation='Independent public routine.') for n in range(extra)]
    with project_fixture(source_path=path,metadata_fields=fields) as f, real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        current=normal.open_current(f['root'],project_root=ROOT)
        document=current.document();text=source(c)
        assert 'Pair_second(a0)' in text and 'Pair_second RS.W 1' in text
        assert 'Values(pc)' in text and 'dc.l Values' in text
        expressions=document['source_globals']['expressions']
        assert any(e['kind']==4 and e['source_offset']==12 and e['target_offset']==10 for e in expressions)
        assert any(d['name']=='Pair_second' for d in document['source_globals']['declarations'])
        yield c,f,current,document,base,text


@pytest.mark.parametrize('extra',[0,64])
def test_mixed_producer_rename_has_bounded_total_work(tmp_path,extra,record_property):
    """Intentionally red until the real normal rename proves complete scope."""
    with mixed_owner(tmp_path,extra) as (c,f,current,document,base,before):
        set_phase('mixed_rename')
        with measured() as work:
            changed=mutate(c,'label.rename',{'name':'RenamedValues'},offset=10,row_kind='label')
        after=source(c)
        assert 'RenamedValues(pc)' in after and 'dc.l RenamedValues' in after
        assert 'Pair_second RS.W 1' in after and 'Pair_second(a0)' in after
        clean_reopen_agreement(c)
        with fresh_server() as (origin,counts):
            fresh=Session(origin,f)
            assert source(fresh)==after
        assert not any(counts.values())
        if extra==0 and os.environ.get('RESTORE_MIXED_RENAME_FINAL_VERIFY')=='1':
            proof=c.call('verify',expected_revision=changed['revision'])
            assert proof['exact'] and proof['framework_exact']
            record_property('independent_changed_byte_proof',{k:proof[k] for k in ('exact','framework_exact','receipt_id')})
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before
        record_property('mixed_rename_work',{'unrelated_code':extra,
            'ordinary_work':changed['job']['reconciliation']['ordinary_work'],
            'actual_work':{p:{k:v for k,v in row.items() if isinstance(v,(int,float))} for p,row in work.items() if p!='__coverage__'},
            'source_records':{'expressions':len(document['source_globals']['expressions']),
                'declarations':len(document['source_globals']['declarations']),
                'selections':len(document['source_selections'])},
            'contribution_coverage':document['source_globals']['identifier_contract']})
        assert not changed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'], \
            'Complete mixed-producer rename still materializes the whole owner; bound is not qualified'


def test_omitted_data_producer_is_invisible_to_base_contributions_but_not_source_oracle(tmp_path,record_property):
    """Negative control: hashing only the new base records is not completeness."""
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        omitted=copy.deepcopy(document)
        omitted['source_globals']['expressions']=[e for e in omitted['source_globals']['expressions']
            if not(e['kind']==4 and e.get('source_offset',0)==12)]
        assert len(omitted['source_globals']['expressions'])==len(document['source_globals']['expressions'])-1
        assert omitted['source_selections']==document['source_selections']
        assert omitted['source_globals']['labels']==document['source_globals']['labels']
        assert omitted['source_globals']['declarations']==document['source_globals']['declarations']
        # The partial classifier deliberately cannot certify this producer. Do
        # not pretend its success authenticates the complete effective program.
        validate_document(omitted,current.raw)
        omitted['source_definition_admission_sha256']=dc.sha(dc.canonical({k:omitted[k]
            for k in ('source_globals','source_selections','source_presentation')}))
        omitted=dc.seal(omitted)
        artifact=sr.open_source_artifact(omitted,current.original)
        try:missed=artifact.inline_source_text_with_profile()[0]
        finally:artifact.close()
        assert 'dc.l Values' not in missed and 'dc.l Values' in before
        assert missed!=before  # A missing consumer fails the exact source oracle.
        assert c.ready()['revision']==base and source(c)==before  # Never publish it.
        record_property('omitted_producer_control',{'partial_base_validation_passed':True,
            'base_records_identical':True,'full_source_oracle_rejected_omission':True,
            'omitted_source_site':12,'native_expression_kind':4,'persisted':False})


@pytest.mark.parametrize('collision',[False,True])
def test_mixed_universe_safe_fallback_composes_or_refuses_namespace_race(tmp_path,collision):
    import threading
    from unittest.mock import patch
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        row=c.call('inspect',source_offset=10,row_kind='label')
        entered,released=threading.Event(),threading.Event()
        native=dc.reconcile_artifact
        def gate(*a,**kw):
            if not entered.is_set():
                entered.set();assert released.wait(30),'mixed rename watchdog'
            return native(*a,**kw)
        with patch.object(dc,'reconcile_artifact',gate):
            pending=c.call('interpret',expected_revision=base,command_id='label.rename',
                context=row['commands']['context'],parameters={'name':'Destination'},
                evidence={'reason':'Exact public instruction and data consumers.',
                          'evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(15)
            try:
                assert 'dc.l Values' in source(c)  # Foreground browse while gated.
                foreground=(mutate(c,'target.equate.add',{'name':'Destination','value':17}) if collision else
                    mutate(c,'comment.edit',{'text':'Independent mixed-owner note.'},offset=8))
            finally:released.set()
            if collision:
                with pytest.raises(OperationRefusal,match='conflict|collision|duplicate|changed'):
                    c.complete(pending)
                assert c.ready()['revision']==foreground['revision']
                assert 'Destination(pc)' not in source(c) and 'dc.l Values' in source(c)
            else:
                renamed=c.complete(pending)
                assert 'Destination(pc)' in source(c) and 'dc.l Destination' in source(c)
                assert 'Independent mixed-owner note.' in source(c)
                clean_reopen_agreement(c)
                undo(c,renamed['action'])
                assert 'Independent mixed-owner note.' in source(c) and 'dc.l Values' in source(c)
        clean_reopen_agreement(c)
        undo(c,foreground['action']);assert c.ready()['revision']==base and source(c)==before
