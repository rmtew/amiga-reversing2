"""First real-save integration discriminator, before any append writer adoption.

The current producer must hand a storage backend logical owned records, not
persist/read back the old nested object graph to construct that handoff. The
strict arm deliberately remains red if the real proposal violates this seam.
No append implementation or performance result is simulated by this observer.
"""
import json
import inspect
from pathlib import Path
import pytest
from tests.restore_workflow.fixture import real_server,ROOT
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('require_primary_handoff',[False,True])
def test_normal_field_note_primary_handoff(tmp_path,monkeypatch,record_property,disk,require_primary_handoff):
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.tools import definition_region_storage as regions
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,**route)['revision']
        before=c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)
        put=cc._put;evaluate=regions.evaluate
        nested=[];native=[];refusal=None;saved=None
        def store(root,value,**kwargs):
            if isinstance(value,dict) and set(value) in ({'run','next'},{'children'}):
                if not nested:
                    frames=[f for f in inspect.stack()[1:16] if str(ROOT) in f.filename]
                    nested.append({'shape':sorted(value),'child_identity_kind':'digest-only',
                        'consumer_stack':[{'function':f.function,'path':str(Path(f.filename).relative_to(ROOT)),
                                           'line':f.lineno} for f in frames]})
                if require_primary_handoff:
                    raise ValueError('append primary handoff blocked: real save preparation persists old digest-only routing')
            return put(root,value,**kwargs)
        def solve(*a,**kw):
            result=evaluate(*a,**kw);native.append(True);return result
        monkeypatch.setattr(cc,'_put',store)
        # project_index imported its store function; instrument its real writer
        # too, without replacing any semantic producer or dispatch result.
        from amiga_reversing.tools import definition_project_index as index
        monkeypatch.setattr(index,'_store',store)
        monkeypatch.setattr(regions,'evaluate',solve)
        try:
            saved=c.complete(c.call('interpret_batch',expected_revision=base,
                entries=field_batch(before,'append_handoff',comment='Atomic real handoff control.'),**route),
                **({'member_id':route['member_id']} if disk else {}))
        except OperationRefusal as error:refusal=str(error)
        if saved is not None:
            current=c.call('inspect',expected_revision=saved['revision'],source_offset=6,
                include_outgoing_references=True,**route)
            assert 'Pair_append_handoff' in str(current) and 'Atomic real handoff control.' in str(current)
            assert 'Pair_append_handoff' in str(current['outgoing_references'])
        else:
            assert require_primary_handoff and 'append primary handoff blocked' in refusal
            assert c.call('inspect',expected_revision=base,source_offset=6,
                include_outgoing_references=True,**route)==before
        if saved is not None:assert native,'baseline must exercise the real selected solver'
        if not require_primary_handoff or saved is None:
            assert nested,'must observe the actual old routing dependency, not a missing API option'
        record_property('primary_handoff',json.dumps({'disk':disk,'strict':require_primary_handoff,
            'native_completed':bool(native),'first_nested_dependency':nested[0] if nested else None,
            'saved':saved is not None,'refusal':refusal,'source_unchanged_on_refusal':saved is None,
            'backend_implemented':False,'scope':'normal field+note preparation seam; not append backend qualification'}))
        assert saved is not None,'real owned-record handoff is blocked: '+str(nested[0] if nested else None)
