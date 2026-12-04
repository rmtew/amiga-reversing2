"""The work list joins native views; it cannot admit or invent a routine."""
from copy import deepcopy
import pytest
from amiga_reversing.disasm.source_inventory import source_inventory, source_worklist


def fixture():
    blocks=[dict(start_offset=a,end_offset=b,certainty=1) for a,b in ((0,4),(8,10),(10,14),(20,24))]
    def edge(source,target,kind):
        return dict(source_block_index=source,target_block_index=target,kind=kind,
                    source_offset=blocks[source]['start_offset'],target_offset=blocks[target]['start_offset'])
    section=dict(section_index=0,accepted_code_runs=[dict(start_offset=0,end_offset=4),dict(start_offset=8,end_offset=14),dict(start_offset=20,end_offset=24)],
        range_ownerships=[],blocks=blocks,edges=[edge(0,1,3),edge(1,2,2)],
        code_start_refs=[dict(offset=20,reason_name='policy_entry_point',evidence_kind='manual_action_log_entry_point',source_section_index=0,source_offset=0)],
        symbol_origins=[],orphan_code_signals=[dict(offset=32,size=2)],
        rendered_symbol_accesses=[dict(symbol_name=f'abs_0_{offset:08X}',target_offset=offset,target_section_index=0,access_kind='label_statement') for offset in (8,10,32)])
    return dict(sections=[section])


def view(a, **kw):
    return source_worklist(a,source_inventory(a),owner_id='disk',member_id='main',source_version='v1',**kw)


def test_join_preserves_ranges_continuations_and_no_inbound_semantics():
    a=fixture();before=deepcopy(a);result=view(a);items={i['start_offset']:i for i in result['items']}
    assert set(items)=={8,20}  # neither branch continuation nor raw candidate becomes a function
    item=items[8]
    assert (item['start_offset'],item['end_offset'])==(8,10) # entry BLOCK, not next label extent
    assert item['native_function_candidate']['ranges']==[dict(start_offset=8,end_offset=14)]
    assert item['native_function_candidate']['callers'][0]['source_offset']==0
    assert item['native_function_candidate']['owned_blocks'][1]['start_offset']==10
    assert 'no_recorded_synchronous_inbound' in items[20]['reasons']
    assert 'not mean dead or unexecuted' in items[20]['next_action']
    assert a==before


def test_operator_witness_links_cannot_clear_native_gap_or_assert_execution():
    result=view(fixture(),evidence_links={20:['docs/already-observed.md']})
    item=next(i for i in result['items'] if i['start_offset']==20)
    assert item['reviewer_evidence_links']==['docs/already-observed.md']
    assert item['status']=='review_candidate_not_admission'
    assert item['reasons']==['no_recorded_synchronous_inbound']
    assert item['native_function_candidate']['callers']==[]
    assert item['source_version']=='v1' and item['owner_id']=='disk' and item['member_id']=='main'
    assert next(i for i in result['items'] if i['start_offset']==8)['reviewer_evidence_links']==[]


def test_reject_missing_identity():
    a=fixture()
    with pytest.raises(ValueError,match='owner, member and source version'):
        source_worklist(a,source_inventory(a),owner_id='',member_id='main',source_version='v1')


def test_cli_snapshot_filter_and_early_option_refusal(tmp_path, monkeypatch, capsys):
    import json
    import sys
    from amiga_reversing.tools.source_inventory import main
    path=tmp_path/'analysis.json'
    path.write_text(json.dumps(fixture()))
    monkeypatch.setattr(sys,'argv',['inventory','--target','disk','--analysis-json',str(path),
        '--work-list','--owner-id','disk','--member-id','main','--source-version','v1',
        '--work-offset','0x14','--evidence-at','0x14','docs/already-observed.md'])
    main()
    payload=json.loads(capsys.readouterr().out)
    assert [i['start_offset'] for i in payload['items']]==[20]
    assert payload['snapshot_provenance']['kind']=='provided_native_analysis_json'
    assert payload['snapshot_provenance']['analyzer_identity'] is None
    monkeypatch.setattr(sys,'argv',['inventory','--target','disk','--work-list'])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code==2 # No binary resolve/preparation happens.
