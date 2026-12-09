"""Control edits reuse native provenance and refuse unproved ownership."""
import contextlib
import copy
import json

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from tests.restore_workflow.fixture import project_fixture


def sealed(document, policy):
    return dc.seal({**document, 'policy':policy, 'admission_policy_sha256':dc.sha(dc.canonical(policy))})


def test_current_root_name_is_rendered_but_explicit_source_owner_wins():
    for explicit in (False, True):
        with project_fixture() as fixture:
            policy=json.loads((fixture['root']/'target_metadata.json').read_text())
            if explicit:
                policy['seeded_code_labels'].append({'hunk': 0,'addr': 36,'name': 'owned_anchor'})
            before, artifact, _=dc.migrate(fixture['original'],policy,member='public',source_revision='public',
                load_address=4096,entry_address=4096,capture_source_definitions=True)
            artifact.close()
            policy={**policy,'seeded_code_entrypoints':[{'hunk': 0,'addr': 36,'name': 'root_name'}]}
            candidate=sealed(before,policy)
            artifact, captured, _=dc.reconcile_artifact(candidate,fixture['original'],control=True)
            with contextlib.closing(artifact):
                candidate={**candidate,'definitions':{k:captured[k] for k in candidate['definitions']}}
                candidate=sr.capture_source_definitions(candidate,artifact,captured)
                assert artifact._definition_profile['control_work']['admitted']==2
            clean, artifact, _=dc.migrate(fixture['original'],policy,member='public',source_revision='public',
                load_address=4096,entry_address=4096,capture_source_definitions=True)
            with contextlib.closing(artifact):
                text=artifact.inline_source_text_with_profile()[0]
            assert ('owned_anchor:' if explicit else 'root_name:') in text
            for key in ('source_globals','source_selections','source_presentation'):
                assert candidate[key]==clean[key]


@pytest.mark.parametrize('change', ['target','dynamic','dispatch','input'])
def test_changed_or_unknown_control_provenance_refuses(change):
    with project_fixture() as fixture:
        policy=json.loads((fixture['root']/'target_metadata.json').read_text())
        before, artifact, _=dc.migrate(fixture['original'],policy,member='public',source_revision='public',
            load_address=4096,entry_address=4096,capture_source_definitions=True)
        artifact.close()
        candidate=copy.deepcopy(before)
        if change in ('target','dynamic'):
            edge=next(r for r in candidate['definitions']['facts'] if r['kind']==1 and r['reason']==4)
            if change=='target': edge['offset']=20
            else: edge['code_start_evidence_kind']=16
        elif change=='dispatch':
            candidate['definitions']['relative_dispatches']=[{**{name:0 for name,_ in dc.Dispatch._fields_},
                'table_offset':28,'table_size':4,'entry_size':2,'consumer_offset':14}]
        else:
            raw=fixture['original'].read_bytes()
            fixture['original'].write_bytes(bytes([raw[0]^1])+raw[1:])
        policy={**policy,'seeded_code_entrypoints':[{'hunk': 0,'addr': 36,'name': 'new_root'}]}
        candidate=sealed(candidate,policy)
        with pytest.raises(ValueError,match='control-root reconciliation refused|original input bytes'):
            dc.reconcile_artifact(candidate,fixture['original'],control=True)


def test_unrooted_cycle_cannot_be_silently_withdrawn_as_owned_code(tmp_path):
    from tests.test_app_cursor_propagation import cursor_artifact
    artifact, _=cursor_artifact(tmp_path,'rts\n cycle: bra.s cycle\n extra: rts',regions=False)
    artifact.close()
    original=tmp_path/'input.bin'
    policy={'seeded_code_entrypoints':[{'hunk':0,'addr':2,'name':'cycle'}]}
    document,artifact,_=dc.migrate(original,policy,member='public',source_revision='public',
        load_address=4096,entry_address=4096,capture_source_definitions=True)
    artifact.close()
    facts=document['definitions']['facts']
    facts[:]=[r for r in facts if not(r['kind']==1 and r['offset']==2 and r['reason']==3)]
    accepted=next(r for r in facts if r['kind']==2 and r['offset']==2)
    accepted.update(reason=4,source_offset=2)
    policy={**policy,'seeded_code_entrypoints':policy['seeded_code_entrypoints']+[{'hunk':0,'addr':4,'name':'extra'}]}
    with pytest.raises(ValueError,match='existing acceptance lacks root reachability'):
        dc.reconcile_artifact(sealed(document,policy),original,control=True)


def test_normal_shared_root_frozen_export_rebuilds_original():
    import hashlib

    from tests.restore_workflow.cases import mutate
    from tests.restore_workflow.fixture import SOURCE, real_server
    from tests.restore_workflow.run import Session

    with project_fixture(source_path=SOURCE.with_name('shared-roots.s')) as fixture, real_server() as origin:
        session=Session(origin,fixture)
        session.call('state',migrate_current_definitions=True)
        mutate(session,'target.custom_struct.add',{'name':'SavedRecord','size':2,
            'fields':[{'name':'value','type':'WORD','offset':0,'size':2}]})
        mutate(session,'target.data.seed',{'hunk':0,'addr':34,'end':38,'name':'saved_payload','unit':'word'})
        for offset,name in [(10,'root_a'),(18,'root_b')]:
            mutate(session,'target.code.seed',{'hunk':0,'addr':offset,'name':name})
        revision=session.ready()['revision']
        verified=session.call('verify',expected_revision=revision)
        digest=hashlib.sha256(fixture['raw']).hexdigest()
        assert verified['exact'] and verified['framework_exact']
        assert verified['subject_revision']==revision
        assert verified['original_sha256']==verified['output_sha256']==digest
        assert verified['oracle']['output_sha256']==digest
        assert session.ready()['revision']==revision
