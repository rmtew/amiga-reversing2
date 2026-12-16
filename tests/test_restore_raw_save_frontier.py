"""Same frozen scalar save; explicit admission is not a default waiver."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from tests.restore_workflow.fixture import ROOT,project_fixture,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.scaling import _measure,raw_scale_source,evaluate


@pytest.mark.parametrize('routing',[None,'source-routes-v2'],ids=['default','admitted'])
def test_raw_scalar_save_authenticated_frontier(tmp_path,routing,record_property):
    samples=[]
    with real_server() as origin:
        parent=Session(origin,{'root':ROOT/'targets'/'unused','target':'unused'})
        for count in (0,192):
            text,metadata=raw_scale_source('code',count)
            path=tmp_path/(str(count)+'.s');path.write_text(text)
            with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
                sample=_measure(parent,fixture,source_routing=routing,read_sets=True)
                sample.update(unrelated=count,payload_sha256=hashlib.sha256(fixture['raw']).hexdigest())
                samples.append(sample)
    failures=evaluate(samples)
    for metric in ('object_hash_bytes','object_hash_bytes_under_lock','object_json_bytes_parsed'):
        values=[s['actual_scope']['save:semantic_job'].get(metric) for s in samples]
        if any(type(value) is not int for value in values) or len(set(values))!=1:
            failures.append(metric+' grows or is unobserved')
    evidence={'routing':routing or 'default','samples':samples,'failures':failures}
    if folder:=os.environ.get('RESTORE_SAVE_FRONTIER_RECEIPTS'):
        target=Path(folder);target.mkdir(parents=True,exist_ok=True)
        (target/((routing or 'default')+'.json')).write_text(json.dumps(evidence,sort_keys=True,indent=2)+'\n')
    record_property('frontier',{'routing':routing or 'default','failures':failures,
        'work':[s['reconciliation']['ordinary_work'] for s in samples]})
    assert failures==[],failures


@pytest.mark.parametrize('damage',['missing','wrong','changed_control'])
def test_admitted_scalar_frontier_cannot_bless_unproved_owner(tmp_path,monkeypatch,damage):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes,definition_checkpoint as dc
    from tests.restore_workflow.cases import OperationRefusal
    path=tmp_path/'proof.s';text,metadata=raw_scale_source('code',0);path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        current=normal.open_current(f['root'],project_root=ROOT);key=scopes.PREFIX+'Pair'
        proof=current.value(key)
        if damage=='missing':groups=current.manifest['groups'].changed({},[key])
        elif damage=='changed_control':
            family='policy/seeded_code_entrypoints'
            rows=current.value(family)
            rows.append({'hunk':0,'addr':4,'name':'unproved_return','seed_origin':'manual_analysis','review_status':'seeded','citation':'Changed control dependency negative.'})
            groups=current.manifest['groups'].changed({family:cc._group(current.store.root,family.split('/'),rows)})
        else:
            proof['dependencies']['source_globals/labels']='f'*64
            groups=current.manifest['groups'].changed({key:cc._group(current.store.root,[key.split('/')[0],'Pair'],proof)})
        with current.store._lock(exclusive=True):
            bad=cc._publish(current.store,{**current.manifest,'groups':groups})
        broader=[]
        def refuse(*args,**kwargs):
            broader.append(1);raise ValueError('unproved owner requires broader analysis')
        monkeypatch.setattr(dc,'reconcile_artifact',refuse)
        row=c.call('inspect',source_offset=0)
        with pytest.raises(OperationRefusal,match='unproved owner requires broader analysis'):
            c.complete(c.call('interpret',expected_revision=row['revision'],command_id='target.custom_struct_field.remove',
                context=row.get('target_context',{'kind':'target'}),parameters={'struct_name':'Pair','offset':2},
                evidence={'reason':'Unproved scalar owner must not save.','evidence_refs':[row['locator']['row_key']]}))
        assert broader and c.call('state')['revision']==bad['revision']


def test_control_metadata_admission_preserves_proof_and_audits_false_binding(tmp_path,monkeypatch):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes
    from amiga_reversing.tools import definition_checkpoint as dc,definition_source_routing as routing
    path=tmp_path/'control.s';text,metadata=raw_scale_source('code',8);path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        prior=normal.open_current(f['root'],project_root=ROOT);before=prior.document()
        proof=prior.value(scopes.PREFIX+'Pair');family='policy/seeded_code_entrypoints'
        admitted=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=base)
        current=normal.open_current(f['root'],project_root=ROOT)
        assert current.document()==before and current.value(scopes.PREFIX+'Pair')==proof
        assert current.manifest['groups'].dependency_identity(family)==proof['dependencies'][family]
        assert current.manifest['groups'].dependency_identity(family,verify=True)==proof['dependencies'][family]
        assert c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=current.revision)['revision']==current.revision
        # An old v2/v3 root remains readable, but a normal read must not
        # silently upgrade it or refresh its accepted scalar proof.
        groups=current.manifest['groups'];replacements={}
        for name in groups:
            if not scopes._control_dependency(name) or name=='source_globals/labels':continue
            binding=groups.index[name];record=cc._read(current.store.root,binding['source_group'])
            if record['schema']=='source-group-header-v4':
                record.pop('logical_metadata_sha256');record['schema']='source-group-header-v2'
                replacements[name]={'source_group':cc._put(current.store.root,record,category='owner-metadata')}
        from amiga_reversing.tools.definition_group_index import MetadataMap
        legacy=dict(current.manifest);legacy.pop('source_dependency_metadata')
        legacy['groups']=MetadataMap(current.store.root,groups.index.changed(replacements).descriptor,groups=True)
        with current.store._lock(exclusive=True):old=cc._publish(current.store,legacy)
        assert c.call('state')['revision']==old['revision']
        c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=old['revision'])
        current=normal.open_current(f['root'],project_root=ROOT)
        assert current.document()==before and current.value(scopes.PREFIX+'Pair')==proof
        assert current.manifest['source_dependency_metadata']==routing.CONTROL_IDENTITIES
        # Normal save and inverse may use the admitted identities, never
        # reserialize a complete indexed control family to recreate them.
        canonical=dc.canonical
        def no_control_rescan(value):
            if isinstance(value,dict) and isinstance(value.get('path'),list):
                if scopes._control_dependency('/'.join(value['path'])) and isinstance(value.get('chunks'),MetadataMap):
                    raise AssertionError('ordinary save reserializes an indexed control dependency')
            return canonical(value)
        stable=current.revision;row=c.call('inspect',source_offset=0)
        from unittest.mock import patch
        with patch.object(dc,'canonical',no_control_rescan):
            saved=c.complete(c.call('interpret',expected_revision=stable,command_id='target.custom_struct_field.remove',
                context=row.get('target_context',{'kind':'target'}),parameters={'struct_name':'Pair','offset':2},
                evidence={'reason':'Admitted fixed scalar dependency.','evidence_refs':[row['locator']['row_key']]}))
            assert 'Pair_second' not in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
            assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==stable
        current=normal.open_current(f['root'],project_root=ROOT)
        groups=current.manifest['groups'];binding=groups.index[family]
        record=cc._read(current.store.root,binding['source_group']);record['logical_metadata_sha256']='f'*64
        replacement={'source_group':cc._put(current.store.root,record,category='owner-metadata')}
        # Same authoritative header and root transaction; no auxiliary proof map.
        from amiga_reversing.tools.definition_group_index import MetadataMap
        bad_groups=MetadataMap(current.store.root,groups.index.changed({family:replacement}).descriptor,groups=True)
        with current.store._lock(exclusive=True):
            cc._publish(current.store,{**current.manifest,'groups':bad_groups})
        broken=normal.open_current(f['root'],project_root=ROOT)
        with pytest.raises(ValueError,match='logical .*metadata identity differs'):broken.authenticate_objects()
