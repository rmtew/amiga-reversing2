"""Canonical member scope cannot be inferred from an address or byte hash."""
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.tools.runtime_analysis import (
    analysis_scope,
    build_project_listing_artifact_profile,
    member_analysis_scope,
)


@pytest.fixture(params=['dos','ndos'])
def fixture(tmp_path,monkeypatch,request):
    data=b'canonical member bytes';sha=hashlib.sha256(data).hexdigest()
    closed=[];built=[];owner=SimpleNamespace(root=tmp_path,project_root=tmp_path,
        manifest={'id':'synthetic-'+request.param},revision='revision-one')
    owner.members={key:{'size':len(data),'sha256':sha,'analysis':{'state':'editable'},
        'context':{'address_model':'runtime_absolute','load_address':0x800}}for key in ['main','other','alias']}
    owner.owner=lambda key:('main',4)if key=='alias'else(key,0)
    def source(member,values):
        p=tmp_path/(member+'.bin');p.write_bytes(values[member]);metadata=tmp_path/(member+'.json');metadata.write_text('{}');return SimpleNamespace(path=p),metadata
    owner._analysis_input=source
    monkeypatch.setattr(DiskSet,'load',lambda *a,**k:owner)
    def build(source,**kw):
        name=Path(kw['metadata_path']).stem;built.append(name)
        return 0,{},SimpleNamespace(close=lambda:closed.append(name))
    monkeypatch.setattr(c_backend,'build_listing_artifact_profile_from_binary_source',build)
    monkeypatch.setattr(c_backend,'build_project_listing_artifact_profile',lambda target:(0,{},SimpleNamespace(close=lambda:closed.append('raw'))))
    return owner,data,built,closed


def test_member_subject_and_cache_keys_preserve_identity_even_for_identical_bytes(fixture):
    owner,data,built,closed=fixture;target=owner.manifest['id']
    with analysis_scope():
        for member in ['main','other']:
            with member_analysis_scope(owner,member,{member:data})as(source,subject):
                a=build_project_listing_artifact_profile(target)[2]
                b=build_project_listing_artifact_profile(target)[2]
                assert a._runtime_member_subject==subject==b._runtime_member_subject
                assert subject['analysis_member_id']==member and source.path.read_bytes()==data
                a.close();b.close();assert not closed
        raw=build_project_listing_artifact_profile(target)[2]
        assert not hasattr(raw,'_runtime_member_subject')
    assert built==['main','other']and closed==['main','other','raw']


@pytest.mark.parametrize('value',[None,b'X'*22,'digest assertion'])
def test_missing_wrong_same_size_or_nonbyte_values_fail_before_analysis(fixture,value):
    owner,_,built,_=fixture
    with analysis_scope(), pytest.raises(ValueError,match='bytes or analysis'), member_analysis_scope(owner,'main',{'main':value}):
        pass
    assert not built


def test_child_alias_and_duplicate_binding_are_not_independent_owners(fixture):
    owner,data,_,_=fixture
    with analysis_scope():
        with pytest.raises(ValueError,match='independent'), member_analysis_scope(owner,'alias',{'alias':data}):
            pass
        with member_analysis_scope(owner,'main',{'main':data}), pytest.raises(ValueError,match='already bound'), member_analysis_scope(owner,'other',{'other':data}):
            pass


def test_binding_requires_an_owned_analysis_lifetime(fixture):
    owner,data,_,_=fixture
    with pytest.raises(ValueError,match='owning analysis scope'), member_analysis_scope(owner,'main',{'main':data}):
        pass


def test_revision_change_during_native_build_closes_the_rejected_artifact(fixture,monkeypatch):
    owner,data,_,closed=fixture
    def build(*a,**kw):
        owner.revision='revision-two'
        return 0,{},SimpleNamespace(close=lambda:closed.append('rejected'))
    monkeypatch.setattr(c_backend,'build_listing_artifact_profile_from_binary_source',build)
    with analysis_scope(), pytest.raises(ValueError,match='revision changed'), member_analysis_scope(owner,'main',{'main':data}):
        build_project_listing_artifact_profile(owner.manifest['id'])
    assert closed==['rejected']


def test_modified_cache_bytes_cannot_become_a_new_runtime_source(fixture):
    owner,data,built,_=fixture
    def changed():
        with member_analysis_scope(owner,'main',{'main':data})as(source,_):
            source.path.write_bytes(b'X'*len(data))
            build_project_listing_artifact_profile(owner.manifest['id'])
    with analysis_scope(), pytest.raises(ValueError,match='source bytes changed'):
        changed()
    assert not built


def test_already_cached_analysis_rechecks_member_bytes_before_lending(fixture):
    owner,data,built,closed=fixture
    def changed():
        with member_analysis_scope(owner,'main',{'main':data})as(source,_):
            build_project_listing_artifact_profile(owner.manifest['id'])
            source.path.write_bytes(b'X'*len(data))
            build_project_listing_artifact_profile(owner.manifest['id'])
    with analysis_scope(), pytest.raises(ValueError,match='source bytes changed'):
        changed()
    assert built==closed==['main']


def test_real_synthetic_dos_ndos_owner_uses_the_same_member_source_path(tmp_path,monkeypatch):
    from tests.test_disk_set import fixture as disk_fixture
    project,target,paths,_=disk_fixture(tmp_path)
    owner=DiskSet.load(target,project_root=project);values,_,_=owner.recover(paths)
    seen=[]
    def native(source,**kw):
        seen.append((source.backend_name,source.path.read_bytes(),kw['metadata_path']))
        return 0,{},SimpleNamespace(close=lambda:None)
    monkeypatch.setattr(c_backend,'build_listing_artifact_profile_from_binary_source',native)
    with analysis_scope(), member_analysis_scope(owner,'main',values)as(source,subject):
        artifact=build_project_listing_artifact_profile(owner.manifest['id'])[2]
        assert artifact._runtime_member_subject==subject
        assert source.path.read_bytes()==values['main']
    assert len(seen)==1 and seen[0][0]=='amiga-raw'and seen[0][1]==values['main']
    assert seen[0][2].is_file()


def test_same_size_metadata_change_invalidates_borrow_before_reuse(fixture):
    owner,data,built,_=fixture
    with analysis_scope():
        with pytest.raises(ValueError,match='metadata bytes changed'):
            with member_analysis_scope(owner,'main',{'main':data}):
                build_project_listing_artifact_profile(owner.manifest['id'])[2].close()
                (owner.root/'main.json').write_text('[]')
                build_project_listing_artifact_profile(owner.manifest['id'])
    assert built==['main']
