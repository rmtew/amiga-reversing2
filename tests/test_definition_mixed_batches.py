"""Safety controls around the normal harness's composed scalar save.

The frozen live-session test supplies the normal raw/disk CLI and clean oracle.
These focused controls exercise atomic failure and concurrent cell boundaries.
"""
import contextlib
import copy

import pytest

from amiga_reversing.disasm.restoration_current import _source, admit, open_current
from amiga_reversing.disasm.restoration_current_semantics import undo
from amiga_reversing.tools import definition_components as cc, definition_type_scopes as scopes
from amiga_reversing.tools.definition_source_diff import compare
from tests.restore_workflow.fixture import ROOT, project_fixture
from tests.restore_workflow.working_session import _fixture_source


@contextlib.contextmanager
def owner(tmp_path):
    text, metadata = _fixture_source(2, 2)
    path = tmp_path/'mixed.s'
    path.write_text(text)
    with project_fixture(source_path=path, metadata_fields=metadata) as fixture:
        admit(fixture['root'], project_root=ROOT)
        yield fixture, open_current(fixture['root'], project_root=ROOT)


def save(fixture, current, *, nominal=False, note=True):
    pending = {}
    intents = [('target.code.register_seed.add', {'hunk':0, 'addr':12, 'register':'A1', 'struct_name':'Other'})] if nominal else [
        ('target.custom_struct_field.rename', {'struct_name':'Pair', 'offset':2, 'name':'updated'})]
    result = scopes.save(current, fixture['root'], _source(fixture['root'], ROOT), intents,
                         pending=pending, comments=[(6,'Atomic reader note.')] if note else ())
    assert pending['reconciliation']['ordinary_work']['decoded_instruction_visits'] == 2
    return result


def test_mixed_atomic_inverse_preserves_independent_semantics_and_notes(tmp_path, monkeypatch):
    with owner(tmp_path) as (fixture, base):
        commit = cc.ScopedComponentUpdate.commit
        foreground = []
        def race(update):
            with monkeypatch.context() as inner:
                inner.setattr(cc.ScopedComponentUpdate, 'commit', commit)
                separate = save(fixture, base, nominal=True, note=False)
                foreground.append(separate.add_comment(offset=12, text='Independent note.', expected_revision=separate.revision))
            return commit(update)
        with monkeypatch.context() as inner:
            inner.setattr(cc.ScopedComponentUpdate, 'commit', race)
            changed = save(fixture, base)
        fresh = open_current(fixture['root'], project_root=ROOT)
        assert fresh.revision == changed.revision
        assert 'Pair_updated' in str(fresh.value('source_globals/expressions'))
        assert 'Other_extra' in str(fresh.value('source_globals/expressions'))
        assert len(fresh.value('policy/entry_comments')) == 2
        # Undo just this field+note delta. The unrelated role and note survive.
        restored = undo(fresh, foreground[0].revision, changed.revision, restore_comments=True,
                        directory=fixture['root'], source=_source(fixture['root'], ROOT))
        assert restored.revision == foreground[0].revision
        assert 'Other_extra' in str(restored.value('source_globals/expressions'))
        assert 'Independent note.' in str(restored.value('policy/entry_comments'))
        assert 'Pair_updated' not in str(restored.value('source_globals/expressions'))


def test_invalid_note_cannot_publish_half_a_batch(tmp_path):
    with owner(tmp_path) as (fixture, base):
        with pytest.raises((ValueError, RuntimeError)):
            scopes.save(base, fixture['root'], _source(fixture['root'],ROOT), [
                ('target.custom_struct_field.rename', {'struct_name':'Pair','offset':2,'name':'updated'})],
                pending={}, comments=[(6,'x'*192)])
        assert open_current(fixture['root'], project_root=ROOT).revision == base.revision


@pytest.mark.parametrize('change', ['same_type_role', 'same_note', 'proof'])
def test_true_dependency_conflict_never_loses_foreground(tmp_path, monkeypatch, change):
    with owner(tmp_path) as (fixture, base):
        commit = cc.ScopedComponentUpdate.commit
        accepted = []
        def race(update):
            if change == 'same_note':
                # Annotation now uses the same publisher. Gate only the
                # original semantic save, not its deliberate foreground rival.
                with monkeypatch.context() as inner:
                    inner.setattr(cc.ScopedComponentUpdate,'commit',commit)
                    accepted.append(base.add_comment(offset=6,text='Foreground wins.',expected_revision=base.revision))
            elif change == 'same_type_role':
                with monkeypatch.context() as inner:
                    inner.setattr(cc.ScopedComponentUpdate,'commit',commit)
                    accepted.append(scopes.save(base,fixture['root'],_source(fixture['root'],ROOT),[
                        ('target.code.register_seed.add',{'hunk':0,'addr':12,'register':'A1','struct_name':'Pair'})],pending={}))
            else:
                name = scopes.ROUTINES+'00000006'
                record = copy.deepcopy(base._borrow_value(name));record['known_inbound'] += 1
                candidate = cc.ScopedComponentUpdate(base,{name:cc._group(base.store.root,['source_routine_boundaries','00000006'],record)},
                                                     {name:base.manifest['groups'][name]})
                accepted.append(commit(candidate))
            return commit(update)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',race)
        with pytest.raises(cc.DefinitionDependencyConflict):
            save(fixture,base)
        assert open_current(fixture['root'],project_root=ROOT).revision == accepted[0].revision


def test_diff_is_pinned_and_consumes_changed_cells_without_render(tmp_path,monkeypatch):
    with owner(tmp_path) as (fixture, base):
        changed = save(fixture,base)
        newest = changed.add_comment(offset=12,text='Later head.',expected_revision=changed.revision)
        def forbidden(*args,**kwargs):raise AssertionError('whole document or renderer used')
        monkeypatch.setattr(cc.CurrentDefinitions,'document',forbidden)
        monkeypatch.setattr(cc.CurrentDefinitions,'_source_snapshot',forbidden)
        result = compare(base,changed)
        assert newest.revision != result['revision'] == changed.revision
        assert result['affected_routines'] == [6]
        assert result['operands'] == [{'section_index':0,'source_offset':6,'operand_index':0,
                                      'before':'Pair_second','after':'Pair_updated'}]
        assert not result['unassigned']
        assert {r['name'] for r in result['global_definitions']['declarations']['added']} == {'Pair_updated'}
        assert {r['name'] for r in result['global_definitions']['declarations']['removed']} == {'Pair_second'}
        assert compare(changed,base)['references']['removed'] == result['references']['added']
        assert compare(base,base)['affected_routines'] == []


def test_diff_wrong_header_and_consumed_corruption_refuse(tmp_path):
    with owner(tmp_path) as (fixture, base):
        changed = save(fixture,base)
        assert changed.manifest['header'] is not base.manifest['header']
        assert changed.manifest['header']['input'] is not base.manifest['header']['input']
        header = changed.manifest['header'];original=header['member']
        header['member']='wrong-owner'
        with pytest.raises(ValueError,match='identical authenticated'):
            compare(base,changed)
        header['member']=original
        desc=next(d for k,d in changed.manifest['groups']['source_globals/expressions']['chunks'].items()
                  if d!=base.manifest['groups']['source_globals/expressions']['chunks'].get(k))
        # Changed objects are authenticated on a fresh process/read, never
        # trusted merely because a manifest has the expected spelling.
        path=changed.store.root/'objects'/(desc['sha256']+'.json')
        path.chmod(0o600)
        path.write_bytes(b'X'*desc['size'])
        fresh=open_current(fixture['root'],project_root=ROOT)
        with pytest.raises(ValueError):compare(base,fresh)


def test_semantic_observation_withdrawal_preserves_unaffected_sites(tmp_path):
    with owner(tmp_path) as (fixture,base):
        observed=lambda current:[r for r in current.document()['source_dependencies']['rows'] if r['kind'] in (11,12,13)]
        before=observed(base)
        assert any(r['kind']==12 and r['consumer']==12 for r in before)
        independent=[r for r in before if r['consumer']==6]
        assert independent
        changed=save(fixture,base,nominal=True,note=False)
        after=observed(open_current(fixture['root'],project_root=ROOT))
        assert not any(r['consumer']==12 for r in after)
        assert [r for r in after if r['consumer']==6]==independent
