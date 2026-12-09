"""Storage naming preserves source ownership without asserting pointer contents."""
import pytest

from amiga_reversing.disasm import c_backend
from tests.test_app_cursor_propagation import cursor_artifact


@pytest.mark.parametrize('width', ['l', 'w'])
def test_source_backed_slot_owns_generated_label_but_not_pointee(tmp_path, width):
    # Word absolute instruction is four bytes; RTS ends the reachable region.
    artifact, original = cursor_artifact(tmp_path,
        f'movea.{width} $1006.w,a0\n rts\nholder: dc.l $1234', regions=False,
        metadata_extra={'absolute_storage_slots': [{'address': 0x1006, 'size': 4,
            'symbol': 'current_slot', 'storage_kind': 'pointer'}]})
    try:
        text = artifact.inline_source_text_with_profile()[0]
        assert 'current_slot:' in text
        assert f'movea.{width} current_slot.w,a0' in text.lower()
        assert 'current_slot\tEQU\tcurrent_slot' not in text
        rebuilt, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', text,
            include_dir=c_backend.PROJECT_ROOT/'ext/amiga_includes/ndk_2.0/include')
        assert rebuilt == original
    finally:
        artifact.close()


def test_authored_source_name_wins_over_slot_spelling(tmp_path):
    artifact, original = cursor_artifact(tmp_path,
        'movea.l $1006.w,a0\n rts\nholder: dc.l $1234', regions=False,
        metadata_extra={'absolute_storage_slots': [{'address': 0x1006, 'size': 4,
            'symbol': 'current_slot', 'storage_kind': 'pointer'}],
            'seeded_entities': [{'hunk': 0, 'addr': 6, 'end': 10, 'name': 'authored_holder',
                                    'data_unit': 'long', 'subtype': 'data'}]})
    try:
        text = artifact.inline_source_text_with_profile()[0]
        assert 'authored_holder' in text
        assert 'movea.l authored_holder.w,a0' in text.lower()
        assert 'current_slot:' not in text
        assert c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', text,
            include_dir=c_backend.PROJECT_ROOT/'ext/amiga_includes/ndk_2.0/include')[0] == original
    finally:
        artifact.close()
