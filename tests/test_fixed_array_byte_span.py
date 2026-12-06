"""Explicit BYTE storage spans do not erase an enclosing fixed record view."""

import pytest

from tests.test_structural_record_views import fixture


def accesses(rows):
    return [a for row in rows for a in row['typed_accesses']]


@pytest.mark.parametrize('kind', ['BYTE', 'UBYTE'])
def test_fixed_cross_row_field_with_declared_byte_span(tmp_path, kind):
    code = (' lea.l TABLE(pc),a6\n move.w 8(a6),d0\n'
            ' move.w 18(a6),d1\n move.w 28(a6),d2\n'
            ' move.w 27(a6),d3\n move.l 28(a6),d4\n move.w 38(a6),d5\n rts\n')
    text, rows = fixture(tmp_path, record_size=10, byte_span=kind, code=code)
    last = [a for a in accesses(rows) if a['field_name'] == 'last']
    assert [a['displacement'] for a in last] == [8, 18, 28]
    assert 'Point_last+Point_SIZEOF(a6)' in text
    assert 'Point_last+2*Point_SIZEOF(a6)' in text
    assert all(a['field_size'] == 2 for a in last)
    assert len(accesses(rows)) == 3  # no cross-field, over-width or out-of-owner symbol


@pytest.mark.parametrize('options', [dict(conflict=True), dict(split=True, gap=2)])
def test_fixed_cross_row_requires_compatible_contiguous_owners(tmp_path, options):
    _, rows = fixture(tmp_path, record_size=10, byte_span='BYTE',
                      code=' lea.l TABLE(pc),a6\n move.w 28(a6),d0\n rts\n', **options)
    assert not accesses(rows)


def test_wide_word_field_is_not_a_byte_storage_span(tmp_path):
    _, rows = fixture(tmp_path, record_size=10, byte_span='WORD',
                      code=' lea.l TABLE(pc),a6\n move.w 28(a6),d0\n rts\n')
    assert not accesses(rows)


def test_existing_exact_start_address_anchor_is_preserved(tmp_path):
    # Existing field names can anchor a wider copy without describing all its
    # bytes. The new BYTE-span admission must not rewrite that older contract.
    _, rows = fixture(tmp_path, code=' lea.l TABLE(pc),a6\n move.l 4(a6),d0\n rts\n')
    assert [a['field_name'] for a in accesses(rows)] == ['z']


def test_existing_compact_array_anchor_is_preserved(tmp_path):
    _, rows = fixture(tmp_path, record_size=10, byte_span='BYTE', compact_seed=True,
                      code=' lea.l TABLE(pc),a6\n move.l 18(a6),d0\n rts\n')
    assert [a['field_name'] for a in accesses(rows)] == ['last']


def test_undeclared_record_tail_is_not_byte_storage_coverage(tmp_path):
    _, rows = fixture(tmp_path, record_size=12, byte_span='BYTE',
                      code=' lea.l TABLE(pc),a6\n move.w 20(a6),d0\n rts\n')
    assert not accesses(rows)


def test_changed_owner_count_does_not_reuse_a_larger_view(tmp_path):
    for count, expected in [(3, True), (2, False)]:
        root = tmp_path / str(count)
        root.mkdir()
        _, rows = fixture(root, count=count, record_size=10, byte_span='BYTE',
                          code=' lea.l TABLE(pc),a6\n move.w 28(a6),d0\n rts\n')
        assert bool(accesses(rows)) is expected
