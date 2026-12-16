"""Connected whole-primary scenes through the normal public CLI/server."""
import pytest
from tests.test_current_component_composition import canonical_multi_owner_scene


def test_append_positive_multi_owner_workflow(tmp_path,record_property):
    canonical_multi_owner_scene(tmp_path,record_property,'caller_note',backend='append-first')


def test_append_shared_caller_change_refuses_coupled_publication(tmp_path,record_property):
    canonical_multi_owner_scene(tmp_path,record_property,'caller_type',backend='append-first',full_oracle=False)


def test_public_multi_owner_selective_inverse_without_rebuild(tmp_path,record_property):
    # Same real behavior; avoid repeating the full media oracle for inverse controls.
    canonical_multi_owner_scene(tmp_path,record_property,'caller_note',full_oracle=False)
