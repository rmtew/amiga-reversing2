"""Positive whole-primary scene: retained control and append's real route red.

No backend implementation, admission spoofing, private input or identity choice.
"""
import pytest
from tests.test_current_component_composition import canonical_multi_owner_scene


def test_append_positive_multi_owner_workflow(tmp_path,record_property):
    # Refusal is safe current behavior but RED for the replacement requirement.
    # The same complete positive scenario remains executable after admission.
    canonical_multi_owner_scene(tmp_path,record_property,'caller_note',backend='append-first')


def test_public_multi_owner_selective_inverse_without_rebuild(tmp_path,record_property):
    # Same real behavior; avoid repeating the full media oracle for inverse controls.
    canonical_multi_owner_scene(tmp_path,record_property,'caller_note',full_oracle=False)
