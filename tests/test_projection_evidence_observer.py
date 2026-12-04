from contextlib import contextmanager
from types import SimpleNamespace
import pytest
from amiga_reversing.disasm import c_backend as c


def setup_projection(monkeypatch):
    events = []

    class Artifact:
        def source_projection_with_profile(self, **kwargs):
            events.append("project")
            return "source", {}, None

        def close(self):
            events.append("close")

    artifact = Artifact()

    def create(*args, **kwargs):
        events.append("construct")
        return artifact

    @contextmanager
    def source_file(*args, **kwargs):
        yield SimpleNamespace(platform_name="amiga")

    monkeypatch.setattr(c, "_source_file_for_c_backend", source_file)
    monkeypatch.setattr(c, "_metadata_path_text", lambda path: "")
    monkeypatch.setattr(c, "_platform_include_dir_for_listing", lambda *args: "")
    monkeypatch.setattr(c.CListingArtifact, "create", create)
    return artifact, events


def test_observer_reads_the_one_existing_artifact_and_normal_cleanup(monkeypatch):
    artifact, events = setup_projection(monkeypatch)

    def observer(actual, *args):
        assert actual is artifact
        events.append("observe")

    with c.observe_listing_artifacts(observer):
        assert (
            c.listing_artifact_source_projection_with_c_backend_profile(object())[0]
            == "source"
        )
    assert events == ["construct", "project", "observe", "close"]
    assert c._PROJECTION_OBSERVER.get() is None


def test_observer_failure_aborts_and_closes_without_leaking_context(monkeypatch):
    _, events = setup_projection(monkeypatch)

    def fail(*args):
        raise ValueError("capture failed")

    with pytest.raises(ValueError, match="capture failed"):
        with c.observe_listing_artifacts(fail):
            c.listing_artifact_source_projection_with_c_backend_profile(object())
    assert events == ["construct", "project", "close"]
    assert c._PROJECTION_OBSERVER.get() is None


def test_existing_sink_transfer_and_default_behavior_remain_intact(monkeypatch):
    _, events = setup_projection(monkeypatch)
    with c.observe_listing_artifacts(lambda *args: events.append("observe")):
        c.listing_artifact_source_projection_with_c_backend_profile(
            object(), prepared_artifact_sink=lambda a: events.append("transfer") or True
        )
    assert events == ["construct", "project", "observe", "transfer"]
    events.clear()
    c.listing_artifact_source_projection_with_c_backend_profile(object())
    assert events == ["construct", "project", "close"]


def test_nested_observer_is_rejected():
    with c.observe_listing_artifacts(lambda *args: None):
        with pytest.raises(ValueError, match="one callable"):
            with c.observe_listing_artifacts(lambda *args: None):
                pass
