"""Optional profiling must not become a foreground lease or domain failure."""

import threading
from concurrent.futures import ThreadPoolExecutor

from tests.restore_workflow.profiling import capture


def test_overlapping_request_runs_before_active_profile_release(tmp_path, monkeypatch):
    monkeypatch.setenv("RESTORE_WORKFLOW_PROFILE_DIR", str(tmp_path))
    entered, release = threading.Event(), threading.Event()

    def first():
        with capture("/restoration", {"operation": "query"}):
            entered.set()
            assert release.wait(10)

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(first)
        try:
            assert entered.wait(10)
            with capture("/restoration", {"operation": "inspect"}):
                assert not release.is_set()
            assert len(list(tmp_path.glob("*.skipped"))) == 1
        finally:
            release.set()
        pending.result(timeout=10)
    with capture("/restoration", {"operation": "query"}):
        pass
    assert len(list(tmp_path.glob("*.pstats"))) == 2
