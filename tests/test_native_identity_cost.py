"""One fresh content validation per identity request, never a cross-call cache."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
import threading

import pytest

from amiga_reversing.disasm import c_backend


def loaded(tmp_path,monkeypatch):
    monkeypatch.delenv('AMIGA_C_BACKEND_DLL_ROOT',raising=False)
    root=tmp_path/'src/build';root.mkdir(parents=True)
    path=root/'probe.dll';path.write_bytes(b'original')
    dll=SimpleNamespace(_amiga_loaded_identity=(str(path),hashlib.sha256(path.read_bytes()).hexdigest(),tmp_path,'probe.dll'))
    monkeypatch.setattr(c_backend,'_cached_platform_file_dll',lambda root:dll)
    return path,dll


def test_native_identity_authenticates_once_each_call(tmp_path,monkeypatch):
    path,dll=loaded(tmp_path,monkeypatch);read=Path.read_bytes;calls=[]
    def measured(p):
        if p==path:calls.append(p)
        return read(p)
    monkeypatch.setattr(Path,'read_bytes',measured)
    for n in range(3):
        result=c_backend.native_backend_identity(tmp_path)
        assert result=={'path':str(path),'sha256':dll._amiga_loaded_identity[1]}
        assert len(calls)==n+1  # a second request must still read authentic bytes


def test_native_identity_refuses_same_size_replacement_and_wrong_root(tmp_path,monkeypatch):
    path,_=loaded(tmp_path,monkeypatch)
    c_backend.native_backend_identity(tmp_path)
    replacement=path.with_name('replacement.dll');replacement.write_bytes(b'changed!');replacement.replace(path)
    with pytest.raises(c_backend.NativeBackendStale):c_backend.native_backend_identity(tmp_path)
    path.write_bytes(b'original')
    monkeypatch.setenv('AMIGA_C_BACKEND_DLL_ROOT',str(tmp_path/'another-owner'))
    with pytest.raises(c_backend.NativeBackendStale):c_backend.native_backend_identity(tmp_path)


def test_native_identity_refuses_change_during_request(tmp_path,monkeypatch):
    path,dll=loaded(tmp_path,monkeypatch);entered=threading.Event();release=threading.Event()
    def gate(root):
        entered.set()
        if not release.wait(10):raise AssertionError('identity gate watchdog')
        return dll
    monkeypatch.setattr(c_backend,'_cached_platform_file_dll',gate)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting=pool.submit(c_backend.native_backend_identity,tmp_path)
        try:
            assert entered.wait(10)
            replacement=path.with_name('replacement.dll');replacement.write_bytes(b'changed!');replacement.replace(path)
        finally:release.set()
        with pytest.raises(c_backend.NativeBackendStale):waiting.result(timeout=10)
