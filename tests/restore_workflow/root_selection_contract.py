"""Root-selection design on the existing OwnerIndex, same model HEAD writer.

Only root pins are indexed. The reachable index root and current pin move in
ONE atomic HEAD. Detached staged roots/nodes have no committed meaning. This is
not a production format, child locator, cache, or independently mutable mapping.
"""
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import json
import os
from unittest.mock import patch
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_project_index as indexes
from tests.restore_workflow.logical_snapshot_contract import Store,Pin

from amiga_reversing.tools.definition_root_selection import RootSelection,RootPin,SCHEMA


class Archive(Store):
    def __init__(self,root):
        super().__init__(root)
        self.index_work={k:0 for k in ('object_read_bytes','object_read_calls','object_hash_bytes','object_hash_calls',
            'object_parse_bytes','object_parse_calls','node_lookups','object_write_bytes','object_writes','file_syncs','directory_syncs','implementation_hash_bytes','head_read_bytes','head_read_calls')}
        self._captured=None
    @contextmanager
    def measured_index(self):
        self.index_work.setdefault('instrumented_operations',0);self.index_work['instrumented_operations']+=1
        read=Path.read_bytes;digest=resources.content_hash;parse=resources.parse_object;node=indexes._node
        sync=os.fsync;rename=os.replace;folder=self.root/'objects'
        def counted_read(path):
            raw=read(path)
            if path==self.root/'HEAD':
                self.index_work['head_read_bytes']+=len(raw);self.index_work['head_read_calls']+=1
            if path.parent==folder:
                self.index_work['object_read_bytes']+=len(raw);self.index_work['object_read_calls']+=1
            return raw
        def counted_hash(raw,path=None,**kwargs):
            if path is not None and Path(path).parent==folder:
                self.index_work['object_hash_bytes']+=len(raw);self.index_work['object_hash_calls']+=1
            elif kwargs.get('category')=='tool-source':self.index_work['implementation_hash_bytes']+=len(raw)
            return digest(raw,path,**kwargs)
        def counted_parse(raw):
            self.index_work['object_parse_bytes']+=len(raw);self.index_work['object_parse_calls']+=1
            return parse(raw)
        def counted_node(*a,**k):self.index_work['node_lookups']+=1;return node(*a,**k)
        def counted_sync(fd):
            path=Path(os.readlink('/proc/self/fd/'+str(fd)))
            if path==folder:self.index_work['directory_syncs']+=1
            elif path.parent==folder:self.index_work['file_syncs']+=1
            return sync(fd)
        def counted_rename(source,dest,*a,**kw):
            result=rename(source,dest,*a,**kw);path=Path(dest)
            if path.parent==folder:
                self.index_work['object_writes']+=1;self.index_work['object_write_bytes']+=path.stat().st_size
            return result
        with patch.object(Path,'read_bytes',counted_read),patch.object(resources,'content_hash',counted_hash),\
             patch.object(resources,'parse_object',counted_parse),patch.object(indexes,'_node',counted_node),\
             patch.object(os,'fsync',counted_sync),patch.object(os,'replace',counted_rename):
            yield
    def _record(self):
        return RootSelection(self.root).head()
    def head(self):
        record=self._record()
        return None if record is None else Pin(**record['current'])._published()
    def _prepare_selection(self,pin):
        self._publication=RootSelection(self.root).prepare(RootPin(**pin.wire()),(RootPin(**pin.wire()),))
        self.prepared=self._publication.after
        return self.prepared
    def _check_selection(self,value):RootSelection(self.root).require_current(self._publication)
    def _final_guard(self):
        super()._final_guard()
        resources.before_publish()  # Actual existing immutable-object guard.
    def publish(self,*a,**kw):
        with resources.operation():return super().publish(*a,**kw)
    def resolve(self,selection):
        selector=selection if isinstance(selection,str) else RootPin(**selection.wire())
        pin=RootSelection(self.root).resolve(selector)
        return Pin(**pin.record())._published()
    def open(self,selection,owner):
        with resources.operation():
            return Store.open(self,self.resolve(selection),owner)
