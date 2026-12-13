"""Disposable, bounded resources beneath the one current-definition workflow.

Portable definitions remain authority. A frame binds actual consumed files;
shared pages are immutable and authenticated before reuse. Pool eviction drops
only idle ownership, never an active reader. No rendered outputs are retained.
"""

import contextlib
import contextvars
import copy
import functools
import hashlib
import json
import os
import stat
import sys
import threading
from collections import OrderedDict
from pathlib import Path


class FrozenDict(dict):
    __slots__ = ("_proof_frozen",)
    def __init__(self, *a, **kw):
        if hasattr(self, "_proof_frozen"): self._immutable()
        dict.__init__(self, *a, **kw)

    def _immutable(self, *a, **k):
        raise TypeError("immutable definition page")

    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = (
        __ior__
    ) = _immutable

    __setattr__ = __delattr__ = _immutable

    def __deepcopy__(self, memo):
        return {copy.deepcopy(k, memo): copy.deepcopy(v, memo) for k, v in self.items()}


class FrozenList(list):
    __slots__ = ("_proof_frozen",)
    def __init__(self, *a, **kw):
        if hasattr(self, "_proof_frozen"): self._immutable()
        list.__init__(self, *a, **kw)

    def _immutable(self, *a, **k):
        raise TypeError("immutable definition page")

    __setitem__ = __delitem__ = append = extend = insert = pop = remove = clear = (
        reverse
    ) = sort = __iadd__ = __imul__ = _immutable

    __setattr__ = __delattr__ = _immutable

    def __deepcopy__(self, memo):
        return [copy.deepcopy(v, memo) for v in self]


def _proof_atom(value):
    from .definition_primary_references import Identity,PageText
    if type(value) in (Identity,PageText):return True  # Immutable logical scalar; physical custody is checked separately.
    return (value is None or type(value) in (str,int,bool) or
            type(value) in (FrozenDict,FrozenList) and getattr(value,"_proof_frozen",False))


def freeze(value):
    if type(value) in (FrozenDict,FrozenList) and getattr(value,"_proof_frozen",False):
        return value  # Share existing closed ownership, not another value tree.
    # Certify closure while creating the existing immutable DOM. A manually
    # constructed shallow wrapper, tuple containing mutable values, subclass or
    # unsupported scalar never gains constant-time publication identity.
    if isinstance(value, dict):
        result=FrozenDict((k, freeze(v)) for k, v in value.items())
        object.__setattr__(result,"_proof_frozen",all(_proof_atom(k) and _proof_atom(v) for k,v in result.items()))
        return result
    if isinstance(value, list):
        result=FrozenList(freeze(v) for v in value)
        object.__setattr__(result,"_proof_frozen",all(_proof_atom(v) for v in result))
        return result
    return value


def retained_size(value):
    """Charge the actual Python object graph, counting shared identities once."""
    seen = set()
    stack = [value]
    size = 0
    while stack:
        item = stack.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        size += sys.getsizeof(item)
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        else:
            from .definition_primary_references import Identity,PageText,Address,Pending
            if type(item) is Identity:stack.append(item.binding)
            elif type(item) is PageText:stack.append(item.children)
            elif type(item) is Address:stack.extend(getattr(item,k) for k in item.__slots__)
            elif type(item) is Pending:
                if item.resolved is None:raise ValueError('unsealed producer cannot enter idle resource retention')
                stack.append(item.resolved)
    return size


class ResourcePool:
    def __init__(self, limit=32 * 1024 * 1024, entries=256):
        self.limit, self.max_entries = limit, entries
        self.lock = threading.RLock()
        self.idle = OrderedDict()
        self.live = {}
        self.bytes = 0
        self.builds = self.hits = self.evictions = 0
        self.families = {}

    @contextlib.contextmanager
    def lease(self, key, build, *, family=None):
        # Construction is outside the global bookkeeping lock. A duplicate
        # concurrent builder is disposed rather than publishing two owners.
        with self.lock:
            entry = self.live.get(key)
            if entry is not None:
                self.hits += 1
                entry[2] += 1
                self.idle.pop(key, None)
        duplicate = None
        if entry is None:
            value, weight, dispose = build()
            with self.lock:
                entry = self.live.get(key)
                if entry is None:
                    self.builds += 1
                    entry = [value, weight, 1, dispose, False, family]
                    self.live[key] = entry
                    self.bytes += weight
                    if family is not None:
                        previous = self.families.get(family)
                        self.families[family] = key
                        if previous in self.live and previous != key:
                            self.live[previous][4] = True
                else:
                    self.hits += 1
                    entry[2] += 1
                    self.idle.pop(key, None)
                    duplicate = (value, dispose)
        try:
            if duplicate is not None and duplicate[1]:
                duplicate[1](duplicate[0])
            yield entry[0]
        finally:
            expired = []
            with self.lock:
                entry[2] -= 1
                if not entry[2]:
                    self.idle[key] = entry
                expired = self._trim_locked()
            self._dispose(expired)

    def _trim_locked(self):
        expired = []
        retired = [k for k, v in self.idle.items() if v[4]]
        for old in retired:
            item = self.idle.pop(old)
            self.live.pop(old)
            self.bytes -= item[1]
            self.evictions += 1
            expired.append(item)
            if item[5] is not None and self.families.get(item[5]) == old:
                self.families.pop(item[5], None)
        while self.idle and (
            self.bytes > self.limit or len(self.live) > self.max_entries
        ):
            old, item = self.idle.popitem(last=False)
            self.live.pop(old)
            self.bytes -= item[1]
            self.evictions += 1
            expired.append(item)
            if item[5] is not None and self.families.get(item[5]) == old:
                self.families.pop(item[5], None)
        return expired

    @staticmethod
    def _dispose(expired):
        for value, _, _, dispose, _, _family in expired:
            if dispose:
                dispose(value)

    def clear(self):
        # Existing leases remain valid; idle entries are disposed separately.
        expired = []
        with self.lock:
            for item in self.live.values():
                item[4] = True
            for key, item in list(self.idle.items()):
                self.live.pop(key)
                self.bytes -= item[1]
                expired.append(item)
                if item[5] is not None and self.families.get(item[5]) == key:
                    self.families.pop(item[5], None)
            self.idle.clear()
        for value, _, _, dispose, _, _family in expired:
            if dispose:
                dispose(value)

    def reweight(self, key, weight):
        """Update an active lease and evict idle capacity outside the owner lock."""
        if type(weight) is not int or weight < 0:
            raise ValueError("invalid resource capacity")
        with self.lock:
            entry = self.live.get(key)
            if entry is None or not entry[2]:
                raise ValueError("capacity update requires an active lease")
            self.bytes += weight - entry[1]
            entry[1] = weight
            expired = self._trim_locked()
        self._dispose(expired)

    def counters(self):
        with self.lock:
            return dict(
                retained_bytes=self.bytes,
                entries=len(self.live),
                families=len(self.families),
                active=sum(v[2] for v in self.live.values()),
                builds=self.builds,
                hits=self.hits,
                evictions=self.evictions,
            )


_LOADED_SOURCE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
POOL = ResourcePool()
_FRAME = contextvars.ContextVar("restore_resource_frame", default=None)


class ToolBinding:
    """Mutable-source checks or an explicitly revision-pinned native image.

    The default retains full source authentication. The explicit alternative
    independently admits the actual sealed image and checks its kernel binding.
    """

    def __init__(self, dll, validate, authority=None):
        self.dll, self.validate = dll, validate
        self.pin = None
        if authority is not None:
            self.bind(authority)
            self.identity = self.pin.check()
        else:
            self.identity = validate(dll)

    def bind(self, authority):
        from amiga_reversing.disasm.sealed_native import admit
        self.pin = admit(self.dll, authority)

    def check(self):
        return self.pin.check() if self.pin is not None else self.validate(self.dll)


class OperationFrame:
    def __init__(self):
        self.files = {}
        self.tools = {}
        self.policy_claims = []
        self.tool_authority = None
        self.checking = False
        self.generation = 0
        self.published_generation = None
        self.extents = {}
        self.primary_owned = {}

    def read(self, path, *, sha256=None, size=None, force=False, category="definition"):
        path = Path(path).absolute()
        key = str(path)
        previous = self.files.get(key)
        if previous is not None and not force:
            raw, actual, _ = previous
        else:
            raw = path.read_bytes()
            actual = content_hash(raw, path, category=category)
            if previous is not None and actual != previous[1]:
                raise ValueError("consumed input changed during operation")
            if previous is None:
                self.generation += 1
            self.files[key] = (raw, actual, category)
        if (
            size is not None
            and len(raw) != size
            or sha256 is not None
            and actual != sha256
        ):
            raise ValueError("consumed input bytes do not match identity")
        return raw

    def produced(self, path, raw, *, sha256, category="definition"):
        """Borrow this writer's canonical output until final file authentication.

        This is not an input-admission shortcut. _put has hashed the immutable
        bytes and completed the existing durability barriers. Nothing is current
        until check() rereads every backing path immediately before publication.
        """
        path=Path(path).absolute();key=str(path)
        if type(raw) is not bytes or type(sha256) is not str or len(sha256)!=64:
            raise ValueError("invalid constructed object binding")
        previous=self.files.get(key)
        if previous is not None and (previous[1]!=sha256 or previous[0]!=raw):
            raise ValueError("constructed object differs from consumed input")
        if previous is None:self.generation+=1
        self.files[key]=(raw,sha256,category)

    def read_extent(self, path, address, *, force=False, category="definition"):
        """Authenticate the addressed bytes and bind the actual opened file.

        Replacing a backing file is not a cache hit, even at equal size. Size
        and file identity supplement the exact extent hash; neither replaces it.
        Final publication repeats this same bounded read for every used extent.
        """
        from .definition_primary_references import Address
        if type(address) is not Address:raise ValueError('invalid primary extent address')
        path=Path(path).absolute()
        if path.name!=address.set_identity+'.records':raise ValueError('primary locator/set identity differs')
        key=(str(path),address)
        previous=self.extents.get(key)
        if previous is not None and not force:return previous[0]
        named=path.lstat()
        if not stat.S_ISREG(named.st_mode):raise ValueError('primary locator is not a regular owned file')
        with path.open('rb') as source:
            before=os.fstat(source.fileno())
            source.seek(address.offset);raw=source.read(address.length)
            after=os.fstat(source.fileno())
        binding=(before.st_dev,before.st_ino)
        final_name=path.lstat()
        if ((named.st_dev,named.st_ino)!=binding or (final_name.st_dev,final_name.st_ino)!=binding or not stat.S_ISREG(final_name.st_mode)
                or before.st_size!=address.set_size or after.st_size!=address.set_size
                or (after.st_dev,after.st_ino)!=binding
                or previous is not None and previous[1]!=binding
                or len(raw)!=address.length or content_hash(raw,path,category=category,extent=address)!=address.sha256):
            raise ValueError('consumed primary extent changed or identity differs')
        if previous is None:self.generation+=1
        self.extents[key]=(raw,binding,category)
        return raw

    def own_primary(self, identity):
        from .definition_primary_references import Identity,Pending
        if type(identity) is not Identity or type(identity.binding) is not Pending or identity.binding.owner is None:
            raise ValueError('missing primary producer ownership')
        producer=identity.binding.owner
        entry=producer.entries[identity.binding.entry];raw,offset=entry[0],entry[1]
        expected=(offset,len(raw),entry[3],producer.generation)
        key=(id(producer),identity.binding.entry)
        previous=self.primary_owned.get(key)
        if previous is not None and previous[1]!=expected:raise ValueError('owned primary generation changed')
        if previous is None:self.generation+=1
        self.primary_owned[key]=(identity,expected,producer,entry[2])

    def bind_tool_authority(self, authority):
        from amiga_reversing.disasm.sealed_native import validate_descriptor
        validate_descriptor(authority)
        if self.tool_authority is not None and self.tool_authority != authority:
            raise ValueError('operation native authority differs')
        for binding in self.tools.values():
            binding.bind(authority)
        self.tool_authority = freeze(authority)

    def tool(self, dll, validate):
        key = dll._amiga_loaded_identity
        if key not in self.tools:
            self.tools[key] = ToolBinding(dll, validate, self.tool_authority)
            self.generation += 1
        if not getattr(dll, "_amiga_immutable_image", False):
            return validate(dll)  # Mutable loaders never gain an identity shortcut.
        return self.tools[key].identity

    def close(self):
        owned=getattr(self,'generated_roots',None)
        if owned is not None:owned.clear()
        self.policy_claims.clear()
        self.tools.clear()
        self.extents.clear();self.primary_owned.clear()
        for name in ('primary_decoded','primary_producers','primary_roots'):
            value=getattr(self,name,None)
            if value is not None:value.clear()

    def check(self):
        if self.checking:
            return
        self.checking = True
        try:
            for path, (_, expected, category) in tuple(self.files.items()):
                if (
                    content_hash(Path(path).read_bytes(), Path(path), category=category)
                    != expected
                ):
                    raise ValueError("consumed input changed during operation")
            for identity,expected,producer,category in tuple(self.primary_owned.values()):
                if identity.binding.entry>=len(producer.entries) or producer.entries[identity.binding.entry][4] is not identity:raise ValueError("missing owned primary data")
                if producer.generation!=expected[3] or producer.entries[identity.binding.entry][2]!=category:raise ValueError("owned primary generation changed")
                address=identity.address  # An unsealed generation cannot publish.
                if (address.offset,address.length,address.sha256,address.generation)!=expected:
                    raise ValueError('owned primary generation changed')
                from .definition_primary_references import path
                backing=path(producer.root,address).absolute();key=(str(backing),address)
                if key not in self.extents:
                    stat=backing.stat()
                    if (stat.st_dev,stat.st_ino,stat.st_size)!=producer.file_binding or stat.st_size!=address.set_size:raise ValueError('owned primary set identity differs')
                    self.extents[key]=(producer.entries[identity.binding.entry][0],(stat.st_dev,stat.st_ino),category)
                    self.generation+=1
            for (path,address),(_,_,category) in tuple(self.extents.items()):
                self.read_extent(path,address,force=True,category=category)
            for tool in tuple(self.tools.values()):
                tool.check()
        finally:
            self.checking = False

    def parsed(self, raw, identity=None):
        identity = identity or content_hash(raw)

        def build():
            value = freeze(parse_object(raw))
            return value, retained_size(value), None

        # Python owns borrowed immutable values by reference; eviction cannot
        # close them. Only native handles need an explicit active lease.
        with POOL.lease(("json", identity), build) as value:
            return value


def content_hash(raw, path=None, *, category="definition", extent=None):
    return hashlib.sha256(raw).hexdigest()


def parse_object(raw):
    return json.loads(raw)


def current():
    return _FRAME.get()


def read(path, *, sha256=None, size=None, force=False, category="definition"):
    frame = current()
    if frame:
        return frame.read(
            path, sha256=sha256, size=size, force=force, category=category
        )
    raw = Path(path).read_bytes()
    actual = content_hash(raw, Path(path), category=category)
    if size is not None and len(raw) != size or sha256 is not None and actual != sha256:
        raise ValueError("consumed input bytes do not match identity")
    return raw


def read_extent(path,address,*,force=False,category="definition"):
    frame=current()
    return (frame if frame is not None else OperationFrame()).read_extent(path,address,force=force,category=category)


def produced(path, raw, *, sha256, category="definition"):
    frame=current()
    if frame is None:raise ValueError("constructed object needs a live operation")
    frame.produced(path,raw,sha256=sha256,category=category)


def parsed(raw, *, identity=None):
    frame = current()
    return frame.parsed(raw, identity) if frame else parse_object(raw)


@contextlib.contextmanager
def operation():
    if current() is not None:
        yield current()
        return
    frame = OperationFrame()
    token = _FRAME.set(frame)
    try:
        frame.read(__file__, sha256=_LOADED_SOURCE_SHA, category="tool-source")
        yield frame
        if frame.published_generation != frame.generation:
            frame.check()
    finally:
        frame.close()
        _FRAME.reset(token)


def scoped(function):
    @functools.wraps(function)
    def call(*args, **kwargs):
        with operation():
            return function(*args, **kwargs)

    return call


def before_publish():
    frame = current()
    if frame:
        frame.check()
        frame.published_generation = frame.generation


@contextlib.contextmanager
def detached_operation():
    """Explicit resource admission/full-proof work, not a semantic read set."""
    parent = current()
    authority = parent.tool_authority if parent is not None else None
    token = _FRAME.set(None)
    try:
        with operation() as frame:
            # A frozen tool revision is authority, not a semantic read set.
            # Detached full-media work keeps it while admitting its own files.
            if authority is not None:
                frame.bind_tool_authority(authority)
            yield frame
    finally:
        _FRAME.reset(token)


def memory_status():
    """Actual server-process resident/high-water and allocator live bytes.

    Includes native allocations/mappings. This is not a cumulative allocation
    count nor a claim to isolate Python from the native engine.
    """
    result = {"rss_bytes": None, "high_water_bytes": None, "allocator_live_bytes": None}
    try:
        fields = {
            line.split(":", 1)[0]: line.split(":", 1)[1].strip()
            for line in Path("/proc/self/status").read_text().splitlines()
            if ":" in line
        }
        result.update(
            rss_bytes=int(fields["VmRSS"].split()[0]) * 1024,
            high_water_bytes=int(fields["VmHWM"].split()[0]) * 1024,
        )
    except OSError, KeyError, ValueError:
        pass
    try:
        import ctypes as C

        class MallInfo(C.Structure):
            _fields_ = [
                (name, C.c_size_t)
                for name in (
                    "arena",
                    "ordblks",
                    "smblks",
                    "hblks",
                    "hblkhd",
                    "usmblks",
                    "fsmblks",
                    "uordblks",
                    "fordblks",
                    "keepcost",
                )
            ]

        function = C.CDLL(None).mallinfo2
        function.argtypes = []
        function.restype = MallInfo
        info = function()
        result["allocator_live_bytes"] = int(info.uordblks + info.hblkhd)
        result["allocator_heap_live_bytes"] = int(info.uordblks)
        result["allocator_mmap_bytes"] = int(info.hblkhd)
        result["allocator_arena_bytes"] = int(info.arena)
    except AttributeError, OSError:
        pass
    return result
