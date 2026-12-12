"""Read-only binary key-path v1 migration codec; no authoring methods."""

from collections.abc import Mapping

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_resources as resources

FORMAT = "definition-key-path-v1"
_EMPTY = {"empty": True}
EMPTY = dc.sha(dc.canonical(_EMPTY))


def _bits(key):
    if not isinstance(key, str):
        raise ValueError("index key must be a string")
    # A 1 introduces each UTF-8 byte; 0 terminates the string. No digest
    # truncation, collision assumption or ambiguity between a key and prefix.
    encoded = key.encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("definition index key exceeds 4096 UTF-8 bytes")
    return tuple(
        bit
        for byte in encoded
        for bit in (1, *((byte >> shift) & 1 for shift in range(7, -1, -1)))
    ) + (0,)


def _node(root, identity, *, size=None):
    if (
        not isinstance(identity, str)
        or len(identity) != 64
        or any(c not in "0123456789abcdef" for c in identity)
    ):
        raise ValueError("invalid definition index identity")
    path = root / "objects" / (identity + ".json")
    raw = resources.read(path, sha256=identity, size=size, category="index")
    frame = resources.current()
    # Tiny routing records are decoded once per operation into compact tuples.
    # Keep them out of the cross-revision source-page LRU: unrelated index
    # construction must not evict an admitted source page or change query work.
    cache = getattr(frame, "index_nodes", None) if frame else None
    if cache is None and frame is not None:
        cache = frame.index_nodes = {}
    # A content ID authenticates bytes, not the codec allowed to consume them.
    # Migration readers share the frame but never each other's parsed nodes.
    cache_key = (FORMAT, identity)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    value = resources.parse_object(raw)
    if isinstance(value, dict) and set(value) == {"empty"} and value["empty"] is True:
        result = ("empty",)
    elif (
        isinstance(value, dict)
        and set(value) == {"branch"}
        and isinstance(value["branch"], list)
        and len(value["branch"]) == 2
        and all(
            isinstance(s, str)
            and len(s) == 64
            and all(c in "0123456789abcdef" for c in s)
            for s in value["branch"]
        )
    ):
        result = ("branch", *value["branch"])
    elif (
        isinstance(value, dict)
        and set(value) == {"key", "value"}
        and isinstance(value["key"], str)
    ):
        result = ("leaf", value["key"], resources.freeze(value["value"]))
    else:
        raise ValueError("invalid definition key-path node")
    if cache is not None:
        cache[cache_key] = result
    return result


class BinaryOwnerIndex(Mapping):
    def __init__(self, root, descriptor):
        if (
            not isinstance(descriptor, dict)
            or not {"sha256", "size"} <= descriptor.keys()
            or type(descriptor["size"]) is not int
            or descriptor["size"] < 0
        ):
            raise ValueError("invalid definition index root binding")
        self.root, self.descriptor = root, descriptor
        if descriptor.get("format") != FORMAT:
            raise ValueError("incompatible binary migration index format")

    def __getitem__(self, key):
        bits = _bits(key)
        identity = self.descriptor["sha256"]
        for depth in range(len(bits) + 1):
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if depth == 0 else None,
            )
            if row[0] == "empty":
                raise KeyError(key)
            if row[0] == "leaf":
                if depth != len(bits) or row[1] != key:
                    raise ValueError("key-path leaf has wrong ownership")
                return row[2]
            if depth == len(bits):
                raise ValueError("index path exceeds key boundary")
            identity = row[1 + bits[depth]]
        raise AssertionError("unreachable key path")

    def __iter__(self):
        # One mutable path and explicit enter/leave events avoid copying an
        # ever-longer prefix tuple at every node during a full inventory.
        stack = [(self.descriptor["sha256"], None)]
        prefix = []
        has_empty = False
        while stack:
            identity, bit = stack.pop()
            if identity is None:
                prefix.pop()
                continue
            if bit is not None:
                prefix.append(bit)
                stack.append((None, None))
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if not prefix else None,
            )
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if _bits(row[1]) != tuple(prefix):
                    raise ValueError("key-path leaf has wrong ownership")
                yield row[1]
            else:
                if len(prefix) > 9 * 4096:
                    raise ValueError("definition index key exceeds inventory bound")
                for direction in (1, 0):
                    child = row[1 + direction]
                    if child == EMPTY:
                        has_empty = True
                    else:
                        stack.append((child, direction))
        if has_empty:
            _node(self.root, EMPTY)  # Full inventory authenticates the nil object once.

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)
