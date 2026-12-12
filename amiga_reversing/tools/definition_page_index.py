"""Read-only v4 four-bit pages for explicit saved-project migration.

The old writer is retired. New saves use the single OwnerIndex run codec.
"""

import re
from collections.abc import Mapping

from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_key_encoding import EMPTY, MAX_DEPTH, _digits

FORMAT = "definition-key-page-v1"
_PAGE = re.compile(r"[0-9a-f]{1024}\Z")


def _node(root, identity, *, size=None):
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
        raise ValueError("invalid definition index identity")
    raw = resources.read(
        root / "objects" / (identity + ".json"),
        sha256=identity,
        size=size,
        category="index",
    )
    frame = resources.current()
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
        and set(value) == {"page"}
        and isinstance(value["page"], str)
        and _PAGE.fullmatch(value["page"])
    ):
        result = ("page", value["page"])
    elif (
        isinstance(value, dict)
        and set(value) == {"key", "value"}
        and isinstance(value["key"], str)
    ):
        result = ("leaf", value["key"], resources.freeze(value["value"]))
    else:
        raise ValueError("invalid definition key-page node")
    if cache is not None:
        cache[cache_key] = result
    return result


class PageOwnerIndex(Mapping):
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
            raise ValueError("incompatible definition key-page format")

    def __getitem__(self, key):
        digits = _digits(key)
        identity = self.descriptor["sha256"]
        for depth in range(len(digits) + 1):
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if depth == 0 else None,
            )
            if row[0] == "empty":
                raise KeyError(key)
            if row[0] == "leaf":
                if depth != len(digits) or row[1] != key:
                    raise ValueError("key-page leaf has wrong ownership")
                return row[2]
            if depth == len(digits):
                raise ValueError("index path exceeds key boundary")
            at = digits[depth] * 64
            identity = row[1][at : at + 64]
        raise AssertionError("unreachable key page")

    def __iter__(self):
        stack, prefix, has_empty = [(self.descriptor["sha256"], None)], [], False
        while stack:
            identity, digit = stack.pop()
            if identity is None:
                prefix.pop()
                continue
            if digit is not None:
                prefix.append(digit)
                stack.append((None, None))
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if not prefix else None,
            )
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if _digits(row[1]) != tuple(prefix):
                    raise ValueError("key-page leaf has wrong ownership")
                yield row[1]
            else:
                if len(prefix) >= MAX_DEPTH:
                    raise ValueError("definition index key exceeds inventory bound")
                for direction in range(15, -1, -1):
                    child = row[1][direction * 64 : (direction + 1) * 64]
                    if child == EMPTY:
                        has_empty = True
                    else:
                        stack.append((child, direction))
        if has_empty:
            _node(self.root, EMPTY)

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)
