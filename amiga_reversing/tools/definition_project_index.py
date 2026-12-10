"""Canonical compressed key runs over fixed four-bit branch pages.

Beyond the shallow directory, only real branch points occupy pages. Unary
paths are one bounded contiguous run, authenticated with the selected leaf;
siblings are never opened by lookup
or a local update. Definitions remain content-addressed, not an opaque cache.
Previous formats are read-only migration inputs. One current writer is shared
by canonical owners, member bindings and embedded-view bindings.
"""

import re
from collections.abc import Mapping

from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_components import _put as _store
from amiga_reversing.tools.definition_components import durable_objects
from amiga_reversing.tools.definition_key_encoding import (
    EMPTY,
    EMPTY_PAGE,
    MAX_DEPTH,
    _route,
)
from amiga_reversing.tools.definition_key_encoding import (
    _digits as _digits,
)

# A fixed shallow directory covers the first encoded UTF-8 character (9 bits,
# rounded to three nibbles). Unrelated initial-character buckets cannot reshape
# its lookup work; longer unary paths are compressed, not padded or scanned.
DIRECTORY_DEPTH = 3
FORMAT = "definition-key-runs-v1"
PAGE_FORMAT = "definition-key-page-v1"
BINARY_FORMAT = "definition-key-path-v1"
_PAGE = re.compile(r"[0-9a-f]{1024}\Z")
_RUN = re.compile(r"[0-9a-f]+\Z")
_ID = re.compile(r"[0-9a-f]{64}\Z")


def _put(root, value):
    return _store(root, value, category="index")


def _reference(root, identity):
    raw = resources.read(
        root / "objects" / (identity + ".json"), sha256=identity, category="index"
    )
    return {"sha256": identity, "size": len(raw)}


def _node(root, identity, *, size=None):
    if not isinstance(identity, str) or _ID.fullmatch(identity) is None:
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
        and sum(value["page"][n : n + 64] != EMPTY for n in range(0, 1024, 64)) >= 1
    ):
        result = ("page", value["page"])
    elif (
        isinstance(value, dict)
        and set(value) == {"run", "next"}
        and isinstance(value["run"], str)
        and len(value["run"]) <= MAX_DEPTH
        and _RUN.fullmatch(value["run"])
        and isinstance(value["next"], str)
        and _ID.fullmatch(value["next"])
        and value["next"] != EMPTY
    ):
        result = ("run", bytes(int(n, 16) for n in value["run"]), value["next"])
    elif (
        isinstance(value, dict)
        and set(value) == {"key", "value"}
        and isinstance(value["key"], str)
    ):
        result = ("leaf", value["key"], resources.freeze(value["value"]))
    else:
        raise ValueError("invalid definition key-page/run node")
    if cache is not None:
        cache[cache_key] = result
    return result


def _run(root, prefix, child):
    if child["sha256"] == EMPTY or not prefix:
        return child
    row = _node(root, child["sha256"])
    if row[0] == "run":
        prefix = bytes(prefix) + row[1]
        child = {"sha256": row[2]}
    if len(prefix) > MAX_DEPTH:
        raise ValueError("definition index run exceeds key boundary")
    return _put(
        root, {"run": "".join(format(n, "x") for n in prefix), "next": child["sha256"]}
    )


def _suffix(root, prefix, depth, child):
    directory = min(len(prefix), max(0, DIRECTORY_DEPTH - depth))
    child = _run(root, prefix[directory:], child)
    for digit in reversed(prefix[:directory]):
        at = digit * 64
        child = _put(
            root, {"page": EMPTY_PAGE[:at] + child["sha256"] + EMPTY_PAGE[at + 64 :]}
        )
    return child


def _validate_page_depth(row, depth):
    if (
        depth >= DIRECTORY_DEPTH
        and sum(row[1][n : n + 64] != EMPTY for n in range(0, 1024, 64)) < 2
    ):
        raise ValueError("noncanonical unary key-page outside directory")


def _branch(root, page, depth):
    children = [
        (n, page[n * 64 : (n + 1) * 64])
        for n in range(16)
        if page[n * 64 : (n + 1) * 64] != EMPTY
    ]
    if not children:
        return _put(root, {"empty": True})
    if len(children) == 1 and depth >= DIRECTORY_DEPTH:
        digit, child = children[0]
        return _run(root, (digit,), _reference(root, child))
    return _put(root, {"page": page})


class OwnerIndex(Mapping):
    def __init__(self, root, descriptor):
        if (
            not isinstance(descriptor, dict)
            or not {"sha256", "size"} <= descriptor.keys()
            or type(descriptor["size"]) is not int
            or descriptor["size"] < 0
        ):
            raise ValueError("invalid definition index root binding")
        self.root, self.descriptor = root, descriptor
        self.legacy = None
        kind = descriptor.get("format")
        if kind == PAGE_FORMAT:
            from amiga_reversing.tools.definition_page_index import PageOwnerIndex

            self.legacy = PageOwnerIndex(root, descriptor)
        elif kind == BINARY_FORMAT:
            from amiga_reversing.tools.definition_binary_index import BinaryOwnerIndex

            self.legacy = BinaryOwnerIndex(root, descriptor)
        elif kind is None and "format" not in descriptor:
            from amiga_reversing.tools.definition_legacy_index import LegacyOwnerIndex

            self.legacy = LegacyOwnerIndex(root, descriptor)
        elif kind != FORMAT:
            raise ValueError("incompatible definition index format")

    def __getitem__(self, key):
        if self.legacy is not None:
            return self.legacy[key]
        digits, depth, previous = _route(key), 0, None
        identity = self.descriptor["sha256"]
        while True:
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if previous is None else None,
            )
            if row[0] == "empty":
                raise KeyError(key)
            if row[0] == "leaf":
                if depth != len(digits) or row[1] != key:
                    raise ValueError("key-page leaf has wrong ownership")
                return row[2]
            if row[0] == "run":
                if (
                    previous == "run"
                    or depth < DIRECTORY_DEPTH
                    or depth + len(row[1]) > MAX_DEPTH
                ):
                    raise ValueError("noncanonical definition index run")
                if digits[depth : depth + len(row[1])] != row[1]:
                    raise KeyError(key)
                depth += len(row[1])
                identity = row[2]
            else:
                _validate_page_depth(row, depth)
                if depth >= len(digits):
                    raise ValueError("index path exceeds key boundary")
                at = digits[depth] * 64
                identity = row[1][at : at + 64]
                depth += 1
            previous = row[0]

    def __iter__(self):
        if self.legacy is not None:
            yield from self.legacy
            return
        stack = [(self.descriptor["sha256"], b"", None)]
        empty = False
        while stack:
            identity, prefix, previous = stack.pop()
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if previous is None else None,
            )
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if _route(row[1]) != prefix:
                    raise ValueError("key-page leaf has wrong ownership")
                yield row[1]
            elif row[0] == "run":
                if (
                    previous == "run"
                    or len(prefix) < DIRECTORY_DEPTH
                    or len(prefix) + len(row[1]) > MAX_DEPTH
                ):
                    raise ValueError("noncanonical definition index run")
                stack.append((row[2], prefix + row[1], "run"))
            else:
                _validate_page_depth(row, len(prefix))
                if len(prefix) >= MAX_DEPTH:
                    raise ValueError("definition index key exceeds inventory bound")
                for digit in range(15, -1, -1):
                    child = row[1][digit * 64 : (digit + 1) * 64]
                    if child == EMPTY:
                        empty = True
                    else:
                        stack.append((child, prefix + bytes((digit,)), "page"))
        if empty:
            _node(self.root, EMPTY)

    def changed_keys(self, other):
        """Compare immutable tries, opening only differing subtrees.

        Runs are traversed as virtual branches so insertion/removal that splits
        or joins a run does not force enumeration of its unchanged siblings.
        Historical encodings remain explicit full-iteration migration inputs.
        This is a delta, not a full snapshot corruption audit.
        """
        if not isinstance(other, OwnerIndex):
            raise TypeError("index delta requires an immutable index")
        if self.legacy is not None or other.legacy is not None:
            return sorted(key for key in self.keys() | other.keys()
                          if self.get(key) != other.get(key) or
                          (key in self) != (key in other))
        # State: content identity, pending virtual run, prior node, root size.
        def initial(index):
            return (index.descriptor['sha256'], b'', None, index.descriptor['size'])

        def expand(index, state, prefix):
            if state is None:
                return None, {}
            identity, pending, previous, size = state
            if pending:
                return None, {pending[0]: (identity, pending[1:], 'run', None)}
            row = _node(index.root, identity, size=size)
            if row[0] == 'empty':
                return None, {}
            if row[0] == 'leaf':
                if _route(row[1]) != prefix:
                    raise ValueError("key-page leaf has wrong ownership")
                return (row[1], row[2]), {}
            if row[0] == 'run':
                if (previous == 'run' or len(prefix) < DIRECTORY_DEPTH or
                        len(prefix) + len(row[1]) > MAX_DEPTH):
                    raise ValueError("noncanonical definition index run")
                return None, {row[1][0]: (row[2], row[1][1:], 'run', None)}
            _validate_page_depth(row, len(prefix))
            if len(prefix) >= MAX_DEPTH:
                raise ValueError("definition index key exceeds inventory bound")
            return None, {digit: (child, b'', 'page', None)
                for digit in range(16)
                if (child := row[1][digit*64:(digit+1)*64]) != EMPTY}

        changed = []
        stack = [(initial(self), initial(other), b'')]
        while stack:
            left, right, prefix = stack.pop()
            if left is not None and right is not None and left[:2] == right[:2]:
                continue
            a, aa = expand(self, left, prefix)
            b, bb = expand(other, right, prefix)
            if a is not None or b is not None:
                if aa or bb:
                    raise ValueError("definition index leaf overlaps a branch")
                if a != b:
                    changed.extend({r[0] for r in (a,b) if r is not None})
            else:
                for digit in sorted(aa.keys() | bb.keys(), reverse=True):
                    stack.append((aa.get(digit), bb.get(digit), prefix+bytes((digit,))))
        return sorted(changed)

    def floor(self, key):
        """Greatest admitted key <= key, authenticating only search paths.

        Prefix-free UTF-8 routes preserve byte order. Pending lesser branches
        are fallback paths, not an inventory walk; the first leaf is maximal.
        """
        if self.legacy is not None:
            raise ValueError("legacy definition index requires explicit migration")
        goal = _route(key)
        stack = [(self.descriptor["sha256"], b"", None)]
        while stack:
            identity, prefix, previous = stack.pop()
            if prefix > goal[:len(prefix)]:
                continue
            row = _node(self.root, identity,
                        size=self.descriptor["size"] if previous is None else None)
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if _route(row[1]) != prefix:
                    raise ValueError("key-page leaf has wrong ownership")
                return row[1], row[2]
            if row[0] == "run":
                if previous == "run" or len(prefix) < DIRECTORY_DEPTH or len(prefix)+len(row[1]) > MAX_DEPTH:
                    raise ValueError("noncanonical definition index run")
                stack.append((row[2], prefix+row[1], "run"))
            else:
                _validate_page_depth(row, len(prefix))
                if len(prefix) >= MAX_DEPTH:
                    raise ValueError("definition index key exceeds inventory bound")
                for digit in range(16):
                    child = row[1][digit*64:(digit+1)*64]
                    if child != EMPTY:
                        stack.append((child, prefix+bytes((digit,)), "page"))
        return None

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)

    @classmethod
    def create(cls, root, items):
        # Build from sorted compact routes, not one allocated dictionary per
        # key nibble. This is one-time admission, never part of a local save.
        rows = sorted((_route(k), k, v) for k, v in items.items())
        with durable_objects(root):
            empty = _put(root, {"empty": True})
            results, stack = {}, [(0, len(rows), 0, None)]
            while stack:
                lo, hi, depth, pending = stack.pop()
                token = (lo, hi, depth)
                if lo == hi:
                    results[token] = empty
                elif hi - lo == 1:
                    digits, key, value = rows[lo]
                    leaf = _put(root, {"key": key, "value": value})
                    results[token] = _suffix(root, digits[depth:], depth, leaf)
                elif pending is not None:
                    kind, payload = pending
                    if kind == "run":
                        end = payload
                        results[token] = _run(
                            root, rows[lo][0][depth:end], results[(lo, hi, end)]
                        )
                    else:
                        children = {
                            digit: results[(a, b, depth + 1)]["sha256"]
                            for digit, a, b in payload
                        }
                        results[token] = _branch(
                            root,
                            "".join(children.get(n, EMPTY) for n in range(16)),
                            depth,
                        )
                else:
                    first, last = rows[lo][0], rows[hi - 1][0]
                    end = depth
                    while end < min(len(first), len(last)) and first[end] == last[end]:
                        end += 1
                    if end > depth and depth >= DIRECTORY_DEPTH:
                        stack.extend(
                            [(lo, hi, depth, ("run", end)), (lo, hi, end, None)]
                        )
                    else:
                        groups, a = [], lo
                        while a < hi:
                            digit, b = rows[a][0][depth], a + 1
                            while b < hi and rows[b][0][depth] == digit:
                                b += 1
                            groups.append((digit, a, b))
                            a = b
                        stack.append((lo, hi, depth, ("page", groups)))
                        stack.extend((a, b, depth + 1, None) for _, a, b in groups)
            descriptor = {**results[(0, len(rows), 0)], "format": FORMAT}
        return cls(root, descriptor)

    def with_value(self, key, value):
        return self._changed(key, value, remove=False)

    def without_value(self, key):
        return self._changed(key, None, remove=True)

    def _changed(self, key, value, *, remove):
        if self.legacy is not None:
            raise ValueError("legacy definition index requires explicit migration")
        digits, path, depth, previous = _route(key), [], 0, None
        identity = self.descriptor["sha256"]
        with durable_objects(self.root):
            while True:
                row = _node(
                    self.root,
                    identity,
                    size=self.descriptor["size"] if previous is None else None,
                )
                if row[0] == "empty":
                    if remove:
                        raise KeyError(key)
                    leaf = _put(self.root, {"key": key, "value": value})
                    child = _suffix(self.root, digits[depth:], depth, leaf)
                    break
                if row[0] == "leaf":
                    if depth != len(digits) or row[1] != key:
                        raise ValueError("key-page leaf has wrong ownership")
                    child = _put(
                        self.root,
                        {"empty": True} if remove else {"key": key, "value": value},
                    )
                    break
                if row[0] == "run":
                    if (
                        previous == "run"
                        or depth < DIRECTORY_DEPTH
                        or depth + len(row[1]) > MAX_DEPTH
                    ):
                        raise ValueError("noncanonical definition index run")
                    skip = row[1]
                    common = 0
                    while (
                        common < len(skip)
                        and depth + common < len(digits)
                        and skip[common] == digits[depth + common]
                    ):
                        common += 1
                    if common != len(skip):
                        if remove:
                            raise KeyError(key)
                        if depth + common == len(digits):
                            raise ValueError("index run crosses key boundary")
                        old = _run(
                            self.root, skip[common + 1 :], _reference(self.root, row[2])
                        )
                        new = _run(
                            self.root,
                            digits[depth + common + 1 :],
                            _put(self.root, {"key": key, "value": value}),
                        )
                        children = {
                            skip[common]: old["sha256"],
                            digits[depth + common]: new["sha256"],
                        }
                        branch = _branch(
                            self.root,
                            "".join(children.get(n, EMPTY) for n in range(16)),
                            depth + common,
                        )
                        child = _run(self.root, skip[:common], branch)
                        break
                    path.append(("run", skip))
                    depth += len(skip)
                    identity = row[2]
                else:
                    _validate_page_depth(row, depth)
                    if depth >= len(digits):
                        raise ValueError("index path exceeds key boundary")
                    digit = digits[depth]
                    path.append(("page", (digit, row[1], depth)))
                    identity = row[1][digit * 64 : (digit + 1) * 64]
                    depth += 1
                previous = row[0]
            for kind, payload in reversed(path):
                if kind == "run":
                    child = _run(self.root, payload, child)
                else:
                    digit, page, depth = payload
                    at = digit * 64
                    child = _branch(
                        self.root, page[:at] + child["sha256"] + page[at + 64 :], depth
                    )
            descriptor = {**child, "format": FORMAT}
        return OwnerIndex(self.root, descriptor)
