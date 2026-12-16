"""Current operand-expression owners shared by bounded source writers.

The emitter still consumes its ordered expression list. Active owners define
independent cells over one authenticated baseline; table order is presentation,
not an undo stack. Only claimed baseline rows are retained, never a second full
expression table, edit log, native cache, or source text.
"""

import copy

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_components as cc

GROUP = "source_expression_ownership"
SCHEMA = "source-operand-expression-ownership-v1"
VIEW_GROUPS = ("source_routine_inputs", "source_record_views")


def key(row):
    if row.get("kind") != 1:
        return None
    result = (
        1,
        row.get("source_section_index", 0),
        row.get("source_offset", 0),
        row.get("operand_index", 0),
    )
    if any(type(v) is not int or v < 0 for v in result):
        raise ValueError("invalid operand expression location")
    return result


def owner_id(kind, start, end):
    return f"{kind}:0:{start:08x}:{end:08x}"


def binding(header):
    return {k: header[k] for k in ("input", "backend_sha256", "context")}


class Ownership:
    def __init__(self, expressions, state, header):
        self.binding = binding(header)
        self.owners = {}
        if state is None:
            self.baseline = list(expressions)
            self.baseline_identity = dc.sha(dc.canonical(self.baseline))
            self._index_baseline()
            return
        if (
            not isinstance(state, dict)
            or state.get("schema") != SCHEMA
            or state.get("binding") != self.binding
        ):
            raise ValueError("incompatible expression ownership binding")
        self.baseline_identity = state["baseline_identity"]
        for owner in state["owners"]:
            identity = owner["id"]
            if identity in self.owners:
                raise ValueError("duplicate expression owner")
            self.owners[identity] = copy.deepcopy(owner)
        if not self.owners:
            raise ValueError("empty expression ownership state")
        self._validate_claims()
        claims = self._claims()
        unowned, seen = [], set()
        for row in expressions:
            location = key(row)
            if location not in claims:
                unowned.append(row)
                continue
            claim = claims[location]
            if location in seen or claim["value"] is None or row != claim["value"]:
                raise ValueError("changed or ambiguous owned expression")
            seen.add(location)
        if seen != {k for k, c in claims.items() if c["value"] is not None}:
            raise ValueError("missing owned expression")
        existing = [c for c in claims.values() if c["baseline"] is not None]
        count = len(unowned) + len(existing)
        slots = {}
        for claim in existing:
            ordinal = claim["ordinal"]
            if not 0 <= ordinal < count or ordinal in slots:
                raise ValueError("ambiguous baseline expression slot")
            slots[ordinal] = claim["baseline"]
        remaining = iter(unowned)
        self.baseline = [
            slots[n] if n in slots else next(remaining) for n in range(count)
        ]
        if dc.sha(dc.canonical(self.baseline)) != self.baseline_identity:
            raise ValueError("unowned expression dependencies changed")
        self._index_baseline()
        for location, claim in claims.items():
            if claim["baseline"] is None and (
                location in self._baseline_slots or not 0 <= claim["ordinal"] <= count
            ):
                raise ValueError("invalid absent expression slot")
        if self.materialize() != expressions:
            raise ValueError("expression materialization differs from ownership")

    def _index_baseline(self):
        # Disposable request-local lookup, rebuilt from current definitions.
        self._baseline_slots = {}
        for ordinal, row in enumerate(self.baseline):
            location = key(row)
            if location is not None:
                self._baseline_slots.setdefault(location, []).append((ordinal, row))

    def _claims(self):
        return {
            tuple(c["key"]): c
            for owner in self.owners.values()
            for c in owner["claims"]
        }

    def _validate_claims(self):
        locations, ranges = set(), []
        for owner in self.owners.values():
            start, end = owner["start"], owner["end"]
            if (
                type(start) is not int
                or type(end) is not int
                or not 0 <= start < end <= self.binding["input"]["size"]
            ):
                raise ValueError("invalid expression owner range")
            if any(start < b and end > a for a, b in ranges):
                raise ValueError("overlapping expression owner dependencies")
            ranges.append((start, end))
            if not owner["claims"]:
                raise ValueError("empty expression owner")
            for claim in owner["claims"]:
                location = tuple(claim["key"])
                if (
                    len(location) != 4
                    or any(type(v) is not int or v < 0 for v in location)
                    or location[:2] != (1, 0)
                    or not start <= location[2] < end
                ):
                    raise ValueError("expression outside owner range")
                if location in locations:
                    raise ValueError("overlapping expression ownership")
                locations.add(location)
                if type(claim["ordinal"]) is not int or claim["ordinal"] < 0:
                    raise ValueError("invalid expression baseline slot")
                if claim["baseline"] is None and claim["value"] is None:
                    raise ValueError("empty expression ownership cell")
                for row in (claim["baseline"], claim["value"]):
                    if row is not None and key(row) != location:
                        raise ValueError("expression ownership location changed")

    def rows(self, locations):
        """Exact baseline rows for existing, unambiguous operand cells."""
        result = []
        for location in locations:
            matches = self._baseline_slots.get(tuple(location), [])
            if len(matches) != 1:
                raise ValueError("missing or ambiguous baseline expression")
            result.append(matches[0][1])
        return result

    def replace(self, identity, start, end, locations, values, *, absent=False):
        locations = [tuple(k) for k in locations]
        if not locations or len(set(locations)) != len(locations):
            raise ValueError("duplicate or empty expression owner cells")
        values_by_key = {key(row): row for row in values}
        if (
            None in values_by_key
            or len(values_by_key) != len(values)
            or not values_by_key.keys() <= set(locations)
        ):
            raise ValueError("ambiguous replacement expression")
        previous = self.owners.get(identity)
        if previous and (
            previous["start"] != start
            or previous["end"] != end
            or {tuple(c["key"]) for c in previous["claims"]} != set(locations)
        ):
            raise ValueError("changed expression owner dependencies")
        claims = []
        for location in locations:
            matches = self._baseline_slots.get(location, [])
            if (absent and matches) or (not absent and len(matches) != 1):
                raise ValueError("competing or ambiguous baseline expression")
            if matches:
                ordinal, baseline = matches[0]
            else:
                # The source planner's existing insertion convention: before
                # the first later operand location, retaining other row order.
                ordinal = next(
                    (
                        n
                        for n, row in enumerate(self.baseline)
                        if key(row) is not None and key(row) > location
                    ),
                    len(self.baseline),
                )
                baseline = None
            claims.append(
                {
                    "key": list(location),
                    "ordinal": ordinal,
                    "baseline": baseline,
                    "value": values_by_key.get(location),
                }
            )
        candidate = {
            "id": identity,
            "start": start,
            "end": end,
            "claims": sorted(claims, key=lambda c: c["key"]),
        }
        before = self.owners.get(identity)
        self.owners[identity] = candidate
        try:
            self._validate_claims()
        except BaseException:
            if before is None:
                del self.owners[identity]
            else:
                self.owners[identity] = before
            raise

    def release(self, identity):
        if identity not in self.owners:
            raise ValueError("expression owner absent")
        del self.owners[identity]

    def materialize(self):
        claims = self._claims()
        additions = {}
        for claim in claims.values():
            if claim["baseline"] is None and claim["value"] is not None:
                additions.setdefault(claim["ordinal"], []).append(claim)
        result = []
        for ordinal in range(len(self.baseline) + 1):
            result.extend(
                c["value"]
                for c in sorted(additions.get(ordinal, []), key=lambda c: c["key"])
            )
            if ordinal < len(self.baseline):
                row = self.baseline[ordinal]
                claim = claims.get(key(row))
                if claim is None:
                    result.append(row)
                elif claim["value"] is not None:
                    result.append(claim["value"])
        return result

    def state(self):
        if not self.owners:
            return None
        return {
            "schema": SCHEMA,
            "binding": self.binding,
            "baseline_identity": self.baseline_identity,
            "owners": [self.owners[k] for k in sorted(self.owners)],
        }


class Transaction(Ownership):
    def __init__(self, current):
        self.view_groups = {
            name: current.value(name) if name in current.manifest["groups"] else []
            for name in VIEW_GROUPS
        }
        state = current.value(GROUP) if GROUP in current.manifest["groups"] else None
        expressions = current.value("source_globals/expressions")
        super().__init__(expressions, state, current.manifest["header"])
        if state is None and any(
            "expression_owner" in view
            for views in self.view_groups.values()
            for view in views
        ):
            raise ValueError("source view missing shared expression ownership")
        if state is None and any(self.view_groups.values()):
            self._adopt_legacy(expressions)
        self._validate_views()

    def _adopt_legacy(self, expressions):
        """Bounded migration of current v1 transforms, never journal replay."""
        routines, records = (self.view_groups[k] for k in VIEW_GROUPS)
        if routines and records:
            raise ValueError(
                "mixed legacy source views require explicit ownership migration"
            )
        if routines:
            remaining, baseline = list(routines), list(expressions)
            while remaining:
                matches = [
                    v
                    for v in remaining
                    if v.get("current_expression_identity")
                    == dc.sha(dc.canonical(baseline))
                ]
                if len(matches) != 1:
                    raise ValueError("ambiguous legacy expression provenance")
                view = matches[0]
                for row in view["current_expressions"]:
                    if baseline.count(row) != 1:
                        raise ValueError("changed legacy expression")
                    baseline.remove(row)
                for ordinal, row in view["base_expression_positions"]:
                    baseline.insert(ordinal, row)
                remaining.remove(view)
            self.baseline = baseline
        else:
            for view in records:
                for row in view["expressions"]:
                    if self.baseline.count(row) != 1:
                        raise ValueError("changed legacy record expression")
                    self.baseline.remove(row)
        self.baseline_identity = dc.sha(dc.canonical(self.baseline))
        self._index_baseline()
        for view in routines:
            identity = owner_id("routine", view["start"], view["end"])
            self.replace(
                identity,
                view["start"],
                view["end"],
                [key(row) for row in view["base_expressions"]],
                view["current_expressions"],
            )
            for field in (
                "base_expressions",
                "current_expressions",
                "base_expression_positions",
                "current_expression_identity",
            ):
                del view[field]
            view["expression_owner"] = identity
        for view in records:
            identity = owner_id("record", view["producer"], view["end"])
            self.replace(
                identity,
                view["producer"],
                view["end"],
                [key(row) for row in view["expressions"]],
                view["expressions"],
                absent=True,
            )
            view["expression_owner"] = identity
        if self.materialize() != expressions:
            raise ValueError("legacy ownership migration changes expressions")

    def _validate_views(self):
        referenced = []
        for name, views in self.view_groups.items():
            for view in views:
                identity = view.get("expression_owner")
                if identity not in self.owners:
                    raise ValueError("source view missing expression owner")
                owner = self.owners[identity]
                start = view["start"] if name == VIEW_GROUPS[0] else view["producer"]
                if (owner["start"], owner["end"]) != (start, view["end"]):
                    raise ValueError("source view ownership range changed")
                referenced.append(identity)
        for view in self.view_groups[VIEW_GROUPS[0]]:
            context = view.get("call_context")
            if context:
                for owner in self.owners.values():
                    if (
                        owner["start"] < context["producer_end"]
                        and owner["end"] > context["request"]["start"]
                    ):
                        raise ValueError(
                            "call source context depends on edited producer; reset dependent view first"
                        )
        if (
            len(set(referenced)) != len(referenced)
            or set(referenced) != self.owners.keys()
        ):
            raise ValueError("orphan or shared source expression owner")

    def write(self, current, manifest):
        self._validate_views()
        groups = manifest["groups"]
        groups["source_globals/expressions"] = cc._group(
            current.store.root, ["source_globals", "expressions"], self.materialize()
        )
        for name, value in {GROUP: self.state(), **self.view_groups}.items():
            if value:
                groups[name] = cc._group(current.store.root, [name], value)
            else:
                groups.pop(name, None)


def validate_document(document):
    from amiga_reversing.tools.definition_routine_inputs import validate_call_contexts

    validate_call_contexts(document)
    state = document.get(GROUP)
    views = {name: document.get(name, []) for name in VIEW_GROUPS}
    if state is None:
        if any("expression_owner" in view for rows in views.values() for view in rows):
            raise ValueError("source view missing shared expression ownership")
        return  # Existing legacy snapshots remain readable; edit adoption is explicit.
    model = object.__new__(Transaction)
    Ownership.__init__(
        model, document["source_globals"]["expressions"], state, document
    )
    model.view_groups = views
    model._validate_views()
