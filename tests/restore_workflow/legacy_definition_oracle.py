"""Test-only legacy flat-definition transform oracle; no durable write path.

The fixed non-code scalar owner and address bindings stay intact. This operation
changes its storage-unit definition, with an explicit full-analysis fallback for
pointer, selector, record, value, boundary, code or alias-sensitive changes.
"""

import copy

from amiga_reversing.tools import definition_checkpoint as dc


class WiderAnalysisRequired(ValueError):
    pass


def _refuse(reason):
    raise WiderAnalysisRequired("full analysis required: " + reason)


def retype_zero_storage(document, original, *, offset, unit, expected_revision):
    if document.get("revision") != expected_revision:
        raise ValueError("stale definition edit base")
    widths = {"byte": 1, "word": 2, "long": 4}
    if unit not in widths:
        _refuse("not a primitive storage unit")
    raw = dc.validate(document, original)
    if document.get("source_definition_admission_sha256") != dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    ):
        raise ValueError("source definitions changed before edit")
    rows = document["source_selections"]
    selected = [
        (i, row) for i, row in enumerate(rows) if row["source_offset"] == offset
    ]
    if len(selected) != 1 or selected[0][1]["kind"] != "structured_data":
        _refuse("not one admitted data owner")
    index, row = selected[0]
    owner = row["selected_owner"]
    size = row["source_size"]
    if (
        size not in (1, 2, 4)
        or size % widths[unit]
        or (widths[unit] > 1 and offset % 2)
        or owner.get("offset", 0) != offset
        or owner.get("size") != size
        or owner.get("kind") not in ("bytes", "words", "longs")
        or owner.get("field_type") not in ("byte", "word", "long")
        or any(
            owner.get(k)
            for k in (
                "struct_name",
                "field_name",
                "c_type",
                "pointer_struct",
                "is_pointer",
                "has_target",
                "has_constant_value",
                "has_consumer",
                "table_kind",
                "table_base_expression",
                "source_pattern_kind",
                "source_pattern",
                "value_domain",
                "constant_name",
                "has_source_owner_span",
            )
        )
        or owner.get("semantic_role_flags", 0) not in (0, 32768)
        or owner.get("semantic_role", "") not in ("", "opaque_data")
    ):
        _refuse("owner is not an isolated primitive scalar")
    if offset < 0 or offset + size > len(raw) or any(raw[offset : offset + size]):
        _refuse("nonzero data could introduce an address or value interpretation")
    end = offset + size
    for span in document["definitions"]["spans"]:
        if span["offset"] < end and span["offset"] + span["size"] > offset:
            _refuse("storage intersects accepted code")
    globals_ = document["source_globals"]
    if any(
        offset < label.get("source_offset", 0) < end for label in globals_["labels"]
    ):
        _refuse("interior source label")
    if any(offset <= e.get("source_offset", 0) < end for e in globals_["expressions"]):
        _refuse("storage contains a pointer/expression dependency")
    for layout in document["policy"].get("data_block_layouts", []):
        if layout["source_start"] < end and layout["source_end"] > offset:
            _refuse("storage has a layout/record dependency")
    entities = document["policy"]["seeded_entities"]
    candidates = []
    for i, entity in enumerate(entities):
        if entity.get("type") != "data":
            continue
        start, stop = entity.get("addr"), entity.get("end")
        if start is None or stop is None or start >= end or stop <= offset:
            continue
        if (
            start != offset
            or stop != end
            or entity.get("hunk", 0) not in (0, None)
            or entity.get("unit") not in widths
            or any(
                entity.get(k)
                for k in (
                    "struct_name",
                    "field_name",
                    "field_type",
                    "c_type",
                    "pointer_struct",
                    "value_domain",
                    "encoding",
                )
            )
            or entity.get("subtype") not in (None, "opaque_data")
        ):
            _refuse("ambiguous or typed metadata owner")
        candidates.append(i)
    if len(candidates) != 1:
        _refuse("not one exact metadata owner")
    consumers = []
    for source in rows:
        instruction = source.get("instruction_definition")
        if not instruction:
            continue
        for access in instruction.get("symbol_accesses", []):
            if (
                access.get("has_target")
                and offset <= access.get("target_offset", 0) < end
            ):
                if access.get("target_section_index", 0) or access[
                    "access_kind"
                ] not in (3, 4, 5):
                    _refuse(
                        "target participates in control or an unhandled access class"
                    )
                consumers.append(source["source_offset"])
    if not consumers:
        _refuse("no admitted ordinary consumer")
    changed = copy.deepcopy(document)
    changed["policy"]["seeded_entities"][candidates[0]]["unit"] = unit
    changed["source_selections"][index]["selected_owner"]["kind"] = {
        "byte": "bytes",
        "word": "words",
        "long": "longs",
    }[unit]
    changed["source_selections"][index]["selected_owner"]["field_type"] = unit
    changed["admission_policy_sha256"] = dc.sha(dc.canonical(changed["policy"]))
    changed["source_definition_admission_sha256"] = dc.sha(
        dc.canonical(
            {
                k: changed[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    )
    return dc.seal(changed), {
        "scope": "fixed_zero_scalar_storage_unit",
        "source_offset": offset,
        "source_size": size,
        "ordinary_consumers": sorted(set(consumers)),
        "changed_source_units": 1,
        "unchanged_instruction_bindings": True,
        "unrelated_analysis_runs": 0,
        "full_analysis_diagnostics": "not_computed; compare independent reference",
        "runtime_alias_lifetime_claimed": False,
    }


def replace_existing_entry_comment(
    document, original, *, offset, text, expected_revision
):
    """Fixed-location lexical change, using the existing native text codec.

    Presence, source position, provenance, all accepted bindings and ownership
    remain identical. Added/moved/deleted or ambiguous comments are not covered.
    """
    if document.get("revision") != expected_revision:
        raise ValueError("stale definition edit base")
    dc.cb.validate_entry_comments_with_c_backend((text,), project_root=dc.ROOT)
    dc.validate(document, original)
    if document.get("source_definition_admission_sha256") != dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    ):
        raise ValueError("source definitions changed before edit")
    rows = document["policy"]["entry_comments"]
    matches = [
        i
        for i, row in enumerate(rows)
        if row.get("addr") == offset and row.get("hunk", 0) in (0, None)
    ]
    if len(matches) != 1 or not isinstance(text, str) or not text:
        _refuse("comment is absent, ambiguous or deleted")
    if not rows[matches[0]].get("comment"):
        _refuse("comment presence would change")
    changed = copy.deepcopy(document)
    changed["policy"]["entry_comments"][matches[0]]["comment"] = text
    changed["admission_policy_sha256"] = dc.sha(dc.canonical(changed["policy"]))
    return dc.seal(changed)
