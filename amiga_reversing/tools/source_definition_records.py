"""Review-only named accepted-source DTOs; no analysis, source text or payload cache."""
import contextlib
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE = LoadedSource(__file__)


import ctypes as C

U8, U16, U32, I32, SIZE = C.c_uint8, C.c_uint16, C.c_uint32, C.c_int32, C.c_size_t


class Symbol(C.Structure):
    _fields_ = [
        *[
            (n, U8)
            for n in (
                "kind",
                "has_name",
                "name_is_generated",
                "has_symbolic_addend",
                "name_provenance",
                "symbolic_addend_provenance",
                "render_pc_relative_displacement_expr",
                "force_word_displacement",
            )
        ],
        ("pc_relative_displacement_base_offset", U32),
        ("symbol_index", SIZE),
        ("section_index", SIZE),
        ("section_offset", U32),
        ("has_symbol", C.c_int),
        ("has_section", C.c_int),
        ("has_section_offset", C.c_int),
        ("addend", I32),
        ("symbolic_addend_value", I32),
        ("name", C.c_char * 256),
        ("symbolic_addend_name", C.c_char * 64),
        ("symbolic_addend_multiplier", U32),
    ]


class Decoration(C.Structure):
    _fields_ = [
        ("operand_kind", U8),
        ("manual_representation_style_id", U8),
        ("symbol_ref", Symbol),
    ]


class Access(C.Structure):
    _fields_ = [
        ("target_section_index", U32),
        ("target_offset", U32),
        ("operand_index", U32),
        ("access_kind", U8),
        ("has_target", U8),
        ("comment_only", U8),
        ("reserved", U8),
        ("symbol_name", C.c_char * 256),
    ]


class Instruction(C.Structure):
    _fields_ = [
        ("source_section_index", U32),
        ("source_offset", U32),
        ("source_size", U32),
        ("target_cpu", U8),
        ("encoding_operand_count", U8),
        ("display_operand_count", U8),
        ("symbol_access_count", U8),
        ("encoding_operands", Decoration * 4),
        ("display_operands", Decoration * 4),
        ("symbol_accesses", Access * 4),
        ("comment", C.c_char * 640),
    ]


def expression_producer(value,*,required=False):
    """Native source-site identity; array position remains emission-only."""
    producer=value.get('source_producer')
    if producer is None:
        if required:raise ValueError('static expression lacks native producer identity')
        return None
    expected=[value.get('source_section_index',0),value.get('source_offset',0),value['kind'],value.get('operand_index',0)]
    if (not isinstance(producer,(list,tuple)) or len(producer)!=4 or
            any(type(v) is not int or not 0<=v<2**32 for v in producer) or list(producer)!=expected):
        raise ValueError('static expression producer/owner differs')
    return tuple(producer)


def _record(cls, value):
    # Native identifier metadata belongs to the same source label record, not
    # the C ABI struct. Its classifier is checked at import/publication below.
    result = cls()
    fields = dict(cls._fields_)
    if not isinstance(value, dict):
        raise ValueError("unrecognized accepted source field")
    unknown=set(value)-fields.keys()
    if cls is Expression:
        expression_producer(value)
        unknown.discard("source_symbol_row")
        unknown.discard('source_producer')
    if cls is Label:
        unknown.discard('identifier_definition');unknown.discard('source_symbol_row')
    if unknown:raise ValueError("unrecognized accepted source field")
    for name, item in value.items():
        if cls is Label and name in ('identifier_definition','source_symbol_row') or cls is Expression and name in ('source_symbol_row','source_producer'):continue
        field = fields[name]
        if issubclass(field, C.Structure):
            item = _record(field, item)
        elif issubclass(field, C.Array) and field._type_ is C.c_char:
            if not isinstance(item, str) or "\0" in item:
                raise ValueError("invalid source definition text")
            item = item.encode("utf-8")
            if len(item) >= field._length_:
                raise ValueError("source definition text exceeds field")
        elif field is C.c_char_p:
            if not isinstance(item, str) or "\0" in item:
                raise ValueError("invalid source annotation text")
            item = item.encode("utf-8")
        else:
            if type(item) is not int or field(item).value != item:
                raise ValueError("source definition integer outside field")
        setattr(result, name, item)
    return result


def instruction(value, *, _unresolved_symbols=False):
    if not _unresolved_symbols:
        for family in ('encoding_operands','display_operands'):
            if any(r.get('symbol_ref',{}).get('has_name') and not r['symbol_ref'].get('name') for r in value[family]):
                raise ValueError('canonical source instruction requires its program symbol resolver')
    value = dict(value)
    arrays = {}
    for name, cls in [
        ("encoding_operands", Decoration),
        ("display_operands", Decoration),
        ("symbol_accesses", Access),
    ]:
        rows = value.pop(name)
        if not isinstance(rows, list) or len(rows) > 4:
            raise ValueError("invalid accepted operand/access count")
        arrays[name] = (cls * 4)(*(_record(cls, v) for v in rows))
        value[
            {
                "encoding_operands": "encoding_operand_count",
                "display_operands": "display_operand_count",
                "symbol_accesses": "symbol_access_count",
            }[name]
        ] = len(rows)
    result = _record(Instruction, value)
    for name, rows in arrays.items():
        setattr(result, name, rows)
    return result


def render_entry_comment(dll, text):
    """Same entry-comment spelling as the normal native source renderer."""
    f = dll.m68k_render_entry_comment_text_alloc
    f.argtypes = [C.c_char_p, C.POINTER(C.c_void_p)]
    f.restype = C.c_int
    output = C.c_void_p()
    try:
        if f(text.encode("utf-8"), C.byref(output)) or not output.value:
            raise ValueError("native entry comment refused")
        return C.string_at(output).decode("utf-8")
    finally:
        if output.value:
            dll.platform_file_free_text(output)


def render_instruction(dll, original, definition, *, lexical_scope=""):
    """Use the same checked emitter as the normal renderer, for just one row."""
    value = instruction(definition)
    function = dll.m68k_render_instruction_definition_text_alloc
    function.argtypes = [
        C.c_void_p,
        U32,
        C.POINTER(Instruction),
        C.c_char_p,
        C.POINTER(C.c_void_p),
    ]
    function.restype = C.c_int
    output = C.c_void_p()
    try:
        if (
            function(
                original,
                len(original),
                C.byref(value),
                lexical_scope.encode(),
                C.byref(output),
            )
            or not output.value
        ):
            raise ValueError("accepted rendered instruction refused")
        return C.string_at(output).decode("utf-8")
    finally:
        if output.value:
            dll.platform_file_free_text(output)


# Named semantic records matching the version-pinned native interface.
class Expression(C.Structure):
    _fields_ = [
        ("source_section_index", U32),
        ("source_offset", U32),
        ("address_value_section_index", U32),
        ("address_value_id", U32),
        ("address_expression_section_index", U32),
        ("address_expression_id", U32),
        ("target_section_index", U32),
        ("target_offset", U32),
        ("base_section_index", U32),
        ("base_offset", U32),
        ("logical_address", U32),
        ("addend", I32),
        ("operand_index", U32),
        ("kind", U8),
        ("outcome", U8),
        ("has_target", U8),
        ("has_address_value", U8),
        ("has_address_expression", U8),
        ("has_base_target", U8),
        ("has_base_addend", U8),
        ("requires_declaration", U8),
        ("has_relative_key", U8),
        ("pointer_address_domain", U8),
        ("pointer_width", U8),
        ("pointer_value_part", U8),
        ("expression", C.c_char * 200),
        ("target_symbol", C.c_char * 96),
        ("base_symbol", C.c_char * 96),
        ("reason", C.c_char * 96),
    ]


class Declaration(C.Structure):
    _fields_ = [
        ("section_index", U32),
        ("offset", U32),
        ("logical_address", U32),
        ("runtime_address", U32),
        ("kind", U8),
        ("has_source_target", U8),
        ("has_runtime_target", U8),
        ("emits_header_text", U8),
        ("layout_region_index_plus_one", U16),
        ("nominal_type_plus_one", U16),
        ("nominal_field_plus_one", U32),
        ("name", C.c_char * 96),
        ("expression", C.c_char * 96),
    ]


class Label(C.Structure):
    _fields_ = [
        ("source_section_index", U32),
        ("source_offset", U32),
        ("runtime_address", U32),
        ("has_runtime_address", U8),
        ("has_storage_label", U8),
        ("name_is_generated", U8),
        ("reserved", U8),
        ("name", C.c_char * 96),
        ("storage_name", C.c_char * 96),
    ]


class RuntimeAlias(C.Structure):
    _fields_ = [
        ("source_section_index", U32),
        ("source_offset", U32),
        ("runtime_address", U32),
        ("name", C.c_char * 96),
    ]


class Owner(C.Structure):
    _fields_ = [
        ("has_section_index", U8),
        ("kind", U8),
        ("is_pointer", U8),
        ("has_target", U8),
        ("section_index", U32),
        ("offset", U32),
        ("size", U32),
        ("target_section", U32),
        ("target_offset", U32),
        ("has_constant_value", U8),
        ("metadata_precedence", U8),
        ("reserved", U8 * 2),
        ("constant_value", I32),
        ("has_consumer", U8),
        ("source_pattern_id", U8),
        ("table_kind_id", U8),
        ("table_base_expression_id", U8),
        ("table_conflicted", U8),
        ("table_conflict_state", U8),
        ("platform_kind_id", U16),
        ("platform_field_id", U16),
        ("struct_id", U16),
        ("field_id", U16),
        ("pointer_struct_id", U16),
        ("consumer_section", U32),
        ("consumer_offset", U32),
        ("has_index_register", U8),
        ("index_register_kind", U8),
        ("index_register", U8),
        ("has_target_register", U8),
        ("target_register_kind", U8),
        ("target_register", U8),
        ("entry_count_proof_id", U8),
        ("table_stop_reason_id", U8),
        ("has_index_mask_domain", U8),
        ("has_index_compare_domain", U8),
        ("index_domain_branch_mnemonic_id", U8),
        ("index_domain_reserved", U8 * 1),
        ("index_mask_min", U32),
        ("index_mask_max", U32),
        ("index_compare_min", U32),
        ("index_compare_max", U32),
        ("has_index_loop_domain", U8),
        ("index_loop_mnemonic_id", U8),
        ("index_loop_reserved", U8 * 2),
        ("index_loop_min", U32),
        ("index_loop_max", U32),
        ("semantic_role_flags", U32),
        ("label_len", U16),
        ("struct_name_len", U16),
        ("field_name_len", U16),
        ("field_type_len", U16),
        ("c_type_len", U16),
        ("pointer_struct_len", U16),
        ("value_domain_len", U16),
        ("constant_name_len", U16),
        ("semantic_role_len", U16),
        ("source_pattern_len", U16),
        ("comment_len", U16),
        ("reserved_text_len", U16),
        ("label", C.c_char * 65),
        ("struct_name", C.c_char * 65),
        ("field_name", C.c_char * 65),
        ("field_type", C.c_char * 65),
        ("c_type", C.c_char * 65),
        ("pointer_struct", C.c_char * 65),
        ("value_domain", C.c_char * 65),
        ("constant_name", C.c_char * 65),
        ("semantic_role", C.c_char * 65),
        ("source_pattern", C.c_char * 65),
        ("comment", C.c_char * 97),
        ("pointer_address_domain", U8),
        ("pointer_symbol_group", C.c_char * 64),
        ("has_source_owner_span", U8),
        ("source_owner_start", U32),
        ("source_owner_size", U32),
    ]


class Slot(C.Structure):
    _fields_ = [
        ("displacement", I32),
        ("size", I32),
        ("alias_of_displacement", I32),
        ("alias", U8),
        ("has_alias_of", U8),
        ("has_source", U8),
        ("value_kind", U8),
        ("source_kind", U8),
        ("layout_kind", U8),
        ("base_kind", U8),
        ("storage_kind", U8),
        ("source_section_index", SIZE),
        ("source_offset", U32),
        ("layout_name", C.c_char * 32),
        ("base_symbol", C.c_char * 64),
        ("sizeof_symbol", C.c_char * 64),
        ("name", C.c_char * 64),
        ("owner_struct_name", C.c_char * 64),
        ("alias_of_name", C.c_char * 64),
    ]


class Group(C.Structure):
    _fields_ = [
        ("start_index", SIZE),
        ("end_index", SIZE),
        ("base_offset", I32),
        ("sizeof_value", I32),
        ("layout_kind", U8),
        ("uses_lib_size", U8),
        ("sizeof_symbol", C.c_char * 64),
    ]


class AbsoluteRange(C.Structure):
    _fields_ = [
        ("symbol_name", C.c_char_p),
        ("start_address", U32),
        ("range_size", U32),
        ("source_section_index", U32),
        ("source_offset", U32),
        ("observation_count", U32),
        ("read_count", U32),
        ("write_count", U32),
        ("access_count", U32),
        ("owner_kind", U8),
        ("status", U8),
        ("access_kind", U8),
        ("reserved", U8 * 1),
    ]


class SemanticUse(C.Structure):
    _fields_ = [
        ("note_text", C.c_char_p),
        ("operand_expr", C.c_char_p),
        ("offset", U32),
        ("size", U32),
        ("operand_index", U32),
        ("target_section_index", U32),
        ("target_offset", U32),
        ("secondary_target_section_index", U32),
        ("secondary_target_offset", U32),
        ("runtime_address", U32),
        ("role_flags", U32),
        ("kind", U8),
        ("source_pattern_id", U8),
        ("confidence", U8),
        ("has_target", U8),
        ("has_secondary_target", U8),
        ("has_operand_expr", U8),
        ("has_runtime_address", U8),
        ("runtime_address_part", U8),
    ]


class SourceBodyCell(C.Structure):
    _fields_=[(n,U32) for n in ('section_index','source_offset','source_size','owner_plus_one','relocation_plus_one')]+[('kind',U8)]


class SourceBodySet(C.Structure):
    _fields_=[('cells',C.POINTER(SourceBodyCell)),('count',SIZE),('capacity',SIZE),
        ('owners',C.POINTER(Owner)),('owner_count',SIZE),('owner_capacity',SIZE),
        ('relocations',C.c_void_p),('relocation_count',SIZE),('relocation_capacity',SIZE),
        ('section_index',U32),('start',U32),('end',U32),('complete',U8)]


class Globals(C.Structure):
    _fields_ = [
        ("expressions", C.POINTER(Expression)),
        ("expression_count", SIZE),
        ("declarations", C.POINTER(Declaration)),
        ("declaration_count", SIZE),
        ("labels", C.POINTER(Label)),
        ("label_count", SIZE),
        ("runtime_aliases", C.POINTER(RuntimeAlias)),
        ("runtime_alias_count", SIZE),
        ("source_bodies",SourceBodySet),
    ]


class BaseLayout(C.Structure):
    _fields_ = [
        ("slots", C.POINTER(Slot)),
        ("slot_count", SIZE),
        ("groups", C.POINTER(Group)),
        ("group_count", SIZE),
        ("base_offset", I32),
        ("app_sizeof_value", I32),
        ("has_resident_context", U8),
        ("has_app_sizeof_value", U8),
    ]


class Unit(C.Structure):
    _fields_ = [
        ("source_offset", U32),
        ("source_size", U32),
        ("kind", U8),
        ("owner", C.POINTER(Owner)),
        ("comment", C.c_char_p),
    ]


class Program(C.Structure):
    _fields_ = [
        ("globals", Globals),
        ("instructions", C.POINTER(Instruction)),
        ("instruction_count", SIZE),
        ("units", C.POINTER(Unit)),
        ("unit_count", SIZE),
        ("base_layout", C.POINTER(BaseLayout)),
        ("absolute_ranges", C.POINTER(AbsoluteRange)),
        ("absolute_range_count", SIZE),
        ("semantic_uses", C.POINTER(SemanticUse)),
        ("semantic_use_count", SIZE),
        ("os_summary", C.c_void_p),
    ]


class OsDriver(C.Structure):
    _fields_ = [
        ("section_index", U32),
        ("offset", U32),
        *[(n, C.c_char_p) for n in ("call", "owner", "available_since", "fd_version")],
        ("has_owner", U8),
        ("has_fd_version", U8),
    ]


class OsGroup(C.Structure):
    _fields_ = [
        *[(n, C.c_char_p) for n in ("call", "owner", "available_since", "fd_version")],
        ("count", U32),
        ("has_owner", U8),
        ("has_fd_version", U8),
    ]


class OsSummary(C.Structure):
    _fields_ = [
        ("status", U8),
        ("call_count", U32),
        ("observed_available_since", (C.c_char * 16) * 16),
        ("observed_available_since_ranks", U16 * 16),
        ("observed_available_since_count", SIZE),
        ("lower_observed_available_since", (C.c_char * 16) * 16),
        ("lower_observed_available_since_ranks", U16 * 16),
        ("lower_observed_available_since_count", SIZE),
        ("observed_fd_versions", (C.c_char * 16) * 16),
        ("observed_fd_version_ranks", U16 * 16),
        ("observed_fd_version_count", SIZE),
        ("minimum_required", C.c_char * 16),
        ("raw_requirement_drivers", OsDriver * 512),
        ("raw_requirement_driver_count", SIZE),
        ("max_requirement_drivers", OsDriver * 64),
        ("max_requirement_driver_count", SIZE),
        ("requirement_groups", OsGroup * 128),
        ("requirement_group_count", SIZE),
        ("raw_requirement_drivers_truncated", U8),
        ("max_requirement_drivers_truncated", U8),
        ("requirement_groups_truncated", U8),
    ]


def _enum(dll, function, value):
    lookup = getattr(dll, function)
    lookup.argtypes = [U8]
    lookup.restype = C.c_char_p
    matches = [i for i in range(256) if (v := lookup(i)) and v.decode() == value]
    if len(matches) != 1:
        raise ValueError(f"ambiguous or unknown source definition enum: {value}")
    return matches[0]


def _owner(dll, value):
    value = dict(value)
    value["kind"] = {"bytes": 1, "words": 2, "longs": 3, "string": 4}[value["kind"]]
    for source, target, function in [
        ("table_kind", "table_kind_id", "m68k_analysis_table_kind_name"),
        (
            "table_base_expression",
            "table_base_expression_id",
            "m68k_analysis_table_base_expression_name",
        ),
        (
            "source_pattern_kind",
            "source_pattern_id",
            "m68k_analysis_structured_data_source_pattern_name",
        ),
    ]:
        if source in value:
            value[target] = _enum(dll, function, value.pop(source))
    result = _record(Owner, value)
    setter = dll.m68k_analysis_structured_data_item_set_text
    setter.argtypes = [C.POINTER(Owner), U8, C.c_char_p, SIZE]
    setter.restype = C.c_int
    for i, name in enumerate(
        (
            "label",
            "struct_name",
            "field_name",
            "field_type",
            "c_type",
            "pointer_struct",
            "value_domain",
            "constant_name",
            "semantic_role",
            "source_pattern",
            "comment",
        )
    ):
        if name in value:
            raw = value[name].encode()
            if setter(C.byref(result), i, raw, len(raw)):
                raise ValueError("invalid source owner text")
    return result



def require_accepted_owner(current):
    """One original-coordinate owner contract, independent of raw/project storage."""
    if current.manifest['header']['context'].get('platform')!='amiga-raw' or current.manifest['header']['context'].get('code_start_offset',0)!=0:
        raise ValueError('accepted-source owner needs the qualified raw coordinate model')
    project=getattr(current.store,'project',None)
    if project is not None:
        member=project.require_owner_binding(current.store.owner,current)
        if member['context']['address_model']!='runtime_absolute' or (member['kind']!='data' and member['context']['code_start_offset']!=0):
            raise ValueError('accepted-source owner needs unprefixed runtime-absolute coordinates')
    elif getattr(current.store,'owner',None) is not None:
        raise ValueError('accepted-source owner lacks its project binding')


class AcceptedCallBoundary:
    """Portable solver inputs shared by admission and an admitted caller.

    This is an input value, not permission to publish a source view. Control
    closure, output ownership, and final revision/input checks belong to the
    region transaction. In particular its subject must never refresh a v4
    physical-layout proof or make an unknown entry-memory domain complete.
    """
    POLICY = ('custom_structs', 'entry_register_seeds',
              'seeded_code_entrypoints', 'function_summaries')

    def __init__(self, binding, units, consumer, policy, roots, entry_context=None):
        import copy
        from . import definition_checkpoint as dc
        LOADED_SOURCE.require_current()
        if not units or len(consumer) != 2 or not 0 <= consumer[0] < consumer[1] <= binding['input']['size']:
            raise ValueError('invalid accepted call consumer boundary')
        cursor = units[0]['source_offset']
        for unit in units:
            if (unit['kind'] != 'instruction' or unit['section_index'] != 0 or
                    unit['source_offset'] != cursor or unit['source_size'] <= 0):
                raise ValueError('incomplete accepted call producer boundary')
            cursor += unit['source_size']
        if cursor > binding['input']['size'] or (units[0]['source_offset'] < consumer[1] and consumer[0] < cursor):
            raise ValueError('overlapping accepted call boundary')
        # No native arena, physical chunks, rendered text, or page geometry.
        # Inputs live for one synchronous solve. Full/current readers supply
        # exactly the same definition families, including empty lookup sets.
        self.value = copy.deepcopy({'schema': 'accepted-call-boundary-input-v1',
            'binding': binding, 'producer': units, 'consumer': list(consumer),
            'policy': {key: policy.get(key, []) for key in self.POLICY},
            'roots': roots, 'entry_context': entry_context,
            'register_default': 'unknown',
            'unprovided_domains': ['memory', 'stack', 'platform']})
        semantic = {**self.value, 'producer': [
            {key: unit[key] for key in ('kind','section_index','source_offset','source_size')} |
            {'target_cpu':unit['instruction_definition']['target_cpu']} for unit in units]}
        encoded = dc.canonical(semantic)
        self.subject = dc.sha(encoded)
        self.work = {'producer_rows': len(units),
            'policy_rows': {key: len(self.value['policy'][key]) for key in self.POLICY},
            'subject_serialized_bytes': len(encoded),
            'portable_input_deepcopy_count': 1,
            'native_state_retained': False}

    @staticmethod
    def entry_identity(binding, units, consumer):
        """Stable owner/entry coordinates, never a page or occurrence ordinal."""
        return {'schema':'accepted-call-entry-v1', 'binding':binding,
            'producer':{'start':units[0]['source_offset'],
                'site':units[-1]['source_offset'],
                'end':units[-1]['source_offset']+units[-1]['source_size']},
            'consumer':{'start':consumer[0],'end':consumer[1]}}

    @classmethod
    def document(cls, document, units, consumer, *, roots=None, entry_context=None, definition=None):
        from . import definition_routine_inputs as routines
        from .definition_region_storage import binding
        policy = document['policy']
        if definition is not None:
            from .definition_policy_records import select_values
            if definition.get('identity') != cls.entry_identity(binding(document),units,consumer):
                raise ValueError('accepted entry owner/coordinates differ')
            if (definition.get('schema') != 'accepted-call-entry-input-v1' or
                    definition.get('policy_inputs',{}).get('schema') != 'accepted-region-policy-v1'):
                raise ValueError('incompatible accepted entry definition')
            policy = select_values(policy, definition['policy_inputs']['selectors'])
        if roots is None:
            roots = routines._baseline_inputs_rows(policy.get('entry_register_seeds', []), units[0]['source_offset'])
        return cls({key: document[key] for key in ('member', 'input', 'backend_sha256', 'context')},
                   units, consumer, policy, roots, entry_context)

    @classmethod
    def current(cls, current, units, consumer, *, roots=None, entry_context=None, definition=None):
        from . import definition_routine_inputs as routines
        from .definition_region_storage import binding, require_region_input
        groups = current.manifest['groups']
        if definition is None:
            # Legacy migration/probe input, not an admitted regional authority.
            policy = {key: current._borrow_value('policy/' + key) if 'policy/' + key in groups else []
                      for key in cls.POLICY}
        else:
            require_accepted_owner(current)
            if (definition.get('schema') != 'accepted-call-entry-input-v1' or
                    definition.get('identity') != cls.entry_identity(binding(current.manifest['header']),units,consumer)):
                raise ValueError('accepted entry owner/coordinates differ')
            inputs,policy = require_region_input(current,definition,selected=True)
            views = current._borrow_value('source_routine_inputs') if 'source_routine_inputs' in groups else []
            if sum(view.get('entry_definition') == definition for view in views) != 1:
                raise ValueError('admitted entry definition changed or absent')
            from .definition_policy_records import entry_lookup_provenance,dependency_selectors
            view=next(view for view in views if view.get('entry_definition') == definition)
            if dependency_selectors({'policy':policy,'source_dependencies':entry_lookup_provenance(current,[view])},view) != inputs['selectors']:
                raise ValueError('accepted entry lookup coverage changed')
        if roots is None:
            roots = routines._baseline_inputs_rows(policy.get('entry_register_seeds', []), units[0]['source_offset'])
        result = cls({key: current.manifest['header'][key] for key in ('member', 'input', 'backend_sha256', 'context')},
                     units, consumer, policy, roots, entry_context)
        # The existing canonical slot resolver is shared with region transfer;
        # retain only this immutable reader, never named instruction copies.
        result.view = current if definition is not None else None
        return result

    def solve(self, raw, dll):
        import time
        from . import definition_checkpoint as dc, definition_routine_inputs as routines
        from .definition_type_scopes import native_allocation_snapshot
        value = self.value
        if type(raw) is not bytes or {'size': len(raw), 'sha256': dc.sha(raw)} != value['binding']['input']:
            raise ValueError('accepted call original binding differs')
        if dc.cb._require_loaded_native_identity(dll)['sha256'] != value['binding']['backend_sha256']:
            raise ValueError('accepted call executed engine differs')
        before = native_allocation_snapshot(dll)
        began = time.perf_counter()
        definitions = None; keep = ()
        if getattr(self,'view',None) is not None:
            from .source_symbol_program import bind_instruction_slice
            if getattr(self,'source_inputs',None) is not None:
                definitions=self.source_inputs.instructions(value['producer']);keep=(self.source_inputs,definitions)
            else:definitions,keep = bind_instruction_slice(self.view,value['producer'],dll)
        result = routines._native_call(raw, value['producer'], value['policy']['custom_structs'],
            value['roots'], dll, value['entry_context'], value['binding']['context']['load_address'],
            semantic_policy=value['policy'],definitions=definitions)
        if result['target'] != value['consumer'][0]:
            raise ValueError('accepted call does not target the source routine')
        after = native_allocation_snapshot(dll)
        result['accepted_boundary_work'] = {**self.work, 'solve_seconds': time.perf_counter()-began,
            'original_hash_bytes': len(raw), 'original_ffi_copy_bytes': 0,
            'bound_instruction_ffi_bytes': C.sizeof(definitions) if definitions is not None else 0,
            'native_allocation_instrumentation': bool(after.enabled),
            'native_allocation_calls': after.calls-before.calls,
            'native_allocation_requested_bytes': after.requested_bytes-before.requested_bytes}
        return result


class AcceptedRegionInput:
    """The same borrowed owner/boundary input for admission and normal edits."""
    def __init__(self,binding,region,raw,units,before_policy,after_policy,before_roles,after_roles,before_imports,after_imports,view=None,effect_import=None,source_inputs=None,accepted_subject=None):
        LOADED_SOURCE.require_current()
        if region['source_owner']!=binding['member'] or type(raw) is not bytes or len(raw)!=binding['input']['size']:
            raise ValueError('region input owner/original binding differs')
        ranges=region.get('participant_set',{}).get('regions') or [{'start':region['start'],'end':region['end']}]
        if (ranges[0]['start']!=region['start'] or ranges[-1]['end']!=region['end'] or
                any(p['start']>=p['end'] or n and ranges[n-1]['end']>p['start'] for n,p in enumerate(ranges))):
            raise ValueError('participant region coverage differs')
        cursor=ranges[0]['start'];part=0
        for unit in units:
            if cursor==ranges[part]['end']:
                part+=1
                if part>=len(ranges):raise ValueError('unowned participant source')
                cursor=ranges[part]['start']
            if unit['section_index']!=0 or unit['source_offset']!=cursor:
                raise ValueError('region input has an unowned gap or overlap')
            cursor+=unit['source_size']
        if not units or cursor!=region['end'] or part+1!=len(ranges):raise ValueError('incomplete region input boundary')
        self.binding,self.region,self.raw,self.units=binding,region,raw,units
        from amiga_reversing.disasm.authored_subjects import require_policy
        require_policy(before_policy,binding['member']);require_policy(after_policy,binding['member'])
        self.before_policy,self.after_policy=before_policy,after_policy
        self.before_roles,self.after_roles=before_roles,after_roles
        self.before_imports,self.after_imports=before_imports,after_imports
        self.view=view
        self.effect_import=effect_import
        self.source_inputs=source_inputs
        self.accepted_subject=accepted_subject if accepted_subject is not None else view

    def solve(self,dll):
        from . import definition_type_scopes as scopes,definition_checkpoint as dc
        if dc.cb._require_loaded_native_identity(dll)['sha256']!=self.binding['backend_sha256']:
            raise ValueError('region input executed engine differs')
        participants=self.region.get('participant_set')
        if participants:
            import json
            code=[{'section':u['section_index'],'offset':u['source_offset'],'size':u['source_size'],
                   'target_cpu':u['instruction_definition'].get('target_cpu',0)} for u in self.units]
            subject=self.accepted_subject
            for part in participants['regions']:
                if not part['independent_entry']:continue
                rows=(dependency_rows_at(subject,0,part['start']) if hasattr(subject,'manifest') else
                    [r for r in subject['source_dependencies']['rows'] if r['section']==0 and r['consumer']==part['start']])
                records=[r for r in rows if r['kind']==18]
                if len(records)!=1:raise ValueError('participant support contribution absent or ambiguous')
                wrapper=json.loads(records[0]['semantic_inputs_json']);native=wrapper.get('native',{})
                if (wrapper.get('schema')!='accepted-program-definition-v1' or native.get('schema')!='native-accepted-program-v1' or
                        native.get('entry')!=part['start'] or wrapper.get('binding')!=self.binding or wrapper.get('native_sha256')!=dc.sha(dc.canonical(native)) or
                        native.get('participant_set')!=participants or native.get('code')!=code):
                    raise ValueError('participant supports/absence or owned code changed')
        inputs=self.source_inputs
        targets=()
        accepted_calls={};call_inputs=()
        if self.accepted_subject is not None:
            from .definition_call_boundaries import PreparedRegionCalls
            from .definition_type_scopes import WiderAnalysisRequired
            try:
                generation=scopes._REGION_GENERATION.get()
                prepared=None if generation is None else generation.prepared_calls.get((self.region['start'],self.region['end']))
                if generation is not None and prepared is None:raise ValueError('missing affected generation call input')
                if prepared is None:prepared=PreparedRegionCalls(self.accepted_subject,self.units,self.before_policy)
                self.before_policy,call_inputs,expected_calls=prepared.require_input(self.accepted_subject,self.units,self.before_policy)
                if {str(r.entry):r.identity for r in call_inputs}!=self.region.get('native_call_inputs',{}):
                    raise ValueError('region lacks its complete native callee input claims')
                for imported in call_inputs:
                    for entry,contract in imported.contracts.items():
                        if entry in accepted_calls and accepted_calls[entry]!=contract:raise ValueError('ambiguous native callee input')
                        accepted_calls[entry]=contract
                if any(r.get('entry_offset') in accepted_calls for r in self.after_policy.get('function_summaries',[])):
                    raise ValueError('accepted and authored after-call inputs overlap')
                self.after_policy={**self.after_policy,'function_summaries':[
                    *self.after_policy.get('function_summaries',[]),*accepted_calls.values()]}
            except ValueError as error:raise WiderAnalysisRequired(str(error)) from error
        if self.effect_import and self.view is not None:
            from .definition_region_storage import selected_units
            targets=[selected_units(self.view,site,site+size)[0] for site,size in self.effect_import['call_target_sites']]
        if accepted_calls:
            targets={u['source_offset']:u for u in targets}
            for imported in call_inputs:
                for entry in imported.contracts:
                    if entry not in {u['source_offset'] for u in self.units}:
                        targets[entry]=imported.units[entry]
            targets=[targets[k] for k in sorted(targets)]
        if inputs is None and self.view is None and self.accepted_subject is not None:
            from .definition_owned_program import SelectedSourceInputs,present
            if isinstance(self.accepted_subject,dict) or present(self.accepted_subject):
                selected={u['source_offset']:u for u in (*self.units,*targets)}
                inputs=SelectedSourceInputs(self.accepted_subject,list(selected.values()),self.region['policy']['custom_structs'],dll)
        if self.view is not None or inputs is not None:
            from .definition_owned_program import SelectedSourceInputs
            if inputs is None:
                selected={u['source_offset']:u for u in (*self.units,*targets)}
                inputs=SelectedSourceInputs(self.view,list(selected.values()),self.region['policy']['custom_structs'],dll,owned_units=self.units)
            definitions=inputs.instructions(self.units);keep=(definitions,inputs)
            source_imports,import_keep=inputs.globals(self.units)
            target_definitions=inputs.instructions(targets);target_keep=(target_definitions,inputs)
        else:
            definitions=(Instruction*len(self.units))(*(instruction(u['instruction_definition']) for u in self.units));keep=(definitions,)
            source_imports=None;import_keep=();target_definitions=None;target_keep=()
        result=scopes.region_bundle(self.raw,self.units,self.before_policy,self.after_policy,
            self.before_roles,self.after_roles,self.before_imports,self.after_imports,dll,self.binding['context']['load_address'],definitions=definitions,source_imports=source_imports,
            call_targets=targets,call_target_definitions=target_definitions,
            nominal_type_ids=inputs.nominal_type_ids if inputs is not None else (),accepted_calls=tuple(accepted_calls.values()),
            output_domains=getattr(inputs,'output_domains',0) or (9 if getattr(inputs,'binding_inputs',None) is not None and
                (inputs.binding_inputs.coverage or {}).get('source_names')=='complete' else 0),
            participants=self.region.get('participant_set',{}).get('regions'))
        if hasattr(self.accepted_subject,'logical_claim'):
            from .definition_owned_program import canonical_observation_types
            for phase,policy in (('baseline',self.before_policy),('candidate',self.after_policy)):
                result[phase+'_dependencies']=canonical_observation_types(result[phase+'_dependencies'],policy['custom_structs'],self.binding['member'])
        if participants:
            for phase in ('baseline','candidate'):
                for row in result[phase+'_dependencies']:
                    if row['kind']!=18:continue
                    import json
                    native=json.loads(row['semantic_inputs_json'])
                    if native.get('participant_set')!=participants:raise ValueError('produced participant support closure differs')
                    row['semantic_inputs_json']=dc.canonical({'schema':'accepted-program-definition-v1','binding':self.binding,
                        'native':native,'native_sha256':dc.sha(dc.canonical(native))}).decode()
        if self.accepted_subject is not None:
            from .definition_type_scopes import WiderAnalysisRequired
            actual=[r for r in result['baseline_dependencies'] if r['kind']==17]
            if sorted(map(dc.canonical,expected_calls))!=sorted(map(dc.canonical,actual)):
                raise WiderAnalysisRequired('region call-use contribution is missing or changed')
        from . import definition_binding_program as bindings
        if result.get('canonical_programs'):
            binding_plans=bindings.register(self.accepted_subject,result['canonical_programs'],(self.before_policy,self.after_policy),inputs=getattr(inputs,'binding_inputs',None),
                selected_sites={(0,u['source_offset']) for u in self.units} if getattr(inputs,'output_domains',0)==9 else None)
        else:
            binding_plans=() # Unknown naming coverage stays unknown, never recaptured.
        output=AcceptedRegionResult(self.binding,self.region,self.units,result,self.before_imports,self.after_imports,
            effect_import=self.effect_import,effect_policies=(self.before_policy,self.after_policy))
        output.binding_plans=binding_plans
        output.source_inputs=inputs
        output.call_inputs=call_inputs
        # All borrowed FFI arrays end at this synchronous boundary. The result
        # owns only portable producer records, not redundant native input.
        return output


class AcceptedDeclarationResult:
    """Complete native-owned type declarations with explicit empty code output."""
    def __init__(self,binding,before,after,native):
        from . import definition_resources as resources,definition_append_current as primary
        self.frame=resources.current();self.binding=resources.freeze(binding)
        self.before=resources.freeze(before);self.after=resources.freeze(after)
        self.native=resources.freeze(native)
        if native.get('schema')!='accepted-type-declarations-v1' or native.get('code_contribution')!={'state':'complete_empty','count':0} or any(native.get(k) for k in ('instructions','baseline_dependencies','candidate_dependencies')):
            raise ValueError('native declaration generation lacks complete empty code ownership')
        values=[]
        for phase,types in (('baseline',before),('candidate',after)):
            globals_=native[phase+'_globals']
            if globals_.get('schema')!='accepted-source-globals-v1' or any(globals_.get(key) for key in ('expressions','labels','runtime_aliases')) or set(globals_)-{'schema','identifier_contract','declarations','expressions','labels','runtime_aliases'}:raise ValueError('declaration generation owns unexpected source output')
            rows=[primary.canonical_declaration(r,types) for r in globals_['declarations']]
            if any(r.get('kind')!=3 or 'nominal_type_name' not in r for r in rows) or len({primary.declaration_key(r) for r in rows})!=len(rows):raise ValueError('native declaration owner is missing or duplicated')
            if {r['nominal_type_name'] for r in rows if not r.get('nominal_field_plus_one')}!={r['name'] for r in types}:raise ValueError('native declaration owner coverage differs')
            values.append(resources.freeze(rows))
        self.declarations=tuple(values)
    def require(self,current,batch):
        from . import definition_resources as resources
        if self.frame is not resources.current() or self.binding!={k:current.manifest['header'][k] for k in self.binding}:raise ValueError('declaration generation owner/tool/lifetime differs')
        if batch.annotations or any(g.path!='policy/custom_structs' and not g.path.startswith('source_type_inputs/') for g in batch.groups):raise ValueError('declaration generation cannot replace code or other policies')
        delta=batch.group('policy/custom_structs')
        before=[v['before'] for v in delta.records.values() if v['before'] is not None];after=[v['after'] for v in delta.records.values() if v['after'] is not None]
        if before!=self.before or after!=self.after or batch.semantic['declarations']!={'before':self.declarations[0],'after':self.declarations[1]}:raise ValueError('declaration generation differs from proposed typed records')
        return True


class RegionEffectContract:
    """Portable source-site effect definitions from ordinary native transfer.

    Capacity/work fields are disposable. Unknown is a modeled kill, never an
    empty contribution or runtime-purity claim. Only the publisher's admitted
    region/reader closure can authorize using this boundary for replacement.
    """
    def __init__(self, native, region, *, policies=None):
        from . import definition_checkpoint as dc
        contract = native.get('effect_contract', {})
        if contract.get('schema') != 'paired-region-effects-v1':
            raise ValueError('region effect contract requires native admission')
        self.contract = contract
        self.parts = {}
        sites = {r['source_offset'] for r in native['instructions']}
        for phase_index,phase in enumerate(('before', 'after')):
            part = contract.get(phase, {})
            if (part.get('schema') != 'native-region-effects-v1' or part.get('section') != 0
                    or (part.get('start'), part.get('end')) != (region['start'], region['end'])):
                raise ValueError('region effect owner extent differs')
            identities = []
            for row in part.get('rows', []):
                if (set(row) != {'section','site','domain','state','operation','operand','target_section','target','width'}
                        or row['section'] != 0 or row['site'] not in sites
                        or row['domain'] not in ('canonical_memory','escape','stack','hardware')
                        or row['state'] not in ('absent','known','unknown','unbounded')
                        or row['operation'] not in (0,1,2,3,4)):
                    raise ValueError('invalid region effect source identity')
                identities.append((row['section'], row['site'], row['domain'], row['operand']))
            if len(set(identities)) != len(identities):
                raise ValueError('ambiguous region effect source identity')
            # A declared may-read owns its subject identity, not a guessed
            # extent or a fetched memory value. Verify completeness against
            # the actual consumed policy and native call-use contribution.
            # These are borrowed operation inputs, never a second catalogue.
            reads=[r for r in part.get('rows',[]) if r['operation']==4]
            expected=[]
            if not part.get('unbounded'):
                dependencies=native['baseline_dependencies' if phase=='before' else 'candidate_dependencies']
                for dependency in dependencies:
                    if dependency['kind']!=13:continue
                    import json
                    call=json.loads(dependency['semantic_inputs_json'])
                    if not call['memory_effect_count']:continue
                    if policies is None:raise ValueError('effect subject lacks consumed policy ownership')
                    definitions=[r for r in policies[phase_index]['function_summaries']
                        if r['function_summary_id']==call['summary_id'] and r.get('entry_offset')==call['target']]
                    if len(definitions)!=1:raise ValueError('effect subject callable ownership differs')
                    memory=definitions[0]['effects']['memory']
                    effects=memory.get('effects',[])
                    if memory.get('state')!='explicit' or len(effects)!=call['memory_effect_count']:
                        raise ValueError('effect subject contribution is incomplete')
                    for index,effect in enumerate(effects):
                        subject=effect['subject']
                        if effect['kind']!='read' or subject['kind']!='static_storage':
                            raise ValueError('unbounded effect subject claimed bounded')
                        expected.append({'section':dependency['section'],'site':dependency['consumer'],
                            'domain':'canonical_memory','state':'known','operation':4,'operand':index+1,
                            'target_section':subject['section_index'],'target':subject['offset'],'width':0})
                if sorted(map(dc.canonical,reads))!=sorted(map(dc.canonical,expected)):
                    raise ValueError('native effect subject replacement is missing or changed')
            self.parts[phase] = {k:part[k] for k in (
                'schema','section','start','end','unbounded','direct_writes','rows')}

    def require_before(self, accepted):
        if accepted != self.parts['before']:
            raise ValueError('region effect import differs from accepted contribution')


class AcceptedRegionResult:
    """Complete owned result of the existing region solver, not a writer.

    Imports keep absent/unknown/known/conflicting explicit; type-only imports
    never supply concrete pointer bytes. All source sites in the interval are
    replaced together, and a region contributes exactly one storage summary.
    """
    def __init__(self,binding,region,selected,native,before_imports,after_imports,*,effect_import=None,effect_policies=None):
        LOADED_SOURCE.require_current()
        if region['source_owner']!=binding['member']:
            raise ValueError('region output canonical owner differs')
        if not selected or any(u['section_index']!=0 or not region['start']<=u['source_offset']<region['end'] for u in selected):
            raise ValueError('region output interval differs')
        if [u['source_offset'] for u in selected]!=[u['source_offset'] for u in native['instructions']]:
            raise ValueError('incomplete region source replacement')
        self.effects = RegionEffectContract(native, region,policies=effect_policies)
        self.retained_opaque=False
        if native['storage'].get('complete') is not True:
            # A paired kill can be modeled without claiming a closed caller /
            # outside-reader publication. The old safe wider route stays in
            # force until that ownership is supplied by current definitions.
            from .definition_type_scopes import WiderAnalysisRequired
            if (not effect_import or effect_import.get('binding')!=binding
                    or effect_import.get('region',{}).get('start')!=region['start']
                    or effect_import.get('region',{}).get('end')!=region['end']
                    or not effect_import.get('entry_readers') or native['storage']['cells']
                    or before_imports or after_imports or not self.effects.contract.get('reusable_opaque')):
                raise WiderAnalysisRequired('region source bundle requires wider analysis: incomplete region contribution replacement')
            self.effects.require_before(effect_import.get('effects'))
            self.retained_opaque=True
        if any(part['unbounded'] for part in self.effects.parts.values()):
            from .definition_type_scopes import WiderAnalysisRequired
            raise WiderAnalysisRequired('region effect subject needs wider input/alias ownership')
        for rows in (before_imports,after_imports):
            for row in rows:
                if row['state'] not in ('absent','unknown','known','conflicting'):
                    raise ValueError('unknown imported cell state')
        self.binding,self.region,self.selected,self.native=binding,region,selected,native
        self.before_imports,self.after_imports=before_imports,after_imports

    def __iter__(self):
        return iter((self.region,self.selected,self.native))

    def source_generations(self,current):
        """Borrow the producer's pair and its exact authenticated input lifetime."""
        if {k:current.manifest['header'][k] for k in self.binding}!=self.binding:
            raise ValueError('region generation current owner differs')
        inputs=getattr(self,'source_inputs',None)
        if (inputs is None or inputs.current.store.root!=current.store.root or
                inputs.current.revision!=current.revision):
            raise ValueError('region generation lacks its authenticated source preimage')
        programs=self.native.get('canonical_programs')
        if not isinstance(programs,list) or len(programs)!=2:
            raise ValueError('region generation pair is incomplete')
        return programs,OwnedOutputReplacement.region(current,self)

    def canonical(self,current):
        from .definition_owned_program import region_output
        _,ownership=self.source_generations(current)
        result=region_output(current,self.selected,self.native,inputs=getattr(self,'source_inputs',None))
        result['owned_output']=ownership
        return result


def borrow_source_globals(globals_):
    """One bulk FFI array per source family, owned by the synchronous caller."""
    es=(Expression*len(globals_['expressions']))(*(_record(Expression,r) for r in globals_['expressions']))
    ds=(Declaration*len(globals_['declarations']))(*(_record(Declaration,r) for r in globals_['declarations']))
    ls=(Label*len(globals_.get('labels',[])))(*(_record(Label,r) for r in globals_.get('labels',[])))
    g=Globals();g.expressions=es;g.expression_count=len(es);g.declarations=ds;g.declaration_count=len(ds);g.labels=ls;g.label_count=len(ls)
    return g,(es,ds,ls,g)


def require_body_abi(dll):
    # A byte-authentic older image still has a different C input layout. Fail
    # before passing a Program/Generation struct, never relabel its identity.
    for name in ('m68k_render_source_generation_create_v2','platform_file_source_definitions_raw_path_create_v2'):
        try:getattr(dll,name)
        except AttributeError as error:
            raise ValueError('native body ABI differs; matching-reader tool re-admission is required') from error
    try:size=dll.m68k_render_source_instruction_size_v3
    except AttributeError as error:
        raise ValueError('native operand ABI differs; matching-reader tool re-admission is required') from error
    size.argtypes=[];size.restype=SIZE
    if size()!=C.sizeof(Instruction):raise ValueError('native operand ABI size differs; tool re-admission is required')


class ProgramGeneration(C.Structure):
    """Native operation-owned output; never a saved checkpoint or cache.

    The caller owns this descriptor; native owns the six canonical
    arrays and sparse typed body pools until destroy. Source outputs and imported declaration/label rows
    have distinct domain coverage. Serialization is a temporary wire view.
    """
    _fields_=[('globals',Globals),('instructions',C.POINTER(Instruction)),('instruction_count',SIZE),
        ('symbols',C.c_void_p),('symbol_count',SIZE),('uses',C.c_void_p),('use_count',SIZE),
        ('owned_array_bytes',SIZE),('owned_domains',U32),('state',U32),('storage_arena',C.c_void_p)]

    @contextlib.contextmanager
    def owned(self,dll):
        destroy=dll.m68k_render_source_generation_destroy_v2
        destroy.argtypes=[C.POINTER(ProgramGeneration)];destroy.restype=None
        try:yield self
        finally:destroy(C.byref(self))

    def encoded(self,dll):
        function=dll.m68k_render_source_generation_json_alloc_v2
        function.argtypes=[C.POINTER(ProgramGeneration),C.POINTER(C.c_void_p)]
        function.restype=C.c_int;output=C.c_void_p()
        try:
            if function(C.byref(self),C.byref(output)) or not output.value:
                raise ValueError('accepted native generation serialization refused')
            return C.string_at(output.value)
        finally:
            if output.value:dll.platform_file_free_text(output)


class AcceptedProgramInput:
    """Owner-qualified borrowed native program, shared by full/region capture.

    The caller owns backing ctypes arrays for the synchronous call. This does
    not own an arena, infer data or authorize publication. Portable definitions
    and the enclosing exact dependency transaction remain authority.
    """
    def __init__(self, binding, globals_, instructions, count, keep=()):
        from .definition_checkpoint import canonical
        required={'member','input','context','backend_sha256'}
        if set(binding)!=required or not binding['member']:
            raise ValueError('accepted program requires canonical owner identity')
        self.binding=canonical(binding)
        self.globals,self.instructions,self.count=globals_,instructions,count
        self.keep=keep

    def capture(self,dll,*,owned_domains=15):
        LOADED_SOURCE.require_current()
        require_body_abi(dll)
        from . import definition_checkpoint as dc
        import json
        binding=json.loads(self.binding)
        if dc.cb.native_backend_identity(dc.ROOT)['sha256']!=binding['backend_sha256']:
            raise ValueError('accepted program engine identity changed')
        function=dll.m68k_render_source_generation_create_v2
        function.argtypes=[C.POINTER(Globals),C.POINTER(Instruction),C.c_size_t,U32,C.POINTER(ProgramGeneration)]
        function.restype=C.c_int
        generation=ProgramGeneration()
        with generation.owned(dll):
            if function(C.byref(self.globals),self.instructions,self.count,owned_domains,C.byref(generation)):
                raise ValueError('accepted native source producer requires wider imports')
            raw=generation.encoded(dll);result=json.loads(raw)
            result['work'].update(serialized_output_bytes=len(raw),
                borrowed_ffi_bytes=C.sizeof(Globals)+self.count*C.sizeof(Instruction)+
                    self.globals.expression_count*C.sizeof(Expression)+self.globals.declaration_count*C.sizeof(Declaration)+self.globals.label_count*C.sizeof(Label))
            return result


def prepare_program(dll, document):
    """Hydrate explicit current source definitions into borrowed C DTOs.

    The returned keepalive is local ownership, never a persisted native cache.
    No policy parsing, byte decode, analysis or rendering occurs here.
    """
    require_body_abi(dll)
    from .source_symbol_program import require_binding
    from . import definition_checkpoint as dc
    require_binding(document)
    accepted_spans = {
        (s["section_index"], s["offset"], s["size"])
        for s in document["definitions"]["spans"]
    }
    rendered_spans = {
        (u["section_index"], u["source_offset"], u["source_size"])
        for u in document["source_selections"]
        if u["kind"] == "instruction"
    }
    if rendered_spans != accepted_spans:
        raise ValueError(
            "source instruction spans disagree with accepted admission; full analysis required"
        )
    definitions = document["source_globals"]
    if definitions["schema"] != "accepted-source-globals-v1":
        raise ValueError("incompatible accepted globals schema")
    keep = []
    fields = []
    for name, cls in [
        ("expressions", Expression),
        ("declarations", Declaration),
        ("labels", Label),
        ("runtime_aliases", RuntimeAlias),
    ]:
        rows = (cls * len(definitions[name]))(
            *(_record(cls, row) for row in definitions[name])
        )
        keep.append(rows)
        fields.extend((rows, len(rows)))
    globals_ = Globals(*fields)
    units, instructions, owners = [], [], []
    unit_owners=[];body_cells=[];relocations=[];body_coverage=True
    kinds = {
        "instruction": 1,
        "platform_opcode": 2,
        "relocation_anchor": 3,
        "relocation": 4,
        "structured_data": 5,
        "string": 6,
        "bytes": 7,
        "reserve": 8,
    }
    for value in document["source_selections"]:
        owner = value.get("selected_owner", value.get("fragment_context_owner"))
        owner_index=0
        if owner is not None:
            owner = _owner(dll, owner)
            owners.append(owner);owner_index=len(owners)
            if value['kind']=='instruction':body_coverage=False
        unit_owners.append(owner_index)
        if value['kind']!='instruction':
            relocation=value.get('relocation');relocation_index=0
            if relocation is not None:
                relocations.append(_record(dc.Fact,relocation));relocation_index=len(relocations)
            body_cells.append(SourceBodyCell(value['section_index'],value['source_offset'],value['source_size'],
                owner_index,relocation_index,kinds[value['kind']]))
        if value['section_index']!=0:body_coverage=False
        units.append(
            Unit(
                value["source_offset"],
                value["source_size"],
                kinds[value["kind"]],
                C.pointer(owner) if owner else None,
                None,
            )
        )
        if value["kind"] == "instruction":
            if value.get("unsupported") or value.get("instruction_definition") is None:
                raise ValueError("source definition requires full analysis fallback")
            instructions.append(instruction(value["instruction_definition"],_unresolved_symbols="symbol_program" in definitions))
    units = (Unit * len(units))(*units)
    owners=(Owner*len(owners))(*owners)
    for unit,index in zip(units,unit_owners,strict=True):
        unit.owner=(C.cast(C.byref(owners,(index-1)*C.sizeof(Owner)),C.POINTER(Owner)) if index else None)
    body_cells=(SourceBodyCell*len(body_cells))(*body_cells)
    relocations=(dc.Fact*len(relocations))(*relocations)
    globals_.source_bodies=SourceBodySet(body_cells,len(body_cells),len(body_cells),owners,len(owners),len(owners),
        C.cast(relocations,C.c_void_p),len(relocations),len(relocations),0,0,document['input']['size'],int(body_coverage))
    keep.extend((body_cells,relocations))
    instructions = (Instruction * len(instructions))(*instructions)
    from .source_symbol_program import resolve as resolve_symbols
    resolve_symbols(dll,globals_,instructions,definitions)
    presentation = document["source_presentation"]
    base = presentation["base_layout"]
    slots = (Slot * len(base["slots"]))(*(_record(Slot, v) for v in base["slots"]))
    groups = (Group * len(base["groups"]))(*(_record(Group, v) for v in base["groups"]))
    layout = BaseLayout(
        slots,
        len(slots),
        groups,
        len(groups),
        base["base_offset"],
        base["app_sizeof_value"],
        base["has_resident_context"],
        base["has_app_sizeof_value"],
    )
    ranges = (AbsoluteRange * len(presentation["absolute_ranges"]))(
        *(_record(AbsoluteRange, v) for v in presentation["absolute_ranges"])
    )
    uses = (SemanticUse * len(presentation["semantic_uses"]))(
        *(_record(SemanticUse, v) for v in presentation["semantic_uses"])
    )
    os_value = presentation["os_summary"]
    # An observed-OS summary needs the complete admitted groups/drivers. Do not
    # silently replace it with empty evidence; this bounded slice refuses it.
    if os_value != {"status": 0, "call_count": 0}:
        raise ValueError("observed OS compatibility definitions need wider import")
    os_summary = OsSummary()
    result = Program(
        globals_,
        instructions,
        len(instructions),
        units,
        len(units),
        C.pointer(layout),
        ranges,
        len(ranges),
        uses,
        len(uses),
        C.cast(C.pointer(os_summary), C.c_void_p),
    )
    keep.extend(
        (owners, units, instructions, slots, groups, layout, ranges, uses, os_summary)
    )
    return result, keep


def memory_region_source_identity(document):
    """Optional native report depends on accepted references, not just declarations."""
    from amiga_reversing.tools import definition_checkpoint as dc
    return dc.sha(dc.canonical({key:document[key] for key in (
        'definitions','source_globals','source_selections')}))


def capture_source_definitions(document, artifact, captured, *, raw=None):
    """One-time admission capture, while the original analyser owner is live.

    Persist only current semantic tables and source-coordinate selections. No
    rows, decoded numeric payloads, packages or native arenas cross this seam.
    """
    import json

    from amiga_reversing.tools import definition_checkpoint as dc

    document = dict(document)
    for field, function_name in (
        (
            "source_globals",
            "platform_file_definition_checkpoint_source_globals_json_alloc",
        ),
        (
            "source_presentation",
            "platform_file_definition_checkpoint_source_presentation_json_alloc",
        ),
    ):
        if field=='source_globals' and 'canonical_program' in captured:
            document[field]=captured['canonical_program']['globals']
            continue
        function = getattr(artifact._dll, function_name)
        function.argtypes = [C.c_void_p, C.POINTER(C.c_void_p)]
        function.restype = C.c_int
        document[field] = json.loads(artifact._text_from_artifact_call(function))
    document["source_selections"] = captured["source_selections"]
    contribution=require_owned_control_output(document,captured)
    document['definitions']={**document['definitions'],**contribution['families'],
        'output_ownership':contribution['ownership']}
    if 'source_dependencies' in captured or document['policy'].get('memory_regions'):
        dependencies=[]
        for row in captured.get('source_dependencies',[]):
            if row['kind'] in (16,18):
                # Bind a newly produced native definition once. Selected saves
                # retain this contribution; they never refresh its identity.
                from .definition_region_storage import binding
                native=json.loads(row['semantic_inputs_json'])
                row={**row,'semantic_inputs_json':dc.canonical({
                    'schema':('accepted-call-definition-v1' if row['kind']==16 else 'accepted-program-definition-v1'),'binding':binding(document),
                    'native':native,'native_sha256':dc.sha(dc.canonical(native))}).decode()}
            dependencies.append(row)
        document['source_dependencies'] = {
            'schema': 'restore-source-dependencies-v1', 'input': document['input'],
            'backend_sha256': document['backend_sha256'],
            'policy_sha256': dc.sha(dc.canonical({k: v for k, v in document['policy'].items() if k != 'entry_comments'})),
            'rows': dependencies}
        if document['policy'].get('memory_regions'):
            # Disposable native diagnostics over the exact accepted source plan.
            # Not portable authority, runtime evidence or relocation admission.
            document['source_dependencies']['memory_regions'] = artifact.memory_regions_payload()
            document['source_dependencies']['memory_region_source_sha256'] = memory_region_source_identity(document)
    if document.get('source_routine_inputs'):
        from .definition_region_storage import project_contexts
        if raw is None:raise ValueError('accepted context capture requires authenticated original bytes')
        context_work=[]
        document = project_contexts(document, raw,report=context_work)
        captured['accepted_context_regions']=context_work
    document["source_definition_admission_sha256"] = dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    )
    return dc.seal(document)


@contextlib.contextmanager
def source_resource(current,original):
    """Lease existing native source plans, never source-package/text results.

    A changed owner replaces its idle prior resource; historical users retain
    their lease. The native emitter is serialized only per shared DTO.
    """
    import threading
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.tools import definition_checkpoint as dc
    frame=resources.current()
    if frame is None:
        with contextlib.closing(_create_source_artifact(current,original)) as artifact:yield artifact
        return
    current._fresh_export_subject(original)
    # Register/authenticate every consumed source component on each export;
    # shared parsed pages and DTOs never excuse corrupt backing objects.
    ignored=('source_type_inputs','source_routine_boundaries','source_dependencies','accepted_source_dependencies','source_scope_epoch','predicate_reviews/')
    groups={k:v for k,v in current.manifest['groups'].items()
            if not k.startswith(ignored) and k not in ('record_projection_inputs','source_policy_inputs','review_notes','legacy_audit')}
    # The owning backend authenticates its canonical records; virtual group
    # descriptors are emitter inputs, not necessarily object-file locators.
    current.authenticate_objects(definitions_only=True)
    identity=dc.sha(dc.canonical([current.manifest['header'],groups]))
    key=('source-dto',str(current.store.root.absolute()),identity)
    family=('source-dto',str(current.store.root.absolute()),current.manifest['header']['member'])
    python_estimate=sum(r['size'] for g in groups.values() for r in ([g['object']] if g['kind']=='value' else g['chunks'].values()))*4+len(current.raw)
    def measured_charge(artifact):
        import sys
        capacity=artifact.owned_capacity_payload()
        artifact._definition_profile['native_owned_capacity']=capacity
        artifact._definition_profile['python_retention_estimate']=python_estimate
        if capacity.get('available') is not True:
            # Old/unsupported backends still emit correctly but never leave an
            # unmetered idle native program in this bounded pool.
            return sys.maxsize
        owned=capacity.get('owned_requested_bytes')
        if type(owned) is not int or owned <= 0:
            raise ValueError('invalid native source-program capacity')
        return python_estimate+owned
    def build():
        artifact=_create_source_artifact(current,original)
        try:
            charge=measured_charge(artifact)
        except BaseException:
            artifact.close()
            raise
        artifact._definition_pooled=True
        artifact._definition_current=None
        return (artifact,threading.RLock()),charge,lambda pair:pair[0].close()
    with resources.POOL.lease(key,build,family=family) as (artifact,lock):
        with lock:
            previous=artifact._definition_current
            artifact._definition_current=current
            artifact.definition_revision=current.revision
            try:
                yield artifact
            finally:
                try:
                    try:
                        charge=measured_charge(artifact)
                    except BaseException:
                        import sys
                        resources.POOL.reweight(key,sys.maxsize)
                        raise
                    resources.POOL.reweight(key,charge)
                finally:
                    # Idle native plans must not retain a project/input lease.
                    # Nested readers restore their still-active outer subject.
                    artifact._definition_current=previous


def open_source_artifact(document,original):
    # Compatibility entry for owned, non-shared callers; ordinary exporters
    # use source_resource so close() cannot invalidate another active reader.
    return _create_source_artifact(document,original)


def _create_source_artifact(document, original):
    """Review-only source emitter over explicit definitions, no analysis artifact."""
    import tempfile
    import time
    from pathlib import Path

    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_components import CurrentDefinitions

    started = time.perf_counter()
    current = document if isinstance(document, CurrentDefinitions) else None
    if current is not None:
        document, authenticated = current._source_snapshot(original)
    else:
        authenticated = dc.validate(document, original)
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
    authenticated_at = time.perf_counter()
    expected = document.get("source_definition_admission_sha256")
    definitions = {
        k: document[k]
        for k in ("source_globals", "source_selections", "source_presentation")
    }
    if current is None and expected != dc.sha(dc.canonical(definitions)):
        raise ValueError(
            "source definitions changed; admission or bounded invalidation required"
        )
    if current is None:
        from .source_identifier_records import validate_document as validate_identifiers
        validate_identifiers(document, authenticated)
    dll = dc.cb._platform_file_dll(dc.ROOT)
    program, keep = prepare_program(dll, document)
    arrays = {
        name: dc._array(cls, document["definitions"][name])
        for name, cls in (
            ("facts", dc.Fact),
            ("label_requests", dc.Label),
            ("relative_dispatches", dc.Dispatch),
        )
    }
    facts = dc.Facts(
        facts=arrays["facts"],
        fact_count=len(arrays["facts"]),
        label_requests=arrays["label_requests"],
        label_request_count=len(arrays["label_requests"]),
        relative_dispatches=arrays["relative_dispatches"],
        relative_dispatch_count=len(arrays["relative_dispatches"]),
    )
    io = dc.IO(facts=C.pointer(facts), data_only=int(document["context"]["entry_address"] is None))
    function = dll.platform_file_source_definitions_raw_path_create_v2
    function.argtypes = [
        C.c_char_p,
        C.c_char_p,
        U32,
        U32,
        U32,
        C.c_char_p,
        C.POINTER(C.c_void_p),
        C.POINTER(C.c_void_p),
        C.POINTER(dc.IO),
        C.POINTER(Program),
    ]
    function.restype = C.c_int
    prepared_at = time.perf_counter()
    handle, error = C.c_void_p(), C.c_void_p()
    with tempfile.TemporaryDirectory(prefix="source-definitions-") as tmp:
        source = Path(tmp) / "original.bin"
        metadata = Path(tmp) / "metadata.json"
        source.write_bytes(authenticated)
        metadata.write_bytes(dc.native_policy_bytes(document["policy"],document["member"]))
        context = document["context"]
        status = function(
            context["platform"].encode(),
            str(source).encode(),
            context["entry_address"] if context["entry_address"] is not None else 0,
            1,
            context["load_address"],
            str(metadata).encode(),
            C.byref(handle),
            C.byref(error),
            C.byref(io),
            C.byref(program),
        )
    emitted_at = time.perf_counter()
    message = ""
    if error.value:
        message = C.string_at(error).decode()
        dll.platform_file_free_text(error)
    if status or not handle.value:
        raise ValueError("source-definition emitter refused: " + message)

    expected_input = dict(document["input"])
    expected_backend = document["backend_sha256"]
    pinned_revision = document["revision"]
    original_path = Path(original)

    class SourceArtifact(dc.cb.CListingArtifact):
        def _require_read_lease(self):
            if getattr(self,'_definition_pooled',False) and self._definition_current is None:
                raise ValueError('source resource read lease is not active')

        def close(self):
            super().close()
            self._definition_current=None

        def _fresh_export_inputs(self):
            self._require_read_lease()
            if self._definition_current is not None:
                self._definition_current._fresh_export_subject(original_path)
                self._definition_current.authenticate_objects(definitions_only=True)
            current_bytes = original_path.read_bytes()
            if {
                "size": len(current_bytes),
                "sha256": dc.sha(current_bytes),
            } != expected_input:
                raise ValueError("original input changed after source open")
            if dc.cb.native_backend_identity(dc.ROOT)["sha256"] != expected_backend:
                raise ValueError("source emitter backend changed after source open")

        def inline_source_text_with_profile(self):
            self._require_read_lease()
            text, profile = super().inline_source_text_with_profile()
            self._definition_profile["native_stages"] = profile.get("source_definition_timing")
            self._definition_profile["native_allocation"] = profile.get("allocation")
            return text, profile

        def source_package_payload(self, *args, **kwargs):
            self._fresh_export_inputs()
            result = super().source_package_payload(*args, **kwargs)
            self._fresh_export_inputs()
            return result

        def analysis_payload(self):
            raise ValueError("source-only artifact has no full analysis diagnostics")

    artifact = SourceArtifact(dll, handle)
    artifact._definition_current=current
    artifact.definition_revision = pinned_revision
    try:
        if current is not None:
            current._fresh_export_subject(original)
            current.authenticate_objects(definitions_only=True)
        else:
            dc.validate(document, original)
    except Exception:
        artifact.close()
        raise
    artifact._definition_profile = {
        "authentication_seconds": authenticated_at - started,
        "dto_hydration_seconds": prepared_at - authenticated_at,
        "source_emission_seconds": emitted_at - prepared_at,
        "post_freshness_seconds": time.perf_counter() - emitted_at,
        "total_seconds": time.perf_counter() - started,
        "semantic_analysis_runs": 0,
        "control_discovery_runs": 0,
        "full_analysis_json_available": False,
    }
    # Keep no borrowed buffers beyond the call. The returned ordinary package
    # artifact owns rendered rows; it is not an analysis query/edit catalog.
    del keep
    return artifact


def main():
    """Explicit review entry point. It never changes the Restore default."""
    import argparse
    import json
    import time
    from pathlib import Path

    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_revisions import RevisionStore

    started = time.perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation", choices=("export", "inspect", "project-record", "record-scope")
    )
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--revision-store", type=Path)
    parser.add_argument("--revision")
    parser.add_argument(
        "--component-state",
        action="store_true",
        help="review-only flat component revision store",
    )
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--offset", type=lambda v: int(v, 0))
    parser.add_argument("--owner-start", type=lambda v: int(v, 0))
    parser.add_argument("--owner-end", type=lambda v: int(v, 0))
    parser.add_argument("--struct-name")
    parser.add_argument("--array-count", type=int)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.operation in ("project-record", "record-scope"):
        if (
            not args.component_state
            or args.revision_store is None
            or args.revision is None
            or any(
                value is None
                for value in (
                    args.owner_start,
                    args.owner_end,
                    args.struct_name,
                )
            )
        ):
            parser.error(
                "project-record requires component-state, explicit revision-store/revision, owner-start/end, struct-name and array-count"
            )
        if args.operation == "project-record" and args.array_count is None:
            parser.error("project-record requires array-count")
        current = RevisionStore(args.revision_store).open_current(
            args.original, revision=args.revision
        )
        opened = time.perf_counter()
        projection = (
            current.record_dependency_scope(
                start=args.owner_start, end=args.owner_end, struct_name=args.struct_name
            )
            if args.operation == "record-scope"
            else current.record_array_projection(
                section=0,
                start=args.owner_start,
                end=args.owner_end,
                struct_name=args.struct_name,
                array_count=args.array_count,
            )
        )
        receipt = {
            "operation": args.operation,
            "revision": current.revision,
            "scope": "immutable_dependency_obligations"
            if args.operation == "record-scope"
            else "immutable_record_projection_only",
            "authoring_status": projection["authoring_status"],
            "semantic_analysis_runs": 1 if args.operation == "record-scope" else 0,
            "full_analysis_runs": 0,
            "typed_flow_visits": projection.get("solve_visits", 0),
            "latest_head_claimed": False,
            "disk_verified": False,
            "open_seconds": opened - started,
            "query_seconds": time.perf_counter() - opened,
            "cli_entry_wall_seconds": time.perf_counter() - started,
        }
        (
            args.output
            / (
                "dependency-scope.json"
                if args.operation == "record-scope"
                else "projection.json"
            )
        ).write_bytes(dc.canonical(projection))
    elif args.operation == "inspect":
        if args.revision_store is None or args.revision is None or args.offset is None:
            parser.error(
                "inspect requires explicit revision-store, revision and offset"
            )
        store = RevisionStore(args.revision_store)
        view = (
            store.open_current(args.original, revision=args.revision).view()
            if args.component_state
            else store.open_view(args.original, revision=args.revision)
        )
        opened = time.perf_counter()
        query = view.query(args.offset, expected_revision=args.revision, rendered=True)
        warm = view.query(args.offset, expected_revision=args.revision, rendered=True)
        receipt = {
            "operation": "inspect",
            "revision": view.revision,
            "scope": "immutable_revision_rendered_lookup",
            "view_profile": getattr(view, "profile", {"lazy_components": True}),
            "open_seconds": opened - started,
            "first_query_seconds": query["query_seconds"],
            "warm_query_seconds": warm["query_seconds"],
            "native_artifact_constructions": 0,
            "semantic_analysis_runs": 0,
            "render_rows_built": query["render_rows_built"] + warm["render_rows_built"],
            "latest_head_claimed": False,
            "decoder_sha256": view.decoder_identity,
            "cli_entry_wall_seconds": time.perf_counter() - started,
            "disk_verified": False,
        }
        (args.output / "query.json").write_bytes(dc.canonical(query))
    else:
        if args.component_state and (
            args.revision_store is None or args.revision is None
        ):
            parser.error(
                "component export requires explicit revision-store and revision"
            )
        if not args.component_state and args.checkpoint is None:
            parser.error("export requires checkpoint")
        loaded_at = time.perf_counter()
        current = None
        if args.component_state:
            current = RevisionStore(args.revision_store).open_current(
                args.original, revision=args.revision
            )
            document = current
        else:
            checkpoint_bytes = args.checkpoint.read_bytes()
            document = json.loads(checkpoint_bytes)
            if args.revision is not None and document["revision"] != args.revision:
                raise ValueError("export revision mismatch")
        parsed_at = time.perf_counter()
        artifact = open_source_artifact(document, args.original)
        try:
            emitting_finished = time.perf_counter()
            package = artifact.source_package_payload()
            packaging_finished = time.perf_counter()
            if current is not None:
                current.authenticate_objects(definitions_only=True)
                reopened = current.store.open_current(
                    args.original, revision=args.revision
                )
                if reopened.manifest != current.manifest:
                    raise ValueError("component manifest changed during export")
            elif args.checkpoint.read_bytes() != checkpoint_bytes:
                raise ValueError("mutable checkpoint changed during export")
            (args.output / "package.json").write_bytes(dc.canonical(package))
            receipt = {
                "operation": "export",
                "component_revision": current.revision if current is not None else None,
                "revision": current.revision
                if current is not None
                else document["revision"],
                "scope": "accepted_source_definitions",
                "checkpoint_load_seconds": parsed_at - loaded_at,
                "profile": artifact._definition_profile,
                "packaging_seconds": packaging_finished - emitting_finished,
                "cli_entry_wall_seconds": time.perf_counter() - started,
                "full_analysis_json": "unavailable; independent analysis required",
                "disk_verified": False,
                "package_json_sha256": dc.sha(
                    (args.output / "package.json").read_bytes()
                ),
            }
        finally:
            artifact.close()
    (args.output / "receipt.json").write_bytes(dc.canonical(receipt))
    print(json.dumps(receipt, sort_keys=True), flush=True)


def require_control_output_header(own,size,counts=None):
    expected={'schema','producer','complete','region','facts','label_requests'}
    if (not isinstance(own,dict) or set(own)!=expected or
        own.get('schema')!='accepted-control-output-v1' or own.get('producer')!='native-control-region-v1' or
        own.get('complete') is not True or own.get('region')!={'section':0,'start':0,'end':size} or
        any(type(own.get(k)) is not int or own[k]<0 for k in ('facts','label_requests')) or
        any(type(own.get('region',{}).get(k)) is not int for k in ('section','start','end')) or
        (counts is not None and (own['facts'],own['label_requests'])!=counts)):
        raise ValueError('missing or incomplete native control output ownership; explicit source admission required')
    return own


def require_control_output_ownership(document):
    """Complete native region contribution; occurrence ordinals are not a set."""
    return require_control_output_header(document['definitions'].get('output_ownership'),document['input']['size'],
        (len(document['definitions']['facts']),len(document['definitions']['label_requests'])))


def source_body_semantics(rows):
    return [{k:v for k,v in row.items() if k!='identifier_contribution'} for row in rows if row['kind']!='instruction']


def nominal_use_ownership(document,dll,program,keep,*,captured=None):
    """Actual native declaration consumers; no spelling or source-text scan."""
    if captured is None:captured=AcceptedProgramInput({k:document[k] for k in ('member','input','context','backend_sha256')},program.globals,program.instructions,program.instruction_count,keep).capture(dll)
    types=document['policy'].get('custom_structs',[]);declarations=captured['globals']['declarations'];owners={};uses={t['name']:[] for t in types}
    for index,symbol in enumerate(captured['symbols']):
        if symbol['origin']!=2:continue
        row=declarations[symbol['declaration_ordinal']];slot=row.get('nominal_type_plus_one',0)
        if slot:
            if slot>len(types):raise ValueError('native declaration type owner unavailable')
            owners[index]=(types[slot-1]['name'],symbol['declaration_ordinal'])
    for use in captured['uses']:
        owned=owners.get(use['symbol'])
        if owned is None or use['kind']==2 and use['row']==owned[1]:continue
        rows=(captured['instructions'] if use['kind']==4 else captured['globals'].get({1:'expressions',2:'declarations',3:'labels'}.get(use['kind'],''),[]))
        if use['row']>=len(rows):raise ValueError('native declaration consumer row unavailable')
        uses[owned[0]].append({'kind':use['kind'],'row':use['row'],'source_offset':rows[use['row']].get('source_offset',0)})
    return uses


def nominal_frontier_coverage(document,*,binding_input=None):
    """Full producer class proof using the emitter's existing typed contract.

    No text scanner and no ordinary-save traversal. Unknown authored symbol
    consumers remain unknown. The transient program/keep arrays die here; only
    this compact, owner-bound class contribution reaches the primary authority.
    """
    from . import definition_checkpoint as dc,source_symbol_program as symbols
    record={'schema':'accepted-native-nominal-coverage-v1','owner':'self',
            'binding':{k:document[k] for k in ('member','input','context','backend_sha256')},'state':'unknown'}
    work={'programs_marshaled':0,'numeric_body_checks':0,'instructions_marshaled':0,'bodies_checked':0}
    allowed={'target_type','custom_structs','entry_register_seeds','seeded_code_labels',
        'seeded_code_entrypoints','entry_comments','execution_views','function_summaries',
        'seeded_entities','data_block_layouts','absolute_storage_slots'}
    try:
        if any(value for key,value in document['policy'].items() if key not in allowed):
            raise ValueError('unqualified authored source/policy consumer')
        # Untyped absolute cells own an address/equate, not a nominal subject.
        # The native capture below still checks their actual source imports and
        # all emitted declaration uses. Typed cells require their storage
        # participant closure; absence of a type is not an unknown pointee.
        if any(r.get('pointer_struct') or r.get('semantic_type') or r.get('authored_references')
               for r in document['policy'].get('absolute_storage_slots',[])):
            raise ValueError('unqualified nominal absolute-storage consumer')
        if any(r['kind']!=1 for r in document['source_globals']['expressions']):
            raise ValueError('unqualified non-nominal expression consumer')
        if document['source_globals'].get('runtime_aliases'):
            raise ValueError('unqualified runtime alias consumer')
        dll=dc.cb._platform_file_dll(dc.ROOT)
        if binding_input is None:program,keep=prepare_program(dll,document)
        else:_,program,keep=binding_input
        work['programs_marshaled']=1
        work['instructions_marshaled']=sum(u['kind']=='instruction' for u in document['source_selections'])
        work['bodies_checked']=len(document['source_selections'])-work['instructions_marshaled']
        work['numeric_body_checks']=sum(u['kind']=='bytes' for u in document['source_selections'])
        symbols.require_numeric_bodies(dll,program,document)
        if binding_input is None:
            symbols.require_source_bodies(document,numeric_bodies_proved=True)
        else:
            # The primary producer already returns typed bodies and their
            # imports. Consume that SAME contribution instead of applying the
            # retired instruction/word-only interchange grammar to it.
            from .definition_binding_program import body_binding_uses
            captured=binding_input[0]
            if source_body_semantics(captured.get('body_units',[]))!=source_body_semantics(document['source_selections']):
                raise ValueError('nominal body output differs from accepted source')
            _,unknown=body_binding_uses(captured)
            if unknown:raise ValueError('nominal body import ownership is unknown')
        uses=nominal_use_ownership(document,dll,program,keep,captured=binding_input[0] if binding_input else None)
        work['nominal_uses']=uses
        record['state']='complete'
    except ValueError as error:record['reason']=str(error)
    return record,work


def require_owned_source_contribution(document,owned,generation):
    """Complete native owned payload admits reads, not a nominal edit proof."""
    require_owned_body_output(document,{'owned_body_output':owned})
    require_control_output_ownership(document)
    OwnedOutputReplacement._coverage(document['source_selections'],document['input']['size'])
    if generation.get('body_scope')!=owned['scope'] or source_body_semantics(generation.get('body_units',[]))!=source_body_semantics(owned['units']):
        raise ValueError('native typed body contribution differs from accepted output')
    # Native global/instruction import closure was checked by the same capture;
    # independently classified body imports may remain unknown for mutations.
    from .definition_binding_program import body_binding_uses
    body_binding_uses(generation)
    return {'schema':'accepted-native-source-contribution-v1','body_scope':owned['scope']}


def body_output_binding(document):
    from . import definition_checkpoint as dc
    return {**{k:document[k] for k in ('member','input','context','backend_sha256')},
            'policy_sha256':dc.sha(dc.canonical({k:v for k,v in document['policy'].items() if k!='entry_comments'}))}


def require_owned_control_output(document,captured):
    """Actual producer-owned control arrays, not a count-only input claim."""
    own=captured.get('owned_control_output')
    names=('facts','spans','labels','label_requests','relative_dispatches')
    if (not isinstance(own,dict) or own.get('binding')!=body_output_binding(document) or
            set(own.get('families',{}))!=set(names) or
            any(captured.get(name)!=own['families'][name] for name in names) or
            captured.get('output_ownership')!=own.get('ownership')):
        raise ValueError('native control capture ownership/contribution differs or is missing')
    require_control_output_header(own['ownership'],document['input']['size'],
        (len(own['families']['facts']),len(own['families']['label_requests'])))
    return own


def require_owned_body_output(document,captured):
    """Bind full output to the actual immutable native generation, not coverage alone."""
    body=captured.get('owned_body_output')
    expected={'schema':'accepted-source-bodies-v1','complete':True,'section':0,'start':0,'end':document['input']['size']}
    if body is None or body['scope']!=expected or body.get('binding')!=body_output_binding(document):
        raise ValueError('complete native body output ownership is missing')
    if source_body_semantics(document['source_selections'])!=source_body_semantics(body['units']):
        raise ValueError('owned native body payload differs from proposed output')
    return body


class OwnedOutputReplacement:
    """One capture/replacement contract, not a writer or another source store.

    Full control owns a complete owner region; regional typed output preserves
    that imported contribution and replaces complete source sites + one storage
    contribution. A root set is never used to guess an emitted value's owner.
    """
    @classmethod
    def full(cls,current,before,after,captured):
        require_accepted_owner(current)
        for key in ('member','input','context','backend_sha256'):
            if before[key]!=after[key] or before[key]!=current.manifest['header'][key]:
                raise ValueError('owned output canonical owner/input/engine binding differs')
        require_control_output_ownership(before)
        bodies=require_owned_body_output(after,captured)
        own=require_control_output_ownership(after)
        if own!=captured.get('output_ownership'):
            raise ValueError('owned output missing native capture contribution')
        for family in ('facts','label_requests','spans','labels','relative_dispatches'):
            if after['definitions'][family]!=captured.get(family):
                raise ValueError('owned native output occurrence sequence differs')
        import copy
        value=cls();value.binding=copy.deepcopy({k:after[k] for k in ('member','input','context','backend_sha256')})
        value.previous=tuple((u['source_offset'],u['source_offset']+u['source_size'],u['kind']) for u in before['source_selections'])
        value.after=after;value.raw_bodies=[]
        value._coverage(after['source_selections'],after['input']['size'])
        value.report={'schema':'accepted-output-replacement-v1','scope':'complete-owner',
            'control_region':own['region'],'control_families':['facts','label_requests','spans','labels','relative_dispatches'],'fact_occurrences':own['facts'],'request_occurrences':own['label_requests'],
            'source_sites':len(after['source_selections']),'body_cells':len(bodies['units']),'body_scope':dict(bodies['scope']),'boundary_inputs':'complete native policy; unknown external/memory effects remain conservative',
            'entry_type_imports':len(after['policy'].get('entry_register_seeds',[])),
            'replaced_body_ranges':value.raw_bodies,'native_capture_work':captured.get('canonical_program',{}).get('work')}
        return value

    @staticmethod
    def _coverage(units,size):
        cursor=0
        for unit in sorted(units,key=lambda u:u['source_offset']):
            if unit['section_index']!=0 or unit['source_offset']!=cursor or unit['source_size']<=0:
                raise ValueError('owned source replacement has gap/overlap or foreign section')
            cursor+=unit['source_size']
        if cursor!=size:raise ValueError('owned source replacement is incomplete')

    def permits_numeric_body(self,document,unit):
        if document is not self.after or unit['kind']!='bytes' or unit.get('selected_owner') or unit.get('fragment_context_owner') or unit.get('relocation'):
            return False
        for key,value in self.binding.items():
            if document[key]!=value:raise ValueError('owned body binding changed')
        # Exactly replace previously admitted code or an already admitted numeric
        # body. Unclassified original tails and other data producers do not gain
        # admission just because the native output is printable as bytes.
        lo=unit['source_offset'];hi=lo+unit['source_size'];cursor=lo
        for start,end,kind in sorted(self.previous):
            if end<=cursor:continue
            if start>cursor or kind not in ('instruction','bytes'):break
            cursor=min(hi,end)
            if cursor==hi:
                self.raw_bodies.append({'section':0,'start':lo,'end':hi,'class':'native-numeric-retired-code'})
                return True
        return False

    @classmethod
    def region(cls,current,result):
        require_accepted_owner(current)
        name='definitions/output_ownership'
        if name not in current.manifest['groups']:
            raise ValueError('regional output lacks admitted control ownership')
        own=current._borrow_value(name)
        require_control_output_header(own,len(current.raw))
        if result.native['storage'].get('complete') is not True and not result.retained_opaque:
            raise ValueError('regional storage contribution is incomplete')
        if [u['source_offset'] for u in result.selected]!=[u['source_offset'] for u in result.native['instructions']]:
            raise ValueError('regional source output is incomplete')
        sites={u['source_offset'] for u in result.selected}
        if any(u['kind']!='instruction' for u in result.selected):
            raise ValueError('regional typed producer cannot replace control/body kinds')
        for program in result.native.get('canonical_programs',[]):
            participants=result.region.get('participant_set',{}).get('regions')
            if participants:
                expected=[{**p,'identity':f"region:{p['start']:08x}"} for p in participants]
                if result.native.get('participant_regions')!=expected:raise ValueError('native participant ownership differs')
                cursor=0
                for p in participants:
                    offset=p['start']
                    while cursor<len(result.selected) and result.selected[cursor]['source_offset']==offset:
                        offset+=result.selected[cursor]['source_size'];cursor+=1
                        if offset==p['end']:break
                    if offset!=p['end']:raise ValueError('participant source contribution is incomplete')
                if cursor!=len(result.selected):raise ValueError('unowned participant source')
            expected_body_scope={'schema':'accepted-source-bodies-v1','complete':not bool(participants),'section':0,
                'start':result.region['start'],'end':result.region['end']}
            if program.get('body_scope')!=expected_body_scope or program.get('body_units')!=[]:
                raise ValueError('regional instruction output has unknown or changed body contribution')
            if any(r.get('source_section_index',0)!=0 or r.get('source_offset',0) not in sites for r in program['globals']['expressions']):
                raise ValueError('regional expression escapes owned source sites')
        for rows in (result.before_imports,result.after_imports):
            if any(r['state'] not in ('absent','known','unknown','conflicting') for r in rows):
                raise ValueError('regional typed boundary import state is missing')
        from .definition_region_storage import token
        return {'schema':'accepted-output-replacement-v1','scope':'certified-region',
            'region':{k:result.region[k] for k in ('start','end')},
            'control':'preserved authenticated owner contribution; no CFG/fact/request replacement',
            'control_dependencies':{key:{'root':token(current.manifest['groups'][key]),'order':current.manifest['groups'][key].get('order')}
                for key in (name,'definitions/facts','definitions/label_requests','definitions/spans','definitions/labels','definitions/relative_dispatches')},
            'source_sites':len(result.selected),'storage_contributions':1,
            'unmodeled_entry_state':{'memory':'unknown','stack':'unknown','platform':'unknown'},
            'before_type_imports':result.before_imports,'after_type_imports':result.after_imports}


def dependency_rows_at(current,section,offset):
    """One authenticated source-site contribution across checked old/new codecs.

    A missing row is returned as absence, never a known empty effect. Ordered
    legacy occurrences are all included; no global order or family is loaded.
    """
    from . import definition_owned_program as primary
    key=primary.key(section,offset)
    if primary.PROOFS in current.manifest['groups']:
        group=current.manifest['groups'][primary.PROOFS]
        descriptor=group['chunks'].get(key)
        return [] if descriptor is None else primary.observations(current,descriptor)
    group=current.manifest['groups'].get('source_dependency_rows')
    if (group is None or group.get('path')!=['source_dependencies','rows'] or
            not hasattr(group.get('chunks'),'prefix_items')):
        raise ValueError('source-site dependencies require indexed admission')
    if group.get('schema')==primary.SCHEMA:
        descriptor=group['chunks'].get(key)
        return [] if descriptor is None else primary.observations(current,descriptor,name='source_dependency_rows',group=group)
    rows=[]
    for name,descriptor in group['chunks'].prefix_items(key+':'):
        values=current._chunk('source_dependency_rows',descriptor)
        if (name.rsplit(':',1)[0]!=key or descriptor.get('bucket')!=key or
                len(values)!=descriptor['count'] or any(
                    r.get('section',0)!=section or r['consumer']!=offset for r in values)):
            raise ValueError('source-site dependency occurrence differs')
        rows.extend(values)
    return rows


if __name__ == "__main__":
    main()

class AcceptedProgramPreparation:
    """Operation-owned immutable code/control input and resettable native scratch.

    Policies, imports, and before/after meanings are never cached here. Rebase
    must authenticate its read set first; the exact numeric subject/control
    signature is checked again before borrowing this preparation.
    """
    @staticmethod
    def subject(before,selected,lo,hi):
        from .definition_resources import freeze
        return freeze([before['member'],before['input'],before['backend_sha256'],before['context'],lo,hi,
            [[u['section_index'],u['source_offset'],u['source_size'],u['instruction_definition'].get('target_cpu',0)] for u in selected],
            before['definitions']['facts'],before['definitions']['label_requests']])
    def __init__(self,dll,raw,before,selected,lo,hi,defs,io,keep,coverage=None):
        from . import definition_resources as resources
        self.frame=resources.current();self.dll=dll;self.raw=raw;self.keep=(defs,io,keep)
        self.signature=self.subject(before,selected,lo,hi);self.coverage=coverage;self.handle=C.c_void_p()
        try:create=dll.platform_file_accepted_region_input_create_v1
        except AttributeError as error:raise ValueError('native prepared input requires matching-engine re-admission') from error
        create.argtypes=[C.c_void_p,U32,U32,C.POINTER(Instruction),SIZE,C.POINTER(type(io)),U32,U32];create.restype=C.c_void_p
        self.handle=C.c_void_p(create(C.c_char_p(raw),len(raw),before['context']['load_address'],defs,len(defs),C.byref(io),lo,hi))
        if not self.handle.value:raise ValueError('accepted code/control preparation refused')
        try:
            if coverage is not None:
                configure=dll.platform_file_accepted_region_input_coverage_v1
                configure.argtypes=[C.c_void_p,U32];configure.restype=C.c_int
                if coverage[0]!=0 or configure(self.handle,coverage[1]):
                    raise ValueError('accepted physical native coverage refused')
        except Exception:
            self.close();raise
        self.frame.policy_inputs.append(self)
    _coverage_unspecified=object()
    def require(self,before,selected,lo,hi,coverage=_coverage_unspecified):
        from . import definition_resources as resources
        if not self.handle.value or resources.current() is not self.frame or (coverage is not self._coverage_unspecified and self.coverage!=coverage) or self.signature!=self.subject(before,selected,lo,hi):
            raise ValueError('accepted prepared input subject/control/lifetime changed')
    def close(self):
        if self.handle.value:
            destroy=self.dll.platform_file_accepted_region_input_destroy_v1
            destroy.argtypes=[C.c_void_p];destroy.restype=None;destroy(self.handle);self.handle=C.c_void_p()
        self.keep=None;self.raw=None


def reconcile_owned_binding(before, candidate, raw, dll, *, accepted_inputs=None):
    """One owned caller/data generation, using ordinary call-entry transfer.

    This currently consumes the wider preparer's authenticated projection. It
    does not claim bounded metadata preparation or sparse source-map capacity.
    Only complete read-only closure is eligible; other cases keep wider work.
    """
    require_body_abi(dll)
    import json,tempfile,time
    from pathlib import Path
    from . import definition_checkpoint as dc,definition_call_boundaries as calls
    from . import definition_routine_inputs as routines,source_symbol_program as symbols
    from .definition_type_scopes import WiderAnalysisRequired,native_allocation_snapshot
    from .definition_region_storage import binding
    from amiga_reversing.disasm import restoration_owner_composition as composition
    from amiga_reversing.disasm import restoration_owner_definitions as owners
    from .definition_resources import read
    read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')
    if not hasattr(dll,'platform_file_accepted_region_program_v1'):
        raise WiderAnalysisRequired('native owned program producer requires matching-engine re-admission')
    if symbols.present(before):raise WiderAnalysisRequired('owned binding requires canonical source import integration')
    if binding(before)!=binding(candidate) or dc.cb._require_loaded_native_identity(dll)['sha256']!=before['backend_sha256']:
        raise ValueError('owned binding canonical owner or engine changed')
    if before['context']['platform']!='amiga-raw' or before['context'].get('code_start_offset',0)!=0:
        raise WiderAnalysisRequired('owned binding requires one canonical raw address domain')
    if before['context'].get('entry_address') is None:
        raise WiderAnalysisRequired('data-only owner has no admitted caller region')
    if any(before['policy'].get(k) for k in ('entry_register_seeds','function_summaries','absolute_storage_slots',
            'memory_regions','rsset_layout_regions','rsset_use_site_bindings','runtime_observation_views','runtime_data_ranges',
            'manual_runtime_address_refs','manual_data_references')):
        raise WiderAnalysisRequired('owned binding has unadmitted entry, alias or shared-storage inputs')
    if type(raw) is not bytes or len(raw)!=before['input']['size'] or dc.sha(raw)!=before['input']['sha256']:
        raise ValueError('owned binding original changed')
    if before.get('source_routine_inputs') or before.get('source_record_views') or before.get('source_expression_ownership'):
        raise WiderAnalysisRequired('owned binding has independent context producers')
    allowed=set(owners.FAMILIES)|{'data_block_layouts','entry_comments'}
    if any(before['policy'].get(k)!=candidate['policy'].get(k)
            for k in before['policy'].keys()|candidate['policy'].keys() if k not in allowed):
        raise WiderAnalysisRequired('owned binding changes an unowned policy dependency')
    if accepted_inputs is None:
        owners.validate(before);owners.validate(candidate)
    else:accepted_inputs.require(before,candidate)
    if owners.GROUP not in before or owners.GROUP not in candidate or (
            {k:v for k,v in before[owners.GROUP].items() if k!='projected_sha256'}!=
            {k:v for k,v in candidate[owners.GROUP].items() if k!='projected_sha256'}):
        raise WiderAnalysisRequired('owned binding changes independent data assertions')
    # The same closed read-only proof used by composition covers outside
    # consumers too. Unknown memory, escape and overlapping producer claims
    # must widen, even if the selected instruction list looks complete.
    try:
        if accepted_inputs is None:composition._witness(before)
        else:composition._witness_rows(before,before['source_dependencies'])
    except ValueError as refusal:raise WiderAnalysisRequired(str(refusal)) from refusal
    old={r['layout_id']:r for r in before['policy'].get('data_block_layouts',[])}
    new={r['layout_id']:r for r in candidate['policy'].get('data_block_layouts',[])}
    if old.keys()!=new.keys():raise WiderAnalysisRequired('owned binding changes owner geometry')
    changed=[k for k in old if old[k]!=new[k]]
    if not changed:raise WiderAnalysisRequired('no owned binding delta')
    for k in changed:
        if {a:b for a,b in old[k].items() if a!='elements'}!={a:b for a,b in new[k].items() if a!='elements'}:
            raise WiderAnalysisRequired('owned binding changes placement or namespace')
        for owner in (old[k],new[k]):
            if any(e.get('reference_interpretation') or e.get('representation') or
                    e.get('type_binding') and e['type_binding'].get('binding_kind')!='custom_struct'
                    for e in owner['elements']):
                raise WiderAnalysisRequired('owned data has non-nominal value or alias interpretation')
    entry=before['context']['entry_address']-before['context']['load_address']
    claims=[r for r in before['source_dependencies']['rows'] if r['kind']==18 and r['section']==0 and r['consumer']==entry]
    if len(claims)!=1:raise WiderAnalysisRequired('complete accepted program input absent')
    wrapper=json.loads(claims[0]['semantic_inputs_json']);native=wrapper.get('native',{})
    if (wrapper.get('schema')!='accepted-program-definition-v1' or wrapper.get('binding')!=binding(before) or
            wrapper.get('native_sha256')!=dc.sha(dc.canonical(native))):raise ValueError('stale accepted program input')
    if native.get('schema')!='native-accepted-program-v1' or native.get('complete') is not True or native.get('entry')!=entry:
        raise WiderAnalysisRequired('accepted caller/reader closure is unknown')
    by_site={u['source_offset']:u for u in before['source_selections'] if u['section_index']==0}
    selected=[]
    for r in native['code']:
        u=by_site.get(r['offset'])
        if (r['section']!=0 or u is None or u['kind']!='instruction' or u['source_size']!=r['size'] or
                u['instruction_definition'].get('target_cpu',0)!=r['target_cpu']):raise ValueError('accepted program code input changed')
        selected.append(u)
    if not selected or selected!=sorted(selected,key=lambda u:u['source_offset']):raise ValueError('accepted program source order changed')
    lo=min([u['source_offset'] for u in selected]+[old[k]['source_start'] for k in changed])
    hi=max([u['source_offset']+u['source_size'] for u in selected]+[old[k]['source_end'] for k in changed])
    previous=[u for u in before['source_selections'] if lo<=u['source_offset']<hi]
    OwnedOutputReplacement._coverage([dict(u,source_offset=u['source_offset']-lo) for u in previous],hi-lo)
    if any(u['kind']=='instruction' and u not in selected for u in previous):raise WiderAnalysisRequired('owned source range crosses another code producer')
    if any(u['kind'] not in ('instruction','bytes','structured_data') or u.get('fragment_context_owner') or u.get('relocation') for u in previous):
        raise WiderAnalysisRequired('owned source has unclassified body producer')
    # A scalar binding may affect other roots through an affine data read.
    # Keep their full native reconciliation until their boundary is admitted.
    sites={u['source_offset'] for u in selected}
    for r in before['source_dependencies']['rows']:
        if r['kind']==10 and r['consumer'] not in sites and any(r['target_section']==old[k]['hunk'] and
                (old[k]['source_start']<=r['target']<old[k]['source_end'] or
                 r['target']+r['displacement']<old[k]['source_end'] and
                 old[k]['source_start']<r['target']+r['displacement']+max(1,r['width'])) for k in changed):
            raise WiderAnalysisRequired('outside reader requires region contribution admission')
    for r in before['source_globals']['expressions']:
        if r.get('source_offset',0) not in sites and r.get('has_target') and any(
                r.get('target_section_index',0)==old[k]['hunk'] and
                old[k]['source_start']<=r.get('target_offset',0)<old[k]['source_end'] for k in changed):
            raise WiderAnalysisRequired('outside source consumer requires complete owned output')
    uses=calls.accepted_call_uses(before,selected)
    before_policy,imports=calls.accepted_region_policy(before,selected,before['policy'],uses=uses)
    preimage=accepted_inputs.preimage.require(before) if accepted_inputs is not None and getattr(accepted_inputs,'primary',False) else None
    after_policy=candidate['policy'];contracts={}
    for imported in imports:
        for at,contract in imported.contracts.items():
            if at in contracts and contract!=contracts[at]:raise ValueError('ambiguous accepted call input')
            contracts[at]=contract
    if any(r.get('entry_offset') in contracts for r in after_policy.get('function_summaries',[])):
        raise WiderAnalysisRequired('authored and inferred call effects overlap')
    after_policy={**after_policy,'function_summaries':[*after_policy.get('function_summaries',[]),*contracts.values()]}
    coverage=getattr(accepted_inputs,'native_coverage',None)
    preparation=getattr(accepted_inputs,'native_preparation',None) if accepted_inputs is not None else None
    if preparation is not None:
        preparation.require(before,selected,lo,hi,coverage)
        defs,io,(arrays,facts)=preparation.keep
        constructed_control_bytes=0
    else:
        defs=(Instruction*len(selected))(*(instruction(u['instruction_definition']) for u in selected))
        arrays={k:dc._array(t,before['definitions'][k]) for k,t in [('facts',dc.Fact),('spans',dc.Span),('label_requests',dc.Label),('labels',dc.Label)]}
        facts=dc.Facts(facts=arrays['facts'],fact_count=len(arrays['facts']),label_requests=arrays['label_requests'],label_request_count=len(arrays['label_requests']))
        io=dc.IO(facts=C.pointer(facts),spans=arrays['spans'],span_count=len(arrays['spans']),labels=arrays['labels'],label_count=len(arrays['labels']))
        constructed_control_bytes=C.sizeof(defs)+C.sizeof(io)+C.sizeof(facts)+sum(C.sizeof(v) for v in arrays.values())
    imported=(routines.AcceptedCall*len(contracts))(*(routines.AcceptedCall(section=0,entry=at,function_summary_id=r['function_summary_id'].encode()) for at,r in contracts.items()))
    observed=[list(preimage.observed) if preimage is not None else [],[]]
    def sink_for(phase):
        @dc.DependencySink
        def sink(user,ptr):
            r=ptr.contents
            observed[phase].append({n:(getattr(r,n).decode() if getattr(r,n) else None) if t is C.c_char_p else int(getattr(r,n)) for n,t in dc.Dependency._fields_})
            return 0
        return sink
    sa,sb=sink_for(0),sink_for(1);output,error=C.c_void_p(),C.c_void_p()
    try:function=dll.platform_file_accepted_region_program_update_v1 if preimage is not None else dll.platform_file_accepted_region_program_prepared_v1
    except AttributeError as exc:raise ValueError('accepted physical producer requires matching-engine re-admission') from exc
    function.argtypes=([C.c_void_p,C.c_char_p,C.POINTER(routines.AcceptedCall),SIZE,dc.DependencySink,C.c_void_p,C.POINTER(C.c_void_p),C.POINTER(C.c_void_p)] if preimage is not None else
        [C.c_void_p,C.c_char_p,C.c_char_p,C.POINTER(routines.AcceptedCall),SIZE,dc.DependencySink,C.c_void_p,dc.DependencySink,C.c_void_p,C.POINTER(C.c_void_p),C.POINTER(C.c_void_p)])
    function.restype=C.c_int
    began=time.perf_counter();alloc=native_allocation_snapshot(dll)
    try:
        if preparation is None:
            preparation=AcceptedProgramPreparation(dll,raw,before,selected,lo,hi,defs,io,(arrays,facts),coverage)
            if accepted_inputs is not None:accepted_inputs.native_preparation=preparation
        preparation.require(before,selected,lo,hi,coverage)
        with tempfile.TemporaryDirectory(prefix='accepted-owned-region-') as folder:
            paths=[Path(folder)/f'{i}.json' for i in (0,1)]
            serialized_policy_bytes=0
            policies=((paths[1],after_policy),) if preimage is not None else zip(paths,(before_policy,after_policy),strict=True)
            for path,policy in policies:
                payload=dc.native_policy_bytes(policy);serialized_policy_bytes+=len(payload);path.write_bytes(payload);del payload
            status=(function(preparation.handle,str(paths[1]).encode(),imported,len(imported),sb,None,C.byref(output),C.byref(error)) if preimage is not None else
                function(preparation.handle,str(paths[0]).encode(),str(paths[1]).encode(),imported,len(imported),sa,None,sb,None,C.byref(output),C.byref(error)))
            allocation_failed=dll.m68k_allocation_failed;allocation_failed.argtypes=[];allocation_failed.restype=C.c_uint
            if allocation_failed():raise ValueError('accepted owned input/output allocation failure; edit discarded')
            if status:
                refusal=WiderAnalysisRequired(C.string_at(error.value).decode() if error.value else 'owned region output unknown')
                refusal.owned_region_failure={'code_sites':len(selected),'source_range':[lo,hi],
                    'observed_phases':[{'program_complete':any(r['kind']==18 and json.loads(r['semantic_inputs_json']).get('complete') is True for r in phase),
                        'address_inputs':[{k:r[k] for k in ('consumer','array_count','array_index','byte_cursor')} for r in phase if r['kind']==11]} for phase in observed],
                    'canonical_program_returned':False}
                raise refusal
        payload=C.string_at(output.value);serialized_output_bytes=len(payload);result=json.loads(payload);del payload
    finally:
        if output.value:dll.platform_file_free_text(output)
        if error.value:dll.platform_file_free_text(error)
    if sorted(map(dc.canonical,uses))!=sorted(map(dc.canonical,(r for r in observed[0] if r['kind']==17))):
        raise ValueError('accepted call-use preimage changed')
    if any(r['kind']==9 and r['resolved_type']!=1 for r in observed[1]):
        raise WiderAnalysisRequired('owned output has a changed unknown/destructive input')
    after_program=[json.loads(r['semantic_inputs_json']) for r in observed[1] if r['kind']==18]
    if len(after_program)!=1 or after_program[0].get('entry')!=entry or after_program[0].get('complete') is not True:
        raise WiderAnalysisRequired('owned output reader closure became unknown')
    def label_site(row):return row['section_index'],row['offset']
    imported_labels={label_site(r):r for r in before['definitions']['labels']}
    native_phases=([{'labels':preimage.labels}] if preimage is not None else [])+result['programs']
    native_labels=[{label_site(r):r for r in phase['labels']} for phase in native_phases]
    if len(native_phases)!=2 or result['semantic_runs']!=(1 if preimage is not None else 2):raise ValueError('native semantic phase coverage differs')
    if len(imported_labels)!=len(before['definitions']['labels']) or any(len(v)!=len(p['labels']) for v,p in zip(native_labels,native_phases)):
        raise WiderAnalysisRequired('ambiguous owned label contribution')
    inside=lambda site:site[0]==0 and lo<=site[1]<hi
    if (any(imported_labels.get(k)!=r for k,r in native_labels[0].items()) or
            {k:r for k,r in imported_labels.items() if inside(k)}!={k:r for k,r in native_labels[0].items() if inside(k)}):
        raise WiderAnalysisRequired('owned label imports have an unsupported producer')
    outside_after={k:r for k,r in native_labels[1].items() if not inside(k)}
    if preimage is not None:
        # Outside labels are imports, not this range's replaceable output.
        # Every actually consumed/emitted import must equal its positive
        # primary claim; absence never authorizes creating an outside label.
        if any(imported_labels.get(k)!=r for k,r in outside_after.items()):
            raise WiderAnalysisRequired('native label output changes an outside accepted import')
    elif {k:r for k,r in native_labels[0].items() if not inside(k)}!=outside_after:
        raise WiderAnalysisRequired('native label output escapes the owned range')
    def named(generation):
        from .source_symbol_program import Symbol,Use
        keep=[];fields=[]
        for name,t in [('expressions',Expression),('declarations',Declaration),('labels',Label),('runtime_aliases',RuntimeAlias)]:
            values=(t*len(generation['globals'][name]))(*(_record(t,r) for r in generation['globals'][name]));keep.append(values);fields.extend((values,len(values)))
        glob=Globals(*fields);instructions=(Instruction*len(generation['instructions']))(*(instruction(r,_unresolved_symbols=True) for r in generation['instructions']))
        symbols_=(Symbol*len(generation['symbols']))(*(_record(Symbol,r) for r in generation['symbols']))
        uses_=(Use*len(generation['uses']))(*(_record(Use,r) for r in generation['uses']))
        resolver=dll.m68k_render_source_symbols_resolve
        resolver.argtypes=[C.POINTER(Globals),C.POINTER(Instruction),SIZE,C.POINTER(Symbol),SIZE,C.POINTER(Use),SIZE];resolver.restype=C.c_int
        if resolver(C.byref(glob),instructions,len(instructions),symbols_,len(symbols_),uses_,len(uses_)):raise ValueError('owned program symbol import invalid')
        encode=dll.m68k_render_source_program_json_alloc
        encode.argtypes=[C.POINTER(Globals),C.POINTER(Instruction),SIZE,C.POINTER(C.c_void_p)];encode.restype=C.c_int
        out=C.c_void_p()
        try:
            if encode(C.byref(glob),instructions,len(instructions),C.byref(out)):raise ValueError('owned program resolution refused')
            value=json.loads(C.string_at(out.value))
        finally:
            if out.value:dll.platform_file_free_text(out)
        units=[{'schema':'restore-source-selection-review-v1','complete_source_definition':False,'kind':'instruction',
                'section_index':r.get('source_section_index',0),'source_offset':r.get('source_offset',0),'source_size':r['source_size'],'instruction_definition':r} for r in value['instructions']]
        units.extend(generation['body_units']);units.sort(key=lambda u:u['source_offset'])
        # Native capture already owns these claims from the same typed plan.
        # Do not rematerialize/decode every instruction and label through an
        # additional C call after resolving their canonical symbol slots.
        identities=generation.get('instruction_identifiers')
        labels=generation.get('label_identifiers')
        if (not isinstance(identities,list) or len(identities)!=len(value['instructions']) or
                not isinstance(labels,list) or len(labels)!=len(value['globals']['labels'])):
            raise WiderAnalysisRequired('complete native identifier contribution absent')
        for u,identity in zip((u for u in units if u['kind']=='instruction'),identities,strict=True):
            u['identifier_contribution']=identity
        for r,identity in zip(value['globals']['labels'],labels,strict=True):r['identifier_definition']=identity
        value['units']=units
        if accepted_inputs is not None:value=accepted_inputs.resolve_output(value)
        return value
    if preimage is not None:a,b=preimage.source,named(result['programs'][0]['generation'])
    else:a,b=(named(p['generation']) for p in result['programs'])
    if accepted_inputs is not None and getattr(accepted_inputs,'primary',False):
        from .definition_physical_participant import capture_output
        capture_output(accepted_inputs,result,a,b,observed)
    def strip_unit(u):return {k:v for k,v in u.items() if k not in ('schema','complete_source_definition','identifier_contribution')}
    if [strip_unit(u) for u in previous]!=[strip_unit(u) for u in a['units']]:raise ValueError('owned program source preimage differs')
    def key(family,r):
        if family=='declarations' and accepted_inputs is not None and getattr(accepted_inputs,'primary',False):
            from .definition_append_current import declaration_key
            return declaration_key(r)
        if family=='expressions':return (r.get('source_section_index',0),r.get('source_offset',0),r['kind'],r.get('operand_index',0))
        if family=='labels':return (r.get('source_section_index',0),r.get('source_offset',0))
        return (r['kind'],r.get('section_index',0),r.get('offset',0),r.get('nominal_type_plus_one',0),r.get('nominal_field_plus_one',0))
    def semantic(r):return {k:v for k,v in r.items() if k not in ('identifier_definition','source_symbol_row')}
    updated={**candidate,'source_globals':dict(before['source_globals'])}
    for family in ('expressions','declarations','labels','runtime_aliases'):
        if family=='runtime_aliases':
            if a['globals'][family] or b['globals'][family]:raise WiderAnalysisRequired('owned alias contribution unsupported')
            continue
        left={key(family,r):r for r in a['globals'][family]};right={key(family,r):r for r in b['globals'][family]}
        rows=before['source_globals'][family];actual={key(family,r):r for r in rows}
        if len(actual)!=len(rows) or len(left)!=len(a['globals'][family]) or len(right)!=len(b['globals'][family]):raise ValueError('ambiguous owned source producer')
        if any(k not in actual or semantic(actual[k])!=semantic(r) for k,r in left.items()):raise ValueError('owned global source preimage differs: '+family)
        replaced={k for k in left.keys()|right.keys() if left.get(k)!=right.get(k)}
        if family=='expressions' and any(not lo<=r.get('source_offset',0)<hi
                for k in replaced for r in (left.get(k),right.get(k)) if r is not None):
            raise WiderAnalysisRequired('source output escapes its complete owned range')
        values=[right.get(key(family,r),r) for r in rows if key(family,r) not in replaced or key(family,r) in right]
        values.extend(right[k] for k in replaced if k not in actual and k in right)
        if family=='expressions':values.sort(key=lambda r:(r.get('kind',0),r.get('source_section_index',0),r.get('source_offset',0),r.get('operand_index',0)))
        updated['source_globals'][family]=values
    updated['source_selections']=[u for u in before['source_selections'] if not lo<=u['source_offset']<hi]+b['units']
    updated['source_selections'].sort(key=lambda u:u['source_offset'])
    updated['definitions']={**before['definitions'],'labels':sorted(
        [r for k,r in imported_labels.items() if not inside(k)]+[r for k,r in native_labels[1].items() if inside(k)],
        key=label_site)}
    # Replace the entire source-site contribution, including positive/negative
    # nominal lookups and field queries. A typed operand alone is not all of
    # its producer's output. Callee definitions are authenticated imports.
    model=set(range(1,19))-{16}
    def wrap(r):
        if r['kind']!=18:return r
        native=json.loads(r['semantic_inputs_json'])
        return {**r,'semantic_inputs_json':dc.canonical({'schema':'accepted-program-definition-v1','binding':binding(before),'native':native,'native_sha256':dc.sha(dc.canonical(native))}).decode()}
    observed=[observed[0] if preimage is not None else [wrap(r) for r in observed[0]],[wrap(r) for r in observed[1]]]
    expected=[r for r in before['source_dependencies']['rows'] if r['consumer'] in sites and r['kind'] in model]
    compare=model
    if before['source_dependencies'].get('observed_inputs_unavailable'):
        # Independent composition explicitly withdraws optional converged
        # observations. They are UNKNOWN, not an empty memory/call input. This
        # paired solve derives them from the complete admitted entry/closure;
        # source, nominal queries, affine roots and actual call uses still
        # must match. Any available optional contribution remains exact.
        compare=model-dc.OPTIONAL_MODEL_OBSERVATIONS
        for site in sites:
            for kind in dc.OPTIONAL_MODEL_OBSERVATIONS:
                prior=[r for r in expected if r['consumer']==site and r['kind']==kind]
                actual=[r for r in observed[0] if r['consumer']==site and r['kind']==kind]
                if prior and sorted(map(dc.canonical,prior))!=sorted(map(dc.canonical,actual)):
                    raise ValueError('owned optional preimage changed')
    if sorted(map(dc.canonical,(r for r in expected if r['kind'] in compare)))!=sorted(map(dc.canonical,(r for r in observed[0] if r['kind'] in compare))):
        if before['source_dependencies'].get('observed_inputs_unavailable'):
            raise WiderAnalysisRequired('composed nominal/query inputs need wider rederivation; no stale preimage accepted')
        raise ValueError('owned program semantic preimage differs')
    updated['source_dependencies']={**before['source_dependencies'],'rows':[
        r for r in before['source_dependencies']['rows'] if not(r['consumer'] in sites and r['kind'] in model)]+[r for r in observed[1] if r['kind'] in model],
        'policy_sha256':dc.sha(dc.canonical({k:v for k,v in candidate['policy'].items() if k!='entry_comments'}))}
    composition._namespace(updated)
    if accepted_inputs is not None:accepted_inputs.require_namespace(updated)
    # This is the existing named interchange digest, not a refreshed type or
    # routine proof. The shared publisher independently derives those proofs.
    updated['source_definition_admission_sha256']=dc.sha(dc.canonical({k:updated[k] for k in ('source_globals','source_selections','source_presentation')}))
    updated=dc.seal({**updated,'admission_policy_sha256':dc.sha(dc.canonical(updated['policy']))})
    counts=native_allocation_snapshot(dll)
    return updated,{'scope':'accepted_caller_and_owned_data_region','selected_instructions':len(selected),
        'semantic_runs':result['semantic_runs'],'preimage':preimage.details if preimage is not None else None,
        'canonical_capture':[{k:p['generation']['work'][k] for k in ('instruction_array_clone_bytes','instruction_array_adopted','instruction_array_owned_bytes')}
                             for p in result['programs']],
        'source_range':[lo,hi],'projection_code_map_bytes':result['projection_code_map_bytes'],
        'input_preparation':result['input_preparation'],'native_working_set':result.get('native_working_set'),
        'metadata_imports':getattr(accepted_inputs,'metadata_imports',[]),
        'ffi_constructed_bytes':constructed_control_bytes+C.sizeof(imported),
        'ffi_retained_control_bytes':C.sizeof(defs)+C.sizeof(io)+C.sizeof(facts)+sum(C.sizeof(v) for v in arrays.values()),
        'serialized_policy_bytes':serialized_policy_bytes,'serialized_output_bytes':serialized_output_bytes,
        'ffi_input_bytes':C.sizeof(defs)+C.sizeof(imported)+C.sizeof(io)+C.sizeof(facts)+sum(C.sizeof(v) for v in arrays.values()),
        'imported_fact_rows':len(arrays['facts']),'imported_span_rows':len(arrays['spans']),
        'listing_rows_built':sum(p['source_rows_built'] for p in result['programs']),
        'source_text_bytes':sum(p['source_text_bytes'] for p in result['programs']),
        'native_allocation_instrumentation':bool(counts.enabled),
        'native_allocation_calls':counts.calls-alloc.calls,'native_allocation_requested_bytes':counts.requested_bytes-alloc.requested_bytes,
        'seconds':time.perf_counter()-began,'metadata_scope':'wider authenticated preparation retained; not bounded metadata qualification'}
