"""v27 bounded-index acceptance; exact-equality v26 stays diagnostic.

Decision: Richard, 2026-12-14 NZDT, Sentinel_ff9ea4fc33a881919d032b50b34ec167.
This is a performance contract, not permission to omit a semantic dependency.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class IndexBudget:
    # Four independently current/safe requests: interpret, semantic commit,
    # current source, current outgoing references. Admission/history setup is
    # separate. Each phase owns a 256 KiB index/proof working-set allowance:
    # 32 schema input slots * (4 KiB selected record + 4 KiB shared route).
    phases:int=4
    schema_slots:int=32
    record_and_route_bytes:int=8192
    branch_pages:int=16
    # A compressed path alternates pages/runs and ends in one record.
    path_nodes:int=34
    key_bytes:int=512
    # Before/result proof states; four validation/consumption passes per slot.
    root_states:int=2
    passes:int=4
    # One local transaction: <=8 source sites plus 24 policy/name/proof/root
    # mutation paths, including canonical project and L/S archive participants.
    mutation_paths:int=32

    @property
    def parse_bytes(self):return self.phases*self.schema_slots*self.record_and_route_bytes
    @property
    def hash_bytes(self):return 2*self.parse_bytes
    @property
    def write_bytes(self):return self.schema_slots*self.record_and_route_bytes
    @property
    def nodes(self):return self.phases*self.schema_slots*self.root_states*self.path_nodes
    @property
    def routes(self):return self.phases*self.schema_slots*self.root_states*self.passes
    @property
    def file_barriers(self):return self.mutation_paths*self.path_nodes

BUDGET=IndexBudget()

def violations(work,*,require_writes=True):
    if work.get('__coverage__',{}).get('bounded_index_budget') is not True:
        return ['index budget instrumentation absent']
    total={};errors=[]
    for phase,row in work.items():
        if phase.startswith('__'):continue
        for k,v in row.items():
            if type(v) in (int,float):total[k]=total.get(k,0)+v
        if row.get('budget_index_hash_bytes',0)>2*BUDGET.write_bytes:errors.append(phase+': hash phase cap')
        if row.get('budget_index_parse_bytes',0)>BUDGET.write_bytes:errors.append(phase+': parse phase cap')
        if row.get('budget_max_route_pages',0)>BUDGET.branch_pages:errors.append(phase+': route topology cap')
        if row.get('budget_max_route_key_bytes',0)>BUDGET.key_bytes:errors.append(phase+': key encoding cap')
    limits={'budget_index_hash_bytes':BUDGET.hash_bytes,'budget_index_parse_bytes':BUDGET.parse_bytes,
        'budget_index_written_bytes':BUDGET.write_bytes,'index_node_lookups':BUDGET.nodes,
        'budget_point_routes':BUDGET.routes,'filesystem_file_syncs':BUDGET.file_barriers,
        'filesystem_directory_syncs':BUDGET.mutation_paths+3,
        'budget_index_hash_bytes_under_lock':BUDGET.write_bytes,
        'budget_index_parse_bytes_under_lock':0,'budget_index_written_bytes_under_lock':0,
        'index_node_lookups_under_lock':0,'filesystem_file_syncs_under_lock':1,
        'filesystem_directory_syncs_under_lock':1,
        # HEAD is a bounded current+archive envelope, not an index traversal.
        # Up to eight exact binding decisions per request; <=512 wire bytes.
        'budget_head_parse_bytes':4*8*512,'budget_head_parse_bytes_under_lock':8*512,
        'budget_head_written_bytes':512}
    # Preserve the existing point limit and additionally charge new range
    # obligations against the SAME route budget; no expanded ceiling.
    if total.get('budget_range_routes',0):
        routes=total.get('budget_point_routes',0)+total['budget_range_routes']
        if routes>BUDGET.routes:errors.append(f'budget_total_routes: {routes} > {BUDGET.routes}')
    for k,limit in limits.items():
        if total.get(k,0)>limit:errors.append(f'{k}: {total[k]} > {limit}')
    required=('budget_index_hash_bytes','budget_index_parse_bytes','budget_point_routes','index_node_lookups')
    if require_writes:required+=('budget_index_written_bytes',)
    elif total.get('budget_index_written_bytes',0):errors.append('read-only operation wrote primary bytes')
    for k in required:
        if not total.get(k,0):errors.append(k+': missing positive sample')
    return errors
