# Typed observations of the original root owner

`runtime_root_records.RootMemberRecordCatalog` interprets byte-bearing captures
through existing canonical record declarations after a complete original root
handoff. It is separate from `MemberRecordCatalog`'s replacement-member epoch
contract. No epoch is invented for the root, and the existing loaded-member
contract is unchanged.

The caller supplies the real full analysis-owner file, disk-set owner, revision
and actual retained runner result. Construction and every interpretation recheck
the current manifest/revision and freshly hash the complete file. A child view,
even correctly hashed, cannot substitute for its parent. The runner must retain
one exact full-owner handoff, its matching member/address context, read-only
original-input mount and no guest memory/register injection. The target-specific
caller must also check its exact recipe and pinned input identities.

Each interpreted phase must be a retained successful observation, at its unique
canonical source instruction, with a fresh matching source sample. A root
interpretation stops at the first **observed** member-load event. Absence of an
event is not proof that no other write occurred. A qualified earlier phase can
remain useful when the bounded run later fails; the result retains the actual
overall status and never consumes diagnostic captures from a failed phase.

Register-rooted records require complete nonoverlapping actual bytes. Array
interpretation additionally requires an existing unambiguous record binding,
aligned start and positive count inside its count/stride/extent. Larger capture
fragments can cover a smaller active prefix only inside that canonical binding.
No absent bytes are filled from source, and no count is clipped into range.
Record gaps and inter-row padding are hashed separately. Canonical scalar aliases
reuse the checked record-width table; integer values are unsigned bit patterns,
not inferred signed gameplay meanings. APTR presentation does not dereference or
admit a code target.

These are observation projections, not new target facts, allocation/lifetime
proof, callback closure, media authentication or build receipts. They never
satisfy full-media acceptance or replace original-media reconstruction. Durable
analysis edits still use normal scoped Restore.

`test_runtime_root_records` covers complete-owner and mutation-time hashing,
child substitution, revisions/contexts, prior loads, failed/foreign phases,
array boundaries and capture holes/overlaps. `test_runtime_record_observation`
checks scalar aliases and rejects incorrect widths and unsupported shapes.

## Already-paused observer successors

A CPU access watch may stop immediately before the next requested instruction.
In a frame-bounded phase Copperline's continue skips a breakpoint at its current
PC. The runner now retains the actual preceding stop when its PC, integer frame
and current register PC match the next requested address. It preserves that
stop's provenance and exclusive frame deadline, installs/removes the normal
breakpoint, and rechecks the canonical payload before capture. A different or
missing stop resumes normally; repeated-visit departure still steps explicitly.

`test_runtime_paused_endpoint` reproduces the skipped-successor backend behavior,
checks mismatched/missing endpoints and expired budgets, and confirms fresh
payload mismatch still rejects the phase. The pinned preimage `0ab74df1` fails
the same synthetic wait (not_hit); the fixed wait observes its actual endpoint.
No guest execution, register or memory write is added by this correction.
