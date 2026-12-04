# Control-read discovery diagnostics

The native profile now separates the previously unmeasured converged control-read
proof loop from the later final platform-analysis pass. These additive counters
are diagnostic only; they do not change discovery, ownership, admission, journal
validation or verification decisions.

- `control_discovery_seconds`: CPU `clock()` time for a successfully completed
  loop, including proof collection, callback seeding and any resulting reachable
  fixed-point work.
- `control_read_proof_seconds`: nested time in `collect_control_read_proofs`,
  including its temporary lookup and platform passes.
- `control_read_proof_passes`: calls to that collector, including the final pass
  which supplies no new callback entry.
- `control_read_pointer_proofs` and `control_read_selector_proofs`: sums of the
  collected array lengths over successful passes. Repeated proofs count again;
  these are work counters, not unique facts or newly admitted code edges.

Collection time/pass count is retained even if a collector fails; the enclosing
loop timer is recorded only on successful loop completion. Do not use a failed
profile's zero enclosing timer as a cost estimate. Timers overlap existing
reachable fixed-point counters and the profile remains an incomplete partition.

Synthetic tests check a no-proof RTS and proved bounded pointer selectors,
including ordinary exact-source round-trip. Existing conservative selector cases
still reject unsupported targets. The real changed-type run records these
counters without another cold analysis merely for timing.

A reusable typed-analysis product would also need exact identities for accepted
starts, required/interior labels, facts, policy/typed roots, call summaries,
module/settings/backend and their dependent memory/arena lifetime. A type-only
edit can alter those inputs despite identical bytes. This instrumentation supplies
cost and iteration evidence, not a dependency fingerprint or a reuse permission.
The resident comment-only path remains separate; all type candidates and the
independent final verifier still perform full analysis.
