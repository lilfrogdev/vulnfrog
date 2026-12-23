# Reachability evidence

Vulnfrog records reachability as a three-valued decision rather than a boolean.

| State | Meaning |
| --- | --- |
| `reachable` | Authoritative evidence shows the dependency/component is present and reachable at a declared or observed stage (for example loaded, listening, or exposed). |
| `not_observed` | Collection completed with sufficient coverage and did not observe the component at the queried stage. This is a statement about the observation, not a proof that exploitation is impossible. |
| `unknown` | Coverage is partial, unavailable, truncated, or missing, so neither reachable nor not-observed can be asserted. |

Each decision carries the highest observed stage, coverage, reasons, and evidence
hashes. The decision version is `v1`, and evidence hashes bind loaded-library
records to process identity, file identity, and provenance.

## `loaded_libraries` bounds

`loaded_libraries` records are bounded evidence, not a complete process memory
inventory:

- At most `MaxLoadedLibraries` (128) entries and 256 KiB serialized JSON are
  accepted per snapshot; larger or truncated evidence is rejected or marked
  non-authoritative depending on the path.
- Entries describe what the collector observed at snapshot time (PID, process
  start, device/inode, build ID, SONAME, package/version, namespace, deleted
  flag, provenance).
- Records can be incomplete when collection is skipped, races a process exit, or
  hits permission limits. Missing entries therefore stay `unknown` or
  `not_observed`; they are never converted into "not loaded" with complete
  coverage unless the collector report is authoritative.

## Why `not_observed` is not safe

`not_observed` means the evidence source did not see the component under the
recorded coverage. It does not rule out dlopen after the snapshot, short-lived
processes, namespaces outside collection scope, memory-only mappings, or
collector gaps. Consumers should treat `not_observed` as "no supporting
evidence at this time" and keep `unknown` whenever coverage or
authoritativeness is insufficient.
