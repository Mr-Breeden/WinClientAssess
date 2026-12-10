# WCA v3.0.0-rc4 — Results-first security review

RC4 is a Windows test candidate. No external AI, Glean, online dependency
lookup, automated exploitation, debugger attachment, packet capture, credential
testing or application mutation is performed by the new review engine.

## Workflow

1. Collect static evidence and, in full mode, installed state and optional
   Guided Runtime Observation.
2. Step 1 of each applicable TC presents an offline evidence-based summary,
   prioritized review points, source record IDs, limitations and technical
   references. Expand additional points or view the original complete reports.
3. Run only the relevant explicit independent read-only checks. ACL allow ACEs
   are not effective rights under an actual standard-user token. The evaluator
   retains deny/inheritance and attribution limitations rather than claiming a
   confirmed vulnerability.
4. Record the TC decision and independently disposition linked WCRs. Notes
   remain optional. Combined DLL, network, IPC, updater and application-level
   cases also record their individual security objectives. Completing the
   overall case requires the applicable objectives to be completed or N/A.

New assessments have 17 catalog entries plus TC-AS-001 when its source
methodology report exists. No manual client delivery hash comparison. Installer
identity, SHA-256, signature and original evidence remain. Package consistency
verification is under TC-SG-001 and is not MSIX signature validation.
Guided Runtime Observation replaces TC-PM-001 as a distinct workflow activity;
advanced diagnostic guidance remains contextual rather than a standalone TC.

## Outputs

- automated_security_review.txt: full prioritized review points per TC,
  collection counts and limitations. GUI preview is bounded to 100 per TC.
- registry_acl_review.txt: read-only DACL inventory for up to 1,000 added local
  hive keys, batched. No value contents; current collector identity/view only.
  Sensitive key families and target-associated machine-wide write grants are
  prioritized; installation changes may include unrelated host activity.
- memory_security_review.txt: native PE classification, reused mitigation
  metadata and allowlisted import-name indicators. No crash/memory collection.
- methodology_coverage.txt: 24 V6 activities, evidence state and remaining
  validation. Two source 2.8 activities are labeled 2.8a/2.8b. Not a second
  checklist or a completed-test attestation.

Existing source reports are retained. Filesystem ACL selection is bounded to
2,500 candidate paths and scoped directory traversal to 2,500 directories;
storage file selection remains bounded to 250. Counts refer to the actual
collected evidence units; omitted/unavailable observations are not safe results.
Complete inventories do not imply complete ACL collection. Source text reads
are bounded to 32 MiB, and GUI report previews retain existing limits.

## Limits and next phases

Offline triage does not prove exploitability. Unavailable data, incomplete
scope, old process identities, effective user access, native input reachability,
package trust and actual application behavior require independent validation.
The previous RC3 independent checks and DUMPBIN workflow are retained.

RC5/RC6 expansion topics remain separate: dependency/CVE inventory, detailed
cryptographic parameters, metadata strings, registry value and database/log
content review, guided traffic and process-memory collection. No AI services
are included. Shared objective and review structures are intended to support
future Linux/macOS adapters; this release implements Windows collectors only.

Historical checklists and decisions are read without migration or mutation.
Use a new RC4 assessment; cross-version writes and Guided Runtime refresh
remain version-bound. Current-release decisions are invalidated if their
consolidated review evidence changes. Never edit verified evidence manually.
