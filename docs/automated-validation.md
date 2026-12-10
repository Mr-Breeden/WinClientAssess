# Independent Automated Validation — v3.0.0-rc4

RC4 adds an offline security-review layer before independent validation. See [RC4 workflow](rc4-security-review.md). The MSIX consistency check is available under TC-SG-001; TC-IN-001 remains readable in historical assessments.

Open a completed, integrity-verified assessment in Tester Workspace → Testing Queue. Within an applicable TC procedure, expand **Automated Validation (initial engine)**, load available checks, select up to six and run. No check runs automatically on navigation. Download the TXT summary before closing the browser; the engine does not modify the assessment or persist raw live output.

## Coverage and interpretation

- TC-IN-001: independently inspect retained MSIX root manifest and declared executables; no package signing or isolation conclusion.
- TC-PE-001: independently read ASLR, DEP/NX and CFG optional-header flags of retained, manifest-listed PE files and compare with the original report (up to 2,000 rows). Continue using DUMPBIN for CFG load-configuration evidence.
- TC-CF-001: summarize redacted candidate IDs and confidence; does not authenticate using discovered credentials or reveal raw values.
- Full mode: select existing evidence-derived ACL, service, registry, scheduled task, network inventory and pipe-permission observations, where applicable. No process launch, target connection, service modification or privilege change. AccessChk may accept its local EULA as in the existing manual check.
- VERIFIED_METADATA verifies only the stated metadata; REVIEW_REQUIRED calls for investigation; OBSERVED means local metadata collected; INCONCLUSIVE/BLOCKED do not establish a result.
- A plan is bound to the verified assessment manifest and applicable case fingerprint. If evidence or decision state changes, reload or rerun. A change during execution invalidates the results. No TC/WCR status is updated, and notes remain optional.

Live results contain only collector status and interpretation in the summary; use existing individual read-only actions for detailed private output. Keep downloaded evidence separately and inspect it before sharing. Automated exploitability confirmation, effective lower-privilege access, installed MSIX isolation and app-layer authorization remain manual. This is an initial development release candidate, not production acceptance.
