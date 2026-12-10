# WinClientAssess (WCA) — Windows Client Assessment

**Version:** v3.0.0-rc4 (development release) · **Author:** Matthew B. · **Platform:** Windows 11 x64

WCA is a local Windows thick-client assessment framework for authorized MSI/EXE, MSIX/APPX and portable-application testing. It combines static package review, tester-controlled full installation/runtime observation, scoped filesystem and registry inspection, PE and component analysis, a browser-based Tester Workspace, evidence provenance, and sanitized Client Appendix exports. The web interface is served only on localhost with a session-token URL. WCA never installs or exploits the target for you. This RC introduces automated MSIX/APPX archive-integrity and declared-executable checks; these are package checks, not exploitability validation.

![WinClientAssess — Windows Client Assessment Framework](assets/WinClientAssess-Security-Dashboard.png)

*Illustrative promotional dashboard artwork; numbers shown are examples, not actual assessment results.*

## Getting started

1. Extract the v3.0.0-rc4 development branch ZIP to a trusted folder on Windows 11. Do not run inside the ZIP. See [Windows environment setup](docs/windows-environment-setup.md) for Python, 7-Zip, optional Sysinternals and VM preparation.
2. In Windows PowerShell from the extracted folder, run:

```powershell
.\install_dependencies.ps1
python .\wca.py --version
python .\wca.py
```

3. Approve UAC if starting the GUI from a standard shell. Keep the elevated WCA console open and use its complete private `http://127.0.0.1:9001/#session=...` URL. `--cli` launches the terminal interface; `--help` and `--version` do not require elevation. `--gui` remains a compatibility alias.
4. Use **Tool Readiness** to configure the locations of optional installed tools; WCA does not download or install them automatically. Local `tool_paths.json` is private and is never part of release or client evidence.
5. Create a **Static** or **Full** assessment, following the checkpoints. Full-mode installation and Guided Runtime are explicitly tester-controlled; Static mode does not collect runtime artifacts.
6. In **Tester Workspace → unified Testing Queue**, inspect case-specific evidence and linked WCR candidates, perform applicable manual checks, and save their independent decisions. Reviewer notes remain optional. Interpretation examples appear beside the relevant procedure steps.
7. Verify assessment integrity; then export and inspect the sanitized **Client Appendix**. WCA candidates and mitigation observations are not automatically validated vulnerabilities.

See [RC4 security review](docs/rc4-security-review.md), [Automated Validation](docs/automated-validation.md), [MSIX assessment quickstart](docs/msix-assessment.md), [Getting Started](docs/getting-started.md), [GUI Guide](docs/gui-guide.md), [Usage](docs/usage.md), [Methodology](docs/methodology.md), [Structured Secrets](docs/secrets-review.md), [Artifact Policy](docs/artifact-policy.md), and [Troubleshooting](docs/troubleshooting.md).

## What's new in v3.0.0-rc4

- Results-first, offline [security review and guidance](docs/rc4-security-review.md); no AI services or network dependency.
- Consolidated 17 catalog cases plus the existing application-level activity (18 potential activities); previous assessment decisions remain readable.
- Prioritized filesystem, local storage, registry, DLL/module, component, updater, network and other review points with original reports retained.
- New TXT evidence: `automated_security_review.txt`, `registry_acl_review.txt`, `memory_security_review.txt`, `methodology_coverage.txt`.
- Independent consolidated objective outcomes, explicit coverage limitations, and corrected WCR ownership.
- Serialized placeholder normalization for the secret classifier; independent validation remains tester-controlled.

### Existing RC3 capabilities retained

- Initial Automated Validation Engine integrated into applicable Testing Queue procedures.
- Explicitly select up to six read-only checks per run: independent retained PE header comparisons, extracted MSIX declaration checks, redacted secret indicator summaries, and existing evidence-scoped Windows metadata inspections.
- Download a timestamped TXT validation summary with source references, outcomes and manifest digest. No review disposition or original evidence is modified.
- Missing coverage, changed evidence, missing tools and unavailable targets are not recorded as successful validation. No automated exploitation or standard-user effective-access proof.

## Field fixes introduced in RC2

- Context-aware secret indicator filtering for graphics/metadata diagnostics, placeholders, source declarations and integrated authentication. The original-value viewer reports NOT_REPRODUCED instead of displaying unrelated strings.
- Sequential TC/WCR browser saves, reduced repeated assessment hashing, and targeted refreshes. Full pre/post-save integrity verification and rollback are retained.
- DUMPBIN scopes are processed in internal batches; progress and cooperative cancellation preserve completed evidence. Large evidence ZIPs use a disk-backed spool.
- RC2 retained read-only package checks and existing tester-selected verification. RC3 adds the initial engine described above; automated exploitability confirmation remains unimplemented.
- RC1 assessments remain version-bound; create a new assessment to review with RC2.

## MSIX functionality introduced in RC1

- Accepts MSIX, APPX, MSIXBUNDLE, and APPXBUNDLE as installable assessment inputs via GUI and CLI.
- Native Python package extraction and package manifest review of identity, capabilities, declared application executables, dependencies, and extensions.
- Initial automatic checks for ZIP archive CRC consistency and declared entry-point presence, with explicit limitations rather than confirmed exploitation claims.
- Bundle analysis reviews outer metadata and extracted child archives only; nested package analysis, deployment-specific runtime attribution and exploitability automation are not complete.
- Development build: **not a validated stable release**. Existing v2.2.3 behavior remains the baseline; run acceptance tests on a VM snapshot before production use.

## Previously in v2.2.3

- Evidence-first manual test cases with contextual ACL, registry, named-pipe, PE and runtime examples; selected-target attribution and optional read-only rechecks.
- Improved ACL visibility for selected files and their parents, plus more accurate network PID/endpoint correlation.
- A single network WCR for equivalent IPv4/IPv6 wildcard listeners, preserving original decisions and notes in review history and requiring a new combined disposition.
- Clearer CFG/ASLR/DEP guidance, compact DUMPBIN results, direct DUMPBIN evidence ZIP export, and official advanced-analysis tool references in the applicable procedure.
- More discriminating embedded-secret candidate validation, with persistent evidence redaction and a dedicated review interface.
- Multiple Guided Runtime observation sessions, more explicit collection provenance, non-target activity attribution, and context for potential process crashes.
- Cleaner Tester Workspace navigation, optional Tool Readiness download references, and report search/path controls.

## Security, privacy, and limitations

The tool runs with elevated rights when required. Protect the local machine, private session URL, assessment artifacts and optional manual evidence. Collected evidence is historical until independently revalidated; privileged-token observations do not establish standard-user effective access. Missing hardening flags, wildcard listeners, suspected secrets and noisy Procmon events require context and testing before reporting a security issue. The Client Appendix intentionally excludes raw full-host Procmon data and private working state. See [Security](SECURITY.md), [Integrity](docs/assessment-integrity.md), and [Client Appendix](docs/client-appendix.md).

## Distribution

v3.0.0-rc4 is a source-development branch, not a published tester release. Candidate package names are `WCA-v3.0.0-rc4.zip` and `WCA-v3.0.0-rc4-Tester.zip`. The v2.2.3 asset names below refer to the previous stable distribution.


- **`WCA-v2.2.3-Tester.zip`** — Windows-ready tester package, with application code, setup tools, operational documentation and optional PoC helpers; excludes regression tests and release-development checklists.
- **`WCA-v2.2.3-Source.zip`** — same application with Python regression tests for maintainers and developers.
- **`WCA-v2.2.3-SHA256SUMS.txt`** — SHA-256 checksums of the release ZIPs.

The v2.2.3 RC1 Windows acceptance run was reported successful by the assessor. Portable regression, package integrity and link checks were performed during release packaging; these do not replace a clean-machine verification of the final ZIP bytes.

License terms are in [LICENSE](LICENSE).
