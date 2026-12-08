# MSIX / APPX assessment quickstart (v3.0.0-rc1)

This is a development release candidate. Preserve v2.2.3 for regular production assessments until validated on your Windows assessment snapshot.

## Select a target

In the WCA GUI, choose **Installable MSI / EXE / MSIX / APPX**, select the package, and use **Static** or **Full** mode.

From an elevated terminal, an example static run is:

```powershell
python .\wca.py --target "C:\Targets\Client.msix" --target-type installable --assessment-name "Client-MSIX" --output "C:\Assessments" --mode static --non-interactive --no-gui
```

For a Full assessment, omit `--non-interactive`, select Full mode and follow the existing guided checkpoints. WCA does not install the target for the tester. In an isolated assessment VM, the tester may install the package using Windows App Installer or `Add-AppxPackage`, accounting for package trust, Windows build, architecture, dependencies and sideloading policy.

## Relevant outputs

- `reports/installer_analysis.txt`: selected package hashes and identity
- `reports/installer_technology.txt`: MSIX/APPX recognition
- `reports/installer_extraction.txt`: extraction method and coverage
- `reports/package_manifest.txt`: identity, capabilities, applications, dependencies, extensions, CRC verification and declared executable presence
- `reports/binary_security_review.txt`: PE security analysis where binaries were extracted
- Existing guided runtime, permissions, network, DLL and testing-queue evidence remains available as applicable

## Important limitations

- Bundle extraction exposes nested MSIX/APPX members, but their inner manifests and binaries are **not** automatically recursively analyzed. Run a separate assessment against the appropriate child package if needed.
- ZIP CRC verification detects some corruption; it does **not** verify package publisher authenticity, block-map hashes or Microsoft signing trust. Use signature review and Windows deployment diagnostics separately.
- Declared MSIX capabilities (including runFullTrust) are not automatically vulnerabilities, and installed processes may run outside an AppContainer; verify effective runtime token and context.
- The first RC provides automated package integrity/entry-point checks, **not** automated exploitability confirmation. Existing manual test case statuses still need tester judgment.
- Static-only mode cannot validate installed package filesystem/registry virtualization, actual activation, loopback policy, application permissions, effective process privileges or runtime security.
- Packages may use sparse packages, external locations, dependencies, frameworks, architecture-specific child packages or restricted capabilities; incomplete results must be marked as coverage gaps.

## Initial testing checklist

1. Test a known-good signed MSIX in Static mode.
2. Inspect the generated package manifest and verify all declared paths/capabilities.
3. Confirm that extracted PE files reach the existing PE security and source review modules.
4. Test Full mode after a clean VM snapshot, then manually install/launch/exercise the app.
5. Compare observed runtime processes, ACLs and network endpoints with the selected package identity.
6. Test invalid ZIP files, missing entry points, bundles and unsafe archive paths. Do not treat a PASS on the archive checks as vulnerability validation.
