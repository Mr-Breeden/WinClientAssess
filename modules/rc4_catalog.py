"""Consolidated security objectives. Legacy catalog stays readable for old assessments."""
from modules.test_case_catalog import TEST_CASES

RETIRED = {
    "TC-IN-001": "Automatic target metadata; package checks in TC-SG-001",
    "TC-TG-001": "Automatic target metadata",
    "TC-PM-001": "Guided Runtime Observation; evidence used by security cases",
    "TC-AR-004": "Optional advanced guidance in relevant cases",
    "TC-AR-003": "TC-DL-001",
    "TC-NW-002": "TC-NW-001",
    "TC-IP-002": "TC-IP-001",
    "TC-UP-002": "TC-UP-001",
    "TC-UP-003": "TC-UP-001",
    "TC-UP-004": "TC-UP-001",
    "TC-UP-005": "TC-UP-001",
    "TC-AR-001": "TC-AS-001",
}
OBJECTIVES = {
    "TC-DL-001": ("Missing DLL search", "Actually loaded module trust"),
    "TC-NW-001": ("Network exposure", "Localhost service authorization"),
    "TC-IP-001": ("Named pipe permissions", "Caller authorization and other applicable IPC"),
    "TC-UP-001": ("Execution privilege and trust", "Package authenticity", "Staging permissions",
                  "Endpoint and transport security", "Rollback and downgrade policy"),
    "TC-AS-001": ("Authentication and authorization", "Input handling and business logic",
                  "Managed/native source and application trust", "Other applicable manual methodology"),
}
UPDATES = {
    "TC-SG-001": ("Digital Signature and Package Trust Review", [
        "Review the automated signature summary and signature_review.txt. Inspect non-valid states in product context; unsigned is not automatically tampered.",
        "Independently confirm applicable signatures and publisher trust using Windows signature tools when needed. For an MSIX or APPX package, use the separate extracted-manifest consistency check when available; that check is not a signature verification.",
        "Determine whether any failed trust requirement has a security consequence."]),
    "TC-MS-001": ("MSI Custom Action Security Review", [
        "Review msi_analysis.txt, especially the CustomAction and InstallExecuteSequence tables. WCA collects table metadata, not proven execution or attacker influence.",
        "Prioritize elevated custom actions and referenced executables, scripts, directories or properties. Determine their execution context and whether lower-trust input can influence them.",
        "Validate applicable permissions and security impact; retain the full MSI evidence."]),
    "TC-CF-001": ("Configuration and Secret Storage", [
        "Review prioritized redacted candidates in the dedicated secret indicator browser; use secrets_review.txt, configuration_review.txt and high_value_security_artifacts.txt for complete retained evidence.",
        "Verify only relevant source locations locally. Establish whether a value is real, sensitive, reusable and exposed outside its intended boundary; do not copy secrets into notes or exported evidence.",
        "Review runtime secret indicators and cryptographic/source hints when available; use TC-LS-001 for storage permissions rather than repeating the credential investigation."]),
    "TC-LS-001": ("Local Storage Security Review", [
        "Review automatically prioritized local storage and parent-directory ACL observations in automated_security_review.txt and local_storage_review.txt.",
        "Evaluate meaningful broad read, modification, execution/traversal and control grants in application context. Ordinary user-owned storage and read/traverse access alone are not weaknesses.",
        "Inspect the indicated text or SQLite schema location, verify effective access under the intended user identity, and determine actual sensitivity or trusted consumption. No database rows or registry secret values were collected."]),
    "TC-FS-001": ("Filesystem Security Review", [
        "Review automatically prioritized security-sensitive filesystem ACL observations; full permissions_review.txt, filesystem_changes.txt, installed_files.txt and installed_directories.txt remain available.",
        "Review any omitted or unavailable paths. Reuse the collected ACL and component context rather than reviewing every routine inventory entry.",
        "Independently verify effective file and parent permissions and the actual trusted consumer where relevant. Broad grants, inherited and deny entries must be interpreted in context."]),
    "TC-RG-001": ("Registry Security Review", [
        "Review automatically prioritized registry ACL observations and the complete registry_acl_review.txt, registry_changes.txt, install_changes.txt and persistence_review.txt.",
        "Validate ownership and effective permissions for security-sensitive keys, including relevant startup, service, protocol, COM and application settings. Review attack_surface_correlations.txt for runtime observations.",
        "Establish actual application consumption and security impact. The added-key differential is not a complete registry value or alternate-view audit."]),
    "TC-SV-001": ("Windows Service Security Review", [
        "Review prioritized service and correlated privilege observations; services_review.txt and permissions_review.txt contain the full details.",
        "Inspect relevant service configuration, execution context, service object SDDL, file and parent ACLs. Reuse correlated evidence instead of repeating filesystem checks.",
        "Validate unintended effective access and actual trusted execution; a privileged service or unquoted path alone is not a finding."]),
    "TC-TS-001": ("Scheduled Task Security Review", [
        "Review prioritized task actions and correlated privilege observations; scheduled_tasks_review.txt and permissions_review.txt retain the full details.",
        "Inspect relevant principal, run level, triggers, actions, arguments, working directory and object permissions.",
        "Validate whether a lower-trust identity can influence a security-sensitive action."]),
    "TC-PB-001": ("Additional Privilege Boundary Correlation", [
        "Review residual correlated privilege observations in privilege_boundary_review.txt. Component-owned observations belong to their primary investigation.",
        "Validate the actual lower-to-higher trust relationship and effective access; broad-write indicators alone do not establish a privilege boundary."]),
    "TC-DL-001": ("DLL Search Order and Module Trust Review", [
        "Review prioritized missing DLL lookups and actually loaded module observations; open dll_search_review.txt, procmon_missing_dlls.txt, runtime_module_boundary.txt and procmon_loaded_images.txt for the complete collected evidence.",
        "Confirm process attribution, the relevant searched directory or loaded file, effective permissions, and whether the recorded access crosses a meaningful trust boundary.",
        "Review legitimate module resolution and additional runtime evidence as needed. Use optional WinDbg/Ghidra/Frida guidance only when the investigation requires it.",
        "Record missing-search and actual-module trust objectives separately. A missing lookup or a location hint alone does not prove unsafe loading."]),
    "TC-MC-001": ("Native Memory Security Review", [
        "Review the consolidated memory_security_review.txt and prioritized native import observations. Reuse PE metadata from TC-PE-001; mitigations and memory corruption are distinct.",
        "Inspect applicable input surfaces and the relevant native code when necessary. Import references alone do not establish reachable unsafe behavior.",
        "Use approved debugger or code-analysis tools if needed, and record reproducible security impact. Runtime crash and process-memory collection are not performed by this review."]),
    "TC-NW-001": ("Network Exposure and Service Authorization", [
        "Review prioritized listeners, bind scopes and network context in network_surface_review.txt, localhost_service_candidates.txt and target_firewall_rules.txt.",
        "Independently confirm owning process, current socket and expected network accessibility. Observe the protocol using approved tooling where necessary.",
        "For applicable localhost interfaces, validate sensitive operation authorization from the intended local user context and browser-origin protections where relevant.",
        "Use Wireshark/Burp or approved external tools to evaluate transport and application behavior. WCA socket metadata does not establish encryption, trust or authorization."]),
    "TC-IP-001": ("Local IPC Permissions and Authorization", [
        "Review prioritized pipe ACLs and IPC indicators in ipc_review.txt, named_pipe_permissions.txt and named_pipe_inventory.txt.",
        "Confirm relevant target process and endpoint ownership, effective permissions and the applicable caller context.",
        "Validate application protocol authorization and relevant RPC/COM or impersonation behavior. Broad pipe access alone is not proof of an unauthorized operation. TCP localhost endpoints belong to TC-NW-001."]),
    "TC-UP-001": ("Software Update Security Review", [
        "Review updater_security_review.txt and updater_components.txt for the consolidated observations and execution privilege context.",
        "Review updater_signature_review.txt and updater_staging_review.txt; independently establish actual package authenticity enforcement.",
        "Review updater_permissions.txt and staging evidence; determine effective permissions and whether trusted consumption respects the intended boundary.",
        "Review updater_endpoint_candidates.txt and updater_runtime_activity.txt; validate server authentication, transport and package authenticity using approved tools.",
        "Evaluate applicable rollback/version policy using authorized builds and documented recovery behavior. Record each objective independently; an unobserved update workflow remains untested."]),
}
MERGED_PURPOSES = {
    "TC-DL-001": ("Review missing DLL search locations and actual loaded modules for unintended lower-trust control over code trusted by the application.",
                  "An untrusted actor can influence code loaded by a more trusted application process."),
    "TC-NW-001": ("Map network exposure and assess authorization at application-owned localhost services and other relevant interfaces.",
                  "Unintended network exposure or missing service authorization allows unauthorized access to sensitive operations."),
    "TC-IP-001": ("Review named pipes and other applicable IPC permissions, caller identity and authorization across local trust boundaries.",
                  "A lower-trust caller can access data or perform privileged operations through an IPC interface."),
    "TC-UP-001": ("Review update execution trust, package authenticity, staging permissions, endpoint and transport security, and rollback policy.",
                  "Untrusted content or a lower-trust actor can influence privileged updates or bypass the intended update trust policy."),
}
def consolidated_cases():
    result=[]
    for case in TEST_CASES:
        identifier=case["id"]
        if identifier in RETIRED:
            continue
        copy=dict(case)
        if identifier in UPDATES:
            copy["title"], copy["how"]=UPDATES[identifier]
        if identifier in MERGED_PURPOSES:
            copy["procedure"], copy["vulnerable"] = MERGED_PURPOSES[identifier]
        result.append(copy)
    return result
