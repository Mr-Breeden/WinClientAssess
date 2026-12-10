"""Offline V6 coverage index: collection is not proof of a completed security test."""
from utils.assessment_layout import artifact_path
from modules.security_review import read_source, number

# Duplicate source number 2.8 is retained with distinct stable internal keys.
ACTIVITIES = (
    ("1.1","Installer Package Extraction & Deployment Mechanics","Installer Extraction",("installer_extraction.txt","installer_technology.txt"),"TC-MS-001 / TC-SG-001","Nested resources and custom-action security remain conditional."),
    ("1.2","Architecture, Compiler, and Dependency Mapping","PE Security Review",("binary_security_review.txt","application_profile.txt","component_lifecycle_review.txt"),"TC-PE-001 / TC-AS-001","Not a comprehensive dependency CVE/SBOM or compiler audit."),
    ("1.3","Binary Mitigation Flag Audit","PE Security Review",("binary_security_review.txt",),"TC-PE-001","Header metadata is not runtime enforcement; independent CFG/SafeSEH verification may be needed."),
    ("1.4","Ambient OSINT & Metadata String Extraction","Secrets Review",("secrets_review.txt",),"TC-CF-001 / TC-AS-001","No complete endpoint, PDB or public OSINT inventory."),
    ("2.1","Decompilation & Source Code Reconstruction",".NET Detection / Source Review",("dotnet_source_review.txt",),"TC-AS-001","Bounded managed decompilation; native/other language reverse engineering remains manual."),
    ("2.2","Hardcoded Secrets & Cryptographic Parameter Audit","Secrets Review",("secrets_review.txt","configuration_review.txt","dotnet_source_review.txt"),"TC-CF-001 / TC-AS-001","No comprehensive cryptographic data-flow/IV/salt audit."),
    ("2.3","Plaintext Configuration File Audit","Configuration Review",("configuration_review.txt","local_storage_review.txt"),"TC-CF-001 / TC-LS-001","Sensitive content and effective access require validation."),
    ("2.4","Local Storage Access Control Lists (ACL) Auditing","Local Storage Review",("local_storage_review.txt","permissions_review.txt"),"TC-LS-001 / TC-FS-001","Bounded, attributed ACLs; no effective user-token proof."),
    ("2.5","Windows Registry Key Auditing","Test Case Generation",("registry_acl_review.txt","registry_changes.txt"),"TC-RG-001","Added-key ACL review, not a complete value or registry-view audit."),
    ("2.6","Flat Log & Error Dumps","Local Storage Review",("local_storage_review.txt","runtime_secrets_review.txt"),"TC-LS-001","Sensitive name indicators; no comprehensive PII/dump inspection."),
    ("2.7","Local SQLite/Embedded Databases","Local Storage Review",("local_storage_review.txt",),"TC-LS-001","Schema-only indicators; row sensitivity and encryption not established."),
    ("2.8a","Binary Patching & Application Reassembly Verification",None,(),"TC-AS-001","Manual controlled application integrity/authorization testing."),
    ("2.8b","Two-Tier Architecture Assessment & Direct Data Exposure",".NET Detection / Source Review",("dotnet_source_review.txt","secrets_review.txt"),"TC-AS-001","Connection/query indicators; direct database trust and authorization not established."),
    ("3.1","Live Application Activity & Process Monitoring","Procmon Analysis",("procmon_summary.txt","dll_search_review.txt"),"Guided Runtime Observation / TC-DL-001","Only captured workflow/events; not exhaustive."),
    ("3.2","Graphical User Interface (GUI) Control Manipulation & Logic Bypasses",None,(),"TC-AS-001","Manual application authorization test."),
    ("3.3","Volatile Runtime Memory Auditing & Memory Dumping",None,(),"TC-AS-001","No process memory collection; runtime_secrets_review.txt is not a memory dump."),
    ("3.4","Active Process Debugging & Memory Patching",None,(),"TC-AS-001 / TC-MC-001","Optional instrumentation guidance; no automatic debugger attachment or patching."),
    ("3.5","Inter-Process Communication (IPC) Access Control & Security Auditing","IPC / Named Pipe Review",("ipc_review.txt","named_pipe_permissions.txt"),"TC-IP-001","Application protocol, caller authorization and COM/RPC coverage remain limited."),
    ("4.1","Network Port & Core Infrastructure Assessment","Network Surface Review",("network_surface_review.txt",),"TC-NW-001","Local socket/endpoint metadata only; external scanning requires separate scope."),
    ("4.2","Raw Traffic Capture & Encryption Baseline",None,(),"TC-NW-001","External packet capture and transport analysis required."),
    ("4.3","Intercepting Proxy Hooking & Routing Configuration",None,(),"TC-AS-001","Manual approved proxy setup and analysis."),
    ("4.4","Non-Proxy-Aware Application Interception",None,(),"TC-AS-001","Manual technology-specific authorized interception."),
    ("4.5","Interception of Proprietary Binary & Custom Protocols",None,(),"TC-AS-001","Manual approved protocol analysis."),
    ("4.6","Backend API Security & Business Logic Tampering",None,(),"TC-AS-001","Manual application-specific authentication, authorization and logic tests."),
)

def write_coverage(root, module_status, capabilities, review):
    lines=["WCA - V6 METHODOLOGY COVERAGE", "24 activities; source numbering 2.8a/2.8b disambiguates two 2.8 headings.",
           "This is an automatically generated coverage index, not an additional checklist or completed-test attestation.",
           "A supporting report can be empty, incomplete or scoped; validation and manual objectives remain separate.", ""]
    for key,title,module,sources,owner,limits in ACTIVITIES:
        available=[name for name in sources if read_source(root,name)]
        status=(module_status or {}).get(module,{})
        if key=="2.5":
            checked=(review.get("TC-RG-001") or {}).get("reviewed")
            status={"status":"PASS" if checked is not None and capabilities.get("installed_state") else "SKIPPED",
                    "coverage_gap":True}
        if module is None:
            state="MANUAL / EXTERNAL TOOL REQUIRED"
        elif status.get("status") not in ("PASS","WARN") or not available:
            state="COLLECTION UNAVAILABLE / NOT ESTABLISHED"
        elif status.get("coverage_gap"):
            state="PARTIAL EVIDENCE / KNOWN COVERAGE GAP"
        else:
            state="SUPPORTING EVIDENCE COLLECTED / VALIDATION REQUIRED"
        lines.extend([f"[V6-{key}] {title}", "  State: "+state, "  Related review: "+owner,
                      "  Available supporting evidence: "+(", ".join(available) or "None"),
                      "  Remaining work: "+limits,""])
    artifact_path(root,"methodology_coverage.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
