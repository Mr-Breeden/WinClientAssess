"""RC4 local evidence triage. Review points are not findings or effective access.

Parse only assessment-owned derived evidence, reuse collectors and retain source
record identifiers. No AI, network requests, payload mutation or credential values.
"""
from __future__ import annotations

import ntpath
import re
from pathlib import Path

from utils.assessment_layout import artifact_path
from utils.privacy import sanitize_report_text
from utils.powershell import run_powershell_json

REPORT = "automated_security_review.txt"
MAX_SOURCE = 32 * 1024 * 1024
MAX_REGISTRY = 1000
MAX_PREVIEW = 100
BROAD = {"everyone", "authenticated users", "nt authority\\authenticated users",
         "builtin\\users", "interactive", "nt authority\\interactive",
         "s-1-1-0", "s-1-5-11", "s-1-5-32-545", "s-1-5-4"}
WRITE = {"fullcontrol", "modify", "write", "writeandexecute", "writedata",
         "appenddata", "createfiles", "createdirectories", "writeattributes",
         "writeextendedattributes", "delete", "deletesubdirectoriesandfiles",
         "changepermissions", "takeownership", "setvalue", "createsubkey", "writekey"}
READ = {"fullcontrol", "modify", "read", "readandexecute", "readdata", "listdirectory",
        "queryvalues", "readkey"}
EXECUTE = {"fullcontrol", "modify", "readandexecute", "writeandexecute",
           "executeFile".lower(), "traverse"}
SENSITIVE_KEY = re.compile(r"(?i)\\(?:run(?:once)?|services|clsid|inprocserver32|localserver32|image file execution options|silentprocessexit|environment|shell\\open\\command|updaters?|credentials?|security|authentication)(?:\\|$)")
CODE_EXTS = {".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".msi",
             ".config", ".ini", ".json", ".xml", ".yaml", ".yml", ".toml", ".cfg",
             ".conf", ".db", ".sqlite", ".sqlite3"}
REFERENCES = {
    "TC-SG-001": "https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-authenticodesignature",
    "TC-MS-001": "https://learn.microsoft.com/windows/win32/msi/custom-actions",
    "TC-PE-001": "https://learn.microsoft.com/windows/win32/secbp/control-flow-guard",
    "TC-CF-001": "https://cwe.mitre.org/data/definitions/798.html",
    "TC-LS-001": "https://cwe.mitre.org/data/definitions/312.html",
    "TC-FS-001": "https://learn.microsoft.com/sysinternals/downloads/accesschk",
    "TC-RG-001": "https://learn.microsoft.com/windows/win32/sysinfo/registry-key-security-and-access-rights",
    "TC-SV-001": "https://learn.microsoft.com/windows/win32/services/service-security-and-access-rights",
    "TC-TS-001": "https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-start-page",
    "TC-PB-001": "https://cwe.mitre.org/data/definitions/269.html",
    "TC-DR-001": "https://learn.microsoft.com/windows-hardware/drivers/driversecurity/driver-security-checklist",
    "TC-DL-001": "https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-search-order",
    "TC-AR-002": "https://cwe.mitre.org/data/definitions/78.html",
    "TC-MC-001": "https://learn.microsoft.com/windows-hardware/drivers/debugger/",
    "TC-NW-001": "https://owasp.org/www-project-web-security-testing-guide/",
    "TC-IP-001": "https://learn.microsoft.com/windows/win32/ipc/named-pipe-security-and-access-rights",
    "TC-UP-001": "https://cwe.mitre.org/data/definitions/494.html",
    "TC-AS-001": "https://owasp.org/www-project-web-security-testing-guide/",
}


def clean(value):
    # Single-line presentation prevents untrusted evidence forging section markers.
    return " ".join(sanitize_report_text(str(value or "")).split())[:1600]


def read_source(root, name):
    path = artifact_path(root, name)
    if not path.is_file() or path.is_symlink():
        return ""
    try:
        if path.stat().st_size > MAX_SOURCE:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def number(body, label):
    match = re.search(r"(?m)^\s*" + re.escape(label) + r"\s*:\s*(\d+)\b", body)
    return int(match.group(1)) if match else None


def field(body, label):
    match = re.search(r"(?m)^[ \t]*" + re.escape(label) + r"[ \t]*:[ \t]*(.*?)[ \t]*$", body)
    return clean(match.group(1)) if match else ""


def blocks(body, prefix):
    pattern = re.compile(r"(?m)^\[(" + re.escape(prefix) + r"-\d+)\][ \t]*(.*)$")
    matches = list(pattern.finditer(body))
    for i, match in enumerate(matches):
        chunk = body[match.end():matches[i+1].start() if i+1 < len(matches) else len(body)]
        yield match.group(1), clean(match.group(2)), chunk


def grant(ace):
    """Recognize exact broad identities and rights; never infer effective access."""
    if str(ace.get("Type", "")).casefold() != "allow":
        return None
    if str(ace.get("Propagation", "")).casefold() == "inheritonly":
        return None
    identity = str(ace.get("Identity", "")).strip().casefold()
    sid = str(ace.get("SID", "")).strip().casefold()
    if identity not in BROAD and sid not in BROAD:
        return None
    rights = {re.sub(r"[^a-z0-9]", "", v.lower()) for v in str(ace.get("Rights", "")).split(",")}
    read = bool(rights & READ)
    write = bool(rights & WRITE)
    execute = bool(rights & EXECUTE)
    return (read, write, execute) if read or write or execute else None


def ace_text(ace):
    result = grant(ace)
    if not result:
        return ""
    return "{} | {} | observed grant: read={} write/control={} execute/traverse={}".format(
        clean(ace.get("Identity")), clean(ace.get("Rights")), *("yes" if v else "not identified" for v in result))


def point(source, record, target, reason, evidence=""):
    return {"source": source, "record": clean(record), "target": clean(target),
            "reason": clean(reason), "evidence": clean(evidence)}


def result(check, limits, sources, points=(), reviewed=None, unavailable=None, omitted=None):
    return {"check": check, "limits": limits, "sources": list(sources),
            "points": list(points), "reviewed": reviewed, "unavailable": unavailable, "omitted": omitted}


def _acl_report_aces(body):
    # The report renders broad grants twice. Inspect only the complete ACL.
    tail = body.partition("All ACL Entries")[2]
    for match in re.finditer(r"(?m)^\s*Identity\s*:\s*(.*?)\s*$\n\s*Rights\s*:\s*(.*?)\s*$\n\s*Type\s*:\s*(.*?)\s*$", tail):
        yield dict(zip(("Identity", "Rights", "Type"), match.groups()))


def filesystem(body):
    points, examined, unavailable = [], 0, 0
    for rid, label, chunk in blocks(body, "ACL"):
        path = field(chunk, "Path")
        if not path:
            continue
        if field(chunk, "Exists").lower() != "true" or field(chunk, "ACL Error") or not list(_acl_report_aces(chunk)):
            unavailable += 1
            continue
        examined += 1
        # User-owned ordinary data is not independently suspicious. Broad
        # grants on security-relevant targets and application directories warrant
        # contextual review, even when no privileged consumer is known.
        if not path or not (ntpath.splitext(path)[1].lower() in CODE_EXTS or "directory" in label.lower()
                            or "scope root" in label.lower() or "service" in label.lower() or "task" in label.lower()):
            continue
        hits = [ace_text(a) for a in _acl_report_aces(chunk) if grant(a) and grant(a)[1]]
        if hits:
            points.append(point("permissions_review.txt", rid, path,
                                "Broad modification/control grant on a security-relevant path; verify ownership, deny ACEs and effective access.",
                                "; ".join(hits)))
    return result("Inspect collected application-scoped filesystem ACLs for broad write, deletion, ownership or ACL control.",
                  "ACL grants are not effective permissions. Ordinary read/execute and expected private user data are not defects. Snapshot attribution and candidate limits apply; not all installed files were ACL-queried.",
                  ("permissions_review.txt", "filesystem_changes.txt", "installed_files.txt", "installed_directories.txt"),
                  points, examined if body else None, unavailable if body else None, number(body, "Unreviewed due to candidate cap"))


def storage(body):
    points, reviewed, unavailable = [], 0, 0
    for rid, path, chunk in blocks(body, "STORE"):
        # Stop before registry and POI sections, which must not be attributed to the last file.
        chunk = re.split(r"(?m)^\[(?:REGSTORE|POI-LS)-\d+\]", chunk, maxsplit=1)[0]
        indicators = number(chunk, "Sensitive indicators") or 0
        for label in ("File", "Parent"):
            actual = field(chunk, label + " Path") or path
            if not field(chunk, label + " ACL Status").startswith("COLLECTED"):
                unavailable += 1
                continue
            reviewed += 1
            for m in re.finditer(r"(?m)^\s*" + label + r" ACE: (.*?) \| (.*?) \| (.*?) \| (.*?)$", chunk):
                ace = dict(zip(("Identity", "Rights", "Type", "Inherited"), m.groups()))
                rights = grant(ace)
                if not rights:
                    continue
                shared = bool(re.search(r"(?i)\\(?:programdata|program files(?: \(x86\))?|users\\public)\\", actual))
                sensitive = indicators > 0 or ntpath.splitext(path)[1].lower() in CODE_EXTS
                if (rights[0] and indicators and label == "File") or (rights[1] and (sensitive or shared)):
                    points.append(point("local_storage_review.txt", rid, actual,
                                        "Broad access to sensitive-looking storage or its parent; establish intended access and trusted use.",
                                        ace_text(ace)))
    for rid, path, chunk in blocks(body, "POI-LS"):
        if field(chunk, "Area").casefold() == "registry":
            points.append(point("local_storage_review.txt", rid, path,
                                "Sensitive-looking registry name; actual value and effective access are unverified."))
    # Group identical file/parent + principal observation instead of duplicating it.
    unique = { (p["target"].casefold(), p["reason"], p["evidence"]): p for p in points }
    return result("Review collected local file and parent ACLs, sensitive field names and SQLite schema indicators.",
                  "Read/execute alone is normally expected. Directory execute means traversal. No database rows or registry secret values were collected. Deny and inheritance rules, cross-user access and actual sensitive content require validation.",
                  ("local_storage_review.txt", "runtime_secrets_review.txt", "configuration_review.txt"), unique.values(),
                  reviewed if body else None, unavailable if body else None, number(body, "Files omitted by safety limit"))


def registry_path(raw):
    # Accept only explicit, local registry hives and literal subkeys from the differential.
    if len(raw) > 900:
        return ''
    match = re.fullmatch(r"(?:Registry::)?(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM:?|HKCU:?)\\([^\r\n\x00]+)", raw, re.I)
    if not match:
        return ""
    hive = "HKEY_LOCAL_MACHINE" if match.group(1).upper().startswith(("HKLM", "HKEY_LOCAL_MACHINE")) else "HKEY_CURRENT_USER"
    return "Registry::" + hive + "\\" + match.group(2)


def registry_acl(paths):
    """Read-only batched Get-Acl on literal keys; no registry value contents."""
    output = {}
    for start in range(0, len(paths), 20):
        batch = paths[start:start+20]
        quoted = ",".join("'" + p.replace("'", "''") + "'" for p in batch)
        script = "$paths=@(" + quoted + ")\n" + r"""
$ErrorActionPreference='Stop'
foreach($p in $paths) {
  try {
    $a=Get-Acl -LiteralPath $p -ErrorAction Stop
    $aces=@($a.Access | ForEach-Object {
      $sid=''
      try {$sid=[string]$_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])} catch {}
      [PSCustomObject]@{Identity=[string]$_.IdentityReference; SID=$sid; Rights=[string]$_.RegistryRights;
        Type=[string]$_.AccessControlType; Inherited=[bool]$_.IsInherited; Propagation=[string]$_.PropagationFlags}
    })
    [PSCustomObject]@{Path=$p;Access=$aces;Available=$true}
  } catch {[PSCustomObject]@{Path=$p;Available=$false;Access=@()}}
}
"""
        data, _ = run_powershell_json(script, timeout=120)
        for row in ([data] if isinstance(data, dict) else data if isinstance(data, list) else []):
            if isinstance(row, dict) and row.get("Path") in batch:
                output[row["Path"]] = row
    return output


def registry(root, body, storage_body, enabled, collector=None):
    paths = {}
    local = {registry_path(p).casefold() for _, p, _ in blocks(storage_body, "REGSTORE") if registry_path(p)}
    for match in re.finditer(r"(?m)^\[\d+\]\s+\+\s+(.*?)\s*$", body):
        path = registry_path(match.group(1))
        if path:
            paths.setdefault(path.casefold(), path)
    # Include observed storage keys only if they were present in the key differential.
    selected = sorted(paths.values(), key=lambda p: (not bool(SENSITIVE_KEY.search(p)), p.casefold() not in local, not p.lower().startswith("registry::hkey_local_machine"), p.casefold()))[:MAX_REGISTRY]
    if enabled and selected:
        mapping = (collector or registry_acl)(selected)
    else:
        mapping = {}
    points, reviewed, missing = [], 0, 0
    lines = ["WCA - REGISTRY ACL REVIEW", "Read-only key ACLs; no values collected. Current collector identity and registry view only.",
             "Differential paths may include unrelated host changes; target attribution and effective access require validation.",
             "Added local hive keys recognized: " + str(len(paths)),
             "Keys selected: " + str(len(selected)), "Omitted by limit: " + str(len(paths)-len(selected)), ""]
    for i, path in enumerate(selected, 1):
        rid = "RGACL-%04d" % i
        row = mapping.get(path, {})
        available = row.get("Available") is True
        lines.extend(["[" + rid + "] " + clean(path), "  ACL status: " + ("COLLECTED" if available else "UNAVAILABLE")])
        if not available:
            missing += 1
            continue
        reviewed += 1
        entries = row.get("Access") or []
        if isinstance(entries, dict):
            entries = [entries]
        broad = []
        for ace in entries:
            if not isinstance(ace, dict):
                continue
            lines.append("  ACE: " + clean(ace.get("Identity")) + " | " + clean(ace.get("Rights")) + " | " + clean(ace.get("Type")))
            if grant(ace) and grant(ace)[1]:
                broad.append(ace_text(ace))
        if broad and (SENSITIVE_KEY.search(path) or (path.casefold() in local and path.lower().startswith("registry::hkey_local_machine"))):
            points.append(point("registry_acl_review.txt", rid, path,
                                "Broad key modification/control grant in machine-wide or security-relevant registry location; target ownership and actual trusted use remain unverified.",
                                "; ".join(broad)))
    if enabled and body:
        artifact_path(root, "registry_acl_review.txt").write_text("\n".join(lines)+"\n", encoding="utf-8")
    return result("Prioritize security-relevant added registry keys and query their DACLs in batches; flag machine-wide target-associated keys or sensitive key families.",
                  "Added keys only; no complete registry value differential, other-user HKCU or alternate view coverage. Routine per-user keys are not weaknesses. Confirm target attribution and deny/inheritance/effective access.",
                  ("registry_acl_review.txt", "registry_changes.txt", "install_changes.txt", "persistence_review.txt", "attack_surface_correlations.txt"),
                  points, reviewed if body else None, missing if body else None, len(paths)-len(selected) if body else None)


def memory(root, body):
    rows, points, unavailable = [], [], 0
    for rid, path, chunk in blocks(body, "PE"):
        if field(chunk, "Error").casefold() not in ("none", ""):
            unavailable += 1
            continue
        if field(chunk, ".NET").lower() != "false":
            continue
        imports = field(chunk, "Memory-sensitive imports")
        flags = ", ".join(x + "=" + (field(chunk, x) or "unknown") for x in ("ASLR", "DEP/NX", "CFG"))
        rows.append((rid, path, flags, imports))
        if imports and imports != "Unavailable":
            points.append(point("memory_security_review.txt", rid, path,
                                "Memory-sensitive imported function reference; validate actual reachability and bounds checking.",
                                imports))
    lines = ["WCA - NATIVE MEMORY SECURITY REVIEW", "Native PE candidates: " + str(len(rows)),
             "PE parse errors (native classification unavailable): " + str(unavailable),
             "Native candidates with memory-sensitive imports: " + str(len(points)),
             "Runtime crash/exception and process-memory inspection: NOT COLLECTED.",
             "Import names and mitigation metadata are not memory corruption. TC-PE-001 owns mitigation validation.",
             "Mixed-mode binaries and statically linked/inlined calls may not be represented by this inventory.", ""]
    for rid, path, flags, imports in rows:
        lines.extend(["["+rid+"] "+path, "  Mitigation header metadata: "+flags,
                      "  Memory-sensitive imports: "+(imports or "None identified in parsed import metadata"), ""])
    if body:
        artifact_path(root, "memory_security_review.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
    return result("Reuse native PE classification and allowlisted memory-sensitive import references.",
                  "No debugger, crash collection, fuzzing or memory inspection was performed. Import use, reachable input and security impact require independent testing.",
                  ("memory_security_review.txt", "binary_security_review.txt", "advanced_instrumentation_plan.txt"), points,
                  len(rows) if body else None, unavailable if body else None)


def poi_points(body, filename, prefix, reason, keys=()):
    out = []
    for rid, title, chunk in blocks(body, prefix):
        evidence = "; ".join(k+": "+field(chunk,k) for k in keys if field(chunk,k))
        out.append(point(filename, rid, title or field(chunk,"Path") or field(chunk,"Component"), reason, evidence))
    return out


def privilege(body):
    # Retain residual correlations only. Service/task correlations are owned by
    # the component-specific reviews; startup correlations belong to registry.
    points = []
    for rid, title, chunk in blocks(body, "POI-PB"):
        owner = {"service":"TC-SV-001","scheduled task":"TC-TS-001","hklm startup":"TC-RG-001"}.get(field(chunk,"Component Type").lower())
        if not owner:
            points.append(point("privilege_boundary_review.txt", rid, field(chunk,"Path") or title,
                                field(chunk,"Issue") or "Additional correlated boundary", field(chunk,"Execution Context")))
    return result("Identify residual cross-component privilege correlations not owned by service, task or registry review.",
                  "Broad write by itself is not a privilege boundary. Component-owned correlations remain in the original report and their primary review.",
                  ("privilege_boundary_review.txt", "permissions_review.txt"), points, number(body,"Correlated review points"))


def component(body, privilege_body, prefix, filename, kind, count_label):
    points = []
    for rid, title, chunk in blocks(privilege_body, "POI-PB"):
        if field(chunk,"Component Type").casefold() == kind.casefold():
            points.append(point("privilege_boundary_review.txt", rid, field(chunk,"Path") or title,
                                field(chunk,"Issue"), field(chunk,"Execution Context")))
    # Independent object configuration checks remain even without a correlated POI.
    seen = set()
    for rid, title, chunk in blocks(body, prefix):
        if rid in seen or "|" in title:
            continue
        seen.add(rid)
        labels = ("Executable broad-write ACEs", "Parent broad-write ACEs", "Create-file ACEs") if kind=="Service" else ("Executable broad-write", "Parent broad-write", "Working-dir broad-write")
        matches = [(label, int(n)) for label in labels for n in re.findall(r"(?m)^\s*"+re.escape(label)+r"\s*:\s*(\d+)",chunk) if int(n)>0]
        if kind=="Service":
            # Inspect only DACL allow ACEs for broad trustee aliases and
            # service configuration/ownership control rights. Other SDDL
            # forms and effective access require independent validation.
            descriptor=chunk.partition("SERVICE SECURITY DESCRIPTOR (SDDL)")[2].partition("UNQUOTED SERVICE PATH CANDIDATES")[0]
            dacl=re.search(r"D:([\s\S]*?)(?:S:|$)",descriptor)
            if dacl:
                for ace in re.findall(r"\(([^()]*)\)",dacl.group(1)):
                    parts=ace.split(";")
                    if len(parts)!=6 or parts[0]!="A" or "IO" in parts[1] or parts[5] not in {"WD","AU","BU","IU","AN","S-1-1-0","S-1-5-11","S-1-5-32-545"}:
                        continue
                    rights=set(re.findall(r"..",parts[2]))
                    if rights & {"DC","WD","WO","GA","GW"}:
                        points.append(point(filename,rid,title,"Service object DACL includes broad configuration or ownership-control rights.",
                                            "Trustee="+parts[5]+"; rights="+parts[2]))
        if matches and not any(field(chunk,"Executable") and p["target"].casefold()==field(chunk,"Executable").casefold() for p in points):
            points.append(point(filename,rid,title,"Component references broad-write capable resources; verify execution privilege and effective access.",
                                "; ".join(k+"="+str(v) for k,v in matches)))
    return result("Correlate component execution context with executable, directory and action ACL indicators.",
                  "Object ACL/SDDL and actual trust/consumption need independent validation; no mutation or privileged execution was attempted.",
                  (filename,"privilege_boundary_review.txt","permissions_review.txt"),points,number(body,count_label))


def run_security_review(root, mode, capabilities, *, collector=None):
    """Generate an immutable-to-testers, TXT-only local review and per-case summary."""
    root = Path(root)
    cache = {}
    def get(name):
        if name not in cache:
            cache[name] = read_source(root,name)
        return cache[name]
    out = {}
    pe, ls, pb = get("binary_security_review.txt"), get("local_storage_review.txt"), get("privilege_boundary_review.txt")
    out["TC-FS-001"] = filesystem(get("permissions_review.txt"))
    out["TC-LS-001"] = storage(ls)
    out["TC-RG-001"] = registry(root,get("registry_changes.txt"),ls, mode=="full" and bool(capabilities.get("installed_state")),collector)
    # Route correlated startup observations with their primary registry review.
    out["TC-RG-001"]["points"].extend(point("privilege_boundary_review.txt",rid,field(chunk,"Path"),field(chunk,"Issue"),field(chunk,"Execution Context"))
        for rid, title, chunk in blocks(pb,"POI-PB") if field(chunk,"Component Type")=="HKLM Startup")
    out["TC-MC-001"] = memory(root,pe)
    out["TC-PB-001"] = privilege(pb)
    out["TC-SV-001"] = component(get("services_review.txt"),pb,"SVC","services_review.txt","Service","New services")
    out["TC-TS-001"] = component(get("scheduled_tasks_review.txt"),pb,"TASK","scheduled_tasks_review.txt","Scheduled Task","New scheduled tasks")
    dll = get("dll_search_review.txt")
    module = get("runtime_module_boundary.txt")
    out["TC-DL-001"] = result("Identify target-scoped missing-library and actually loaded-module trust observations.",
        "Missing lookups do not establish loading. Location hints do not establish effective rights; runtime capture and retained-event limits apply.",
        ("dll_search_review.txt","procmon_missing_dlls.txt","runtime_module_boundary.txt","procmon_loaded_images.txt","runtime_loaded_dlls.txt"),
        poi_points(dll,"dll_search_review.txt","POI-DL","Missing DLL in broad-write or likely user-controlled search location.",
                   ("Confidence","Search Directory","Missing DLL","Privileged Context","ACL Available","Broad Write ACE Count","Occurrences"))+
        poi_points(module,"runtime_module_boundary.txt","POI-AR","Observed loaded module at a potentially untrusted location.",("Confidence","Privileged Context","Issue","Location Category")),
        number(dll,"Unique missing DLL lookups"),number(dll,"ACL unavailable lookups"))
    child = get("runtime_child_processes.txt")
    out["TC-AR-002"] = result("Correlate observed child processes, execution utilities and privilege hints.",
        "No argument/input control, caller authorization or exploitability is inferred.",
        ("runtime_child_processes.txt","procmon_process_activity.txt","advanced_instrumentation_plan.txt"),
        poi_points(child,"runtime_child_processes.txt","POI-AR","Child execution requires trust and input-control review.",("Confidence","Privileged Parent","Issue")),number(child,"Child-process events"))
    nw = get("network_surface_review.txt")
    out["TC-NW-001"] = result("Prioritize attributed listening and bound endpoints, including localhost services.",
        "Socket metadata does not establish reachability, protocol, encryption or authorization; no remote probing performed.",
        ("network_surface_review.txt","localhost_service_candidates.txt","target_firewall_rules.txt"),
        poi_points(nw,"network_surface_review.txt","POI-NW","Listener/bound endpoint requires exposure and authorization review.",("Confidence","Bind Scope","Privileged Context")),number(nw,"Listening/bound endpoints"))
    ipc = get("ipc_review.txt")
    out["TC-IP-001"] = result("Prioritize broad-access named pipe observations and target-associated IPC objects.",
        "Pipe ACLs do not prove server authorization; COM/RPC coverage is limited to available handle/registration indicators.",
        ("ipc_review.txt","named_pipe_permissions.txt","named_pipe_inventory.txt"),
        poi_points(ipc,"ipc_review.txt","POI-IP","Broad pipe access requires caller authorization review.",("Confidence","Privileged Context","Reason")),number(ipc,"Target-associated pipe records"))
    up = get("updater_security_review.txt")
    out["TC-UP-001"] = result("Correlate updater candidates, package signing, staging, runtime and endpoint observations.",
        "Package-authenticity enforcement, staging timing, transport authentication and rollback behavior still require independent evaluation. No update executed by this review.",
        ("updater_security_review.txt","updater_components.txt","updater_signature_review.txt","updater_permissions.txt","updater_staging_review.txt","updater_endpoint_candidates.txt"),
        poi_points(up,"updater_security_review.txt","POI-UP","Updater trust observation requires validation.",("Confidence","Issue","Path")),number(get("updater_components.txt"),"Candidates"))
    secrets=get("secrets_review.txt")
    out["TC-CF-001"] = result("Triage redacted named-field, binary string and structured-key candidates.",
        "The dedicated indicator viewer is authoritative for exact source validation; no credential values reproduced here or service validity tested.",
        ("secrets_review.txt","configuration_review.txt","high_value_security_artifacts.txt"),
        [point("secrets_review.txt",rid,field(chunk,"File"),field(chunk,"Detection reason"),field(chunk,"Validation"))
         for rid,title,chunk in blocks(secrets,"SECRET") if "HIGH" in title or "MEDIUM" in title],number(secrets,"Potential matches"))
    out["TC-PE-001"] = result("Review parsed PE header mitigations; independent CFG instrumentation verification remains separate.",
        "Missing flags are defense-in-depth review points. Applicability varies by architecture and managed/native classification.",
        ("binary_security_review.txt",),
        [point("binary_security_review.txt",rid,path,"PE mitigation header indicator absent",
               ", ".join(x for x in ("ASLR","DEP/NX","CFG") if field(chunk,x).lower()=="false"))
         for rid,path,chunk in blocks(pe,"PE") if any(field(chunk,x).lower()=="false" for x in ("ASLR","DEP/NX","CFG"))],
         number(pe,"Files analyzed"),number(pe,"Files not analyzed"))
    sig=get("signature_review.txt"); status=field(sig,"Signature Status")
    out["TC-SG-001"]=result("Review supplied target Authenticode status and signer; MSIX manifest consistency is separate from signature trust.",
        "Only the supplied target signature was automatically checked. Missing or untrusted signature does not independently establish tampering.",
        ("signature_review.txt","package_manifest.txt"),
        [point("signature_review.txt","SIGNATURE","Supplied target","Non-valid Authenticode status",status)] if status and status.lower()!="valid" else [],
        1 if status else None)
    msi=get("msi_analysis.txt")
    custom=[]
    action_count=0
    # Only parse indexed CustomAction table rows. Never duplicate arguments or
    # source/target strings, which may contain sensitive MSI properties.
    for rid,title,chunk in blocks(msi,"CUSTOMACTION"):
        action_count+=1
        chunk=re.split(r"(?m)^\[[A-Z][A-Z0-9]+-\d+\]",chunk,maxsplit=1)[0]
        name=field(chunk,"Action") or rid
        try:
            flags=int(field(chunk,"Type"),0)
        except ValueError:
            continue
        if flags & 0x400 or flags & 0x800 or (flags & 0xF) in (1,2,5,6):
            custom.append(point("msi_analysis.txt",rid,name,"Deferred/non-impersonating or executable/script custom-action type requires context review.","Type="+str(flags)))
    out["TC-MS-001"]=result("Review retained MSI CustomAction types and available execution-sequence evidence.",
        "Flag matching identifies review targets, not actual elevation, execution reachability or influence. Rendered table limits apply.",
        ("msi_analysis.txt","installer_technology.txt"),custom,action_count if msi else None)
    drv=get("new_drivers.txt")
    out["TC-DR-001"]=result("Review new driver signature and broad modification indicators.",
        "Device-interface and IOCTL authorization require independent testing.",
        ("new_drivers.txt",),
        [point("new_drivers.txt",rid,title,"Driver ACL or signing state warrants review.",field(chunk,"Driver Path"))
         for rid,title,chunk in blocks(drv,"DRV") if (number(chunk,"Driver broad-write ACEs") or 0)>0 or (field(chunk,"Authenticode Status") and field(chunk,"Authenticode Status")!="Valid") or (number(chunk,"Parent broad-write ACEs") or 0)>0],
        number(drv,"New drivers"))
    out["TC-AS-001"]=result("Correlate available managed/native application context and source-review entry points.",
        "Application-specific authentication, authorization, cryptography, GUI, binary manipulation, memory exposure, transport and API testing remain tester-driven.",
        ("attack_surface_test_plan.txt","dotnet_source_review.txt","runtime_managed_context.txt","advanced_instrumentation_plan.txt","electron_security_review.txt","component_lifecycle_review.txt"))
    lines=["WCA - AUTOMATED SECURITY REVIEW (RC4)","Local deterministic triage; no AI or external requests.",
           "Counts describe the stated evidence units, not complete vulnerability coverage. No test disposition is automatically changed.",""]
    for case, item in out.items():
        available=[name for name in item["sources"] if artifact_path(root,name).is_file()]
        count=len(item["points"])
        if count:
            state="REVIEW REQUIRED"
        elif item["reviewed"] is None:
            state="SUPPORTING EVIDENCE ONLY / COVERAGE NOT ESTABLISHED" if available else "COLLECTION UNAVAILABLE"
        elif item["reviewed"] == 0:
            state="NO REVIEWED EVIDENCE UNITS"
        else:
            state="NO MATCHING INDICATORS IN REVIEWED EVIDENCE"
        if item["unavailable"] or item["omitted"]:
            state += " / INCOMPLETE COVERAGE"
        lines.extend(["CASE "+case, "State: "+state, "What WCA checked: "+item["check"],
                      "Reviewed evidence units: "+str(item["reviewed"] if item["reviewed"] is not None else "Not established"),
                      "Review points: "+str(count),
                      "Unavailable evidence units: "+str(item["unavailable"] if item["unavailable"] is not None else "Not established"),
                      "Omitted by known limit: "+str(item["omitted"] if item["omitted"] is not None else "Not established"),
                      "Coverage limitations: "+item["limits"],
                      "Reference: "+REFERENCES[case],
                      "Available evidence: "+(", ".join(available) or "None")])
        for p in item["points"]:
            lines.append("POINT: "+p["source"]+" ["+p["record"]+"] "+p["target"]+" | "+p["reason"]+(" | "+p["evidence"] if p["evidence"] else ""))
        lines.extend(["END CASE",""])
    artifact_path(root,REPORT).write_text("\n".join(lines)+"\n",encoding="utf-8")
    return out


def read_case_review(root, case):
    body=read_source(root,REPORT)
    match=re.search(r"(?m)^CASE "+re.escape(case)+r"\n([\s\S]*?)^END CASE$",body)
    if not match:
        return None
    lines=match.group(1).splitlines()
    summary=[line for line in lines if not line.startswith("POINT: ")]
    points=[line[7:] for line in lines if line.startswith("POINT: ")]
    return {"summary":summary,"points":points[:MAX_PREVIEW],"total":len(points),"report":REPORT}
