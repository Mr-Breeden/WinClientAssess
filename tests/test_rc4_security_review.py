"""RC4 regression fixtures: review, evidence gaps, consolidation and routing."""
import re
from pathlib import Path

from modules.security_review import (filesystem, storage, registry, grant,
    run_security_review, read_case_review, registry_path, field)
from modules.rc4_catalog import consolidated_cases, RETIRED
from modules.test_cases import generate_test_cases
from modules.methodology_coverage import ACTIVITIES
from utils.guided_review import _route_candidate
from utils.manual_test_workflow import _cases
from utils.assessment_layout import ensure_structured_layout

def test_acl_rights_independent_and_exact():
    assert grant({"Identity": "BUILTIN\\Users", "Rights": "Modify", "Type": "Allow"}) == (True, True, True)
    assert grant({"Identity": "Everyone", "Rights": "ReadAndExecute", "Type": "Allow"}) == (True, False, True)
    assert grant({"Identity": "Everyone", "Rights": "ChangePermissions", "Type": "Allow"}) == (False, True, False)
    assert grant({"Identity": "BUILTIN\\Users", "Rights": "Modify", "Type": "Deny"}) is None
    assert grant({"Identity": "Example\\UsersExtra", "Rights": "Modify", "Type": "Allow"}) is None
    assert grant({"Identity": "Everyone", "Rights": "Modify", "Type": "Allow", "Propagation": "InheritOnly"}) is None

def _acl(idx, rights, exists="True"):
    return f"""[ACL-{idx:03d}] Added security-relevant file
Path : C:\\Program Files\\Example\\file{idx}.dll
Exists : {exists}
All ACL Entries (1)
  [01]
       Identity : BUILTIN\\Users
       Rights   : {rights}
       Type     : Allow
       Inherited: True

"""

def test_filesystem_prioritizes_large_inventory():
    text = "Unreviewed due to candidate cap : 11\n" + "".join(_acl(i,"ReadAndExecute") for i in range(1,151))
    text += _acl(151,"Modify") + _acl(152,"Write","False")
    r=filesystem(text)
    assert r["reviewed"]==151 and r["unavailable"]==1 and r["omitted"]==11
    assert len(r["points"])==1 and "file151.dll" in r["points"][0]["target"]

def test_storage_only_suspicious_grants():
    text=r"""Target-associated files : 1
Files omitted by safety limit : 3
[STORE-001] C:\ProgramData\Example\config.json
  Sensitive indicators : 1
  File Path : C:\ProgramData\Example\config.json
  File ACL Status: COLLECTED
    File ACE: BUILTIN\Users | ReadAndExecute | Allow | True
  Parent Path: C:\ProgramData\Example
  Parent ACL Status: COLLECTED
    Parent ACE: BUILTIN\Users | Modify | Allow | True
"""
    r=storage(text)
    assert r["reviewed"]==2 and r["omitted"]==3 and len(r["points"])==2

def test_registry_acl_and_unknown_paths(tmp_path):
    data=r"""[0001] + HKEY_LOCAL_MACHINE\SOFTWARE\Example\Updater
[0002] + HKEY_LOCAL_MACHINE\SOFTWARE\Example\Authentication
[0003] + HKEY_CURRENT_USER\SOFTWARE\Example
[0004] + HKEY_USERS\Other\Software\Example
"""
    def collector(paths):
        assert len(paths)==3 and all(p.startswith("Registry::HKEY_") for p in paths)
        return {p: {"Available": True,"Access": [{"Identity":"Everyone","Rights":"SetValue","Type":"Allow"}]}
                for p in paths if "Authentication" not in p}
    r=registry(tmp_path,data,"",True,collector)
    assert r["reviewed"]==2 and r["unavailable"]==1 and len(r["points"])==1
    assert "Updater" in r["points"][0]["target"]
    assert "Other" not in (tmp_path/"registry_acl_review.txt").read_text()
    assert not registry_path("HKLM:\\x\nInjected")

def test_memory_report_and_empty_fields(tmp_path):
    assert field("Memory-sensitive imports:\nOther: yes","Memory-sensitive imports")==""
    (tmp_path/"binary_security_review.txt").write_text(
        "[PE-0001] C:\\Example\\one.dll\n.NET: False\nASLR: True\nDEP/NX: True\nCFG: True\nError: None\nMemory-sensitive imports: strcpy\n"
        "[PE-0002] C:\\Example\\two.dll\n.NET: False\nASLR: True\nError: None\nMemory-sensitive imports:\n"
        "[PE-0003] C:\\Example\\three.dll\n.NET: True\nError: None\nMemory-sensitive imports: memcpy\n")
    r=run_security_review(tmp_path,"static",{})
    assert r["TC-MC-001"]["reviewed"]==2 and len(r["TC-MC-001"]["points"])==1
    report=(tmp_path/"memory_security_review.txt").read_text()
    assert "NOT COLLECTED" in report and "three.dll" not in report
    assert read_case_review(tmp_path,"TC-MC-001")["total"]==1

def test_consolidated_catalog_and_v6_mapping(tmp_path):
    reports,working=ensure_structured_layout(tmp_path)
    for name in ("signature_review.txt","binary_security_review.txt","configuration_review.txt",
                 "secrets_review.txt","high_value_security_artifacts.txt","attack_surface_test_plan.txt"):
        (reports/name).write_text("Fixture evidence\n")
    (reports/"signature_review.txt").write_text("Signature Status : Valid\n")
    result=generate_test_cases(tmp_path,"static",".exe",{},consolidated=True,
                               module_status={"Digital Signature Review":{"status":"PASS"}})
    assert result["status"]=="PASS"
    assert len(consolidated_cases())==17
    assert not set(RETIRED)&{c["id"] for c in consolidated_cases()}
    cases=_cases(tmp_path)
    assert {c["id"] for c in cases}=={"TC-SG-001","TC-PE-001","TC-CF-001","TC-MC-001","TC-AS-001"}
    assert all(c["consolidated"] for c in cases)
    assert len(ACTIVITIES)==24
    report=(reports/"methodology_coverage.txt").read_text()
    assert len(re.findall(r"(?m)^\[V6-",report))==24
    assert "MANUAL / EXTERNAL TOOL REQUIRED" in report
    assert "COLLECTION UNAVAILABLE / NOT ESTABLISHED" in report

def test_rc4_routing_and_historical_compatibility(tmp_path):
    reports,_=ensure_structured_layout(tmp_path)
    (reports/"test_cases.txt").write_text("Catalog: RC4 CONSOLIDATED\n[ ] TC-FS-001 - FS\n[ ] TC-SV-001 - Service\n[ ] TC-PB-001 - PB\n[ ] TC-RG-001 - Registry\n")
    assert _route_candidate(tmp_path,"Permissions Review","2 paths","Broad write")[0]==["TC-FS-001"]
    assert _route_candidate(tmp_path,"Privilege Boundary Review","Test","Component Type: Service")[0]==["TC-SV-001"]
    assert _route_candidate(tmp_path,"Privilege Boundary Review","Test","Component Type: HKLM Startup")[0]==["TC-RG-001"]
    (reports/"test_cases.txt").write_text("[ ] TC-PB-001 - PB\n[ ] TC-FS-001 - FS\n")
    assert _route_candidate(tmp_path,"Permissions Review","2 paths","Broad write")[0][0]=="TC-PB-001"

def test_review_fingerprint_changes(tmp_path):
    reports,_=ensure_structured_layout(tmp_path)
    (reports/"test_cases.txt").write_text("Catalog: RC4 CONSOLIDATED\n[ ] TC-FS-001 - FS\nProcedure:\nReview\n")
    path=reports/"automated_security_review.txt"
    path.write_text("CASE TC-FS-001\nReview points: 1\nEND CASE\n")
    a=_cases(tmp_path)[0]["fingerprint"]
    path.write_text("CASE TC-FS-001\nReview points: 2\nEND CASE\n")
    assert _cases(tmp_path)[0]["fingerprint"]!=a


def test_consolidated_objectives_require_independent_outcomes(tmp_path):
    import pytest
    from tests.test_tester_workflow_220 import fixture
    from utils.assessment_integrity import create_manifest, verify_assessment
    from utils.manual_test_workflow import read_manual_detail, save_manual_decision
    from wca import VERSION, METHODOLOGY_VERSION, ARTIFACT_CATALOG_VERSION
    root = fixture(tmp_path)
    path = root / "reports/test_cases.txt"
    path.write_text("Catalog: RC4 CONSOLIDATED\n[ ] TC-DL-001 - DLL and Module Trust\nProcedure:\nReview module trust.\n", encoding="utf-8")
    create_manifest(root, framework_version=VERSION, methodology_version=METHODOLOGY_VERSION, catalog_version=ARTIFACT_CATALOG_VERSION)
    item = read_manual_detail(root, "TC-DL-001")
    assert len(item["objectives"]) == 2
    kwargs = dict(case_id=item["id"], fingerprint=item["fingerprint"], status="COMPLETED")
    with pytest.raises(ValueError, match="each consolidated security objective"):
        save_manual_decision(root, **kwargs)
    with pytest.raises(ValueError, match="Unsupported security objective"):
        save_manual_decision(root, **kwargs, objective_statuses={"unknown": "COMPLETED"})
    before = path.read_bytes()
    outcomes = dict(zip(item["objectives"], ["COMPLETED", "NOT APPLICABLE"]))
    saved = save_manual_decision(root, **kwargs, objective_statuses=outcomes)
    assert saved["resolved"] == 1
    assert read_manual_detail(root, item["id"])["objective_statuses"] == outcomes
    assert path.read_bytes() == before
    assert verify_assessment(root)["status"] == "PASS"
