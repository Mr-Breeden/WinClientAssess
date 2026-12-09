"""RC3: exercise real retained-evidence validation and fail-closed plans."""
import struct
from pathlib import Path
import pytest

from wca import VERSION
from utils.assessment_state import AssessmentState
from utils.assessment_integrity import create_manifest, verify_assessment
from utils.automated_validation import plan, run
from utils.manual_test_workflow import REVIEW_FILE
from utils import automated_validation as av


def fixture(tmp_path, mode='static'):
    target = tmp_path / 'fixture.msix'
    target.write_bytes(b'fixture')
    root = tmp_path / 'assessment'
    state = AssessmentState.create(root, assessment_name='Fixture', installer=target,
                                   mode=mode, framework_version=VERSION, options={}, tools={})
    state.mark_complete('COMPLETE_WITH_OPTIONAL_GAPS')
    cases = root/'reports'/'test_cases.txt'
    cases.write_text('\n'.join('[ ] '+i+' - Fixture\nProcedure:\n  Inspect evidence.\n' for i in
                     ('TC-IN-001','TC-PE-001','TC-CF-001','TC-SV-001')),encoding='utf-8')
    extracted = root/'working'/'extracted_installer'
    extracted.mkdir(parents=True,exist_ok=True)
    (extracted/'AppxManifest.xml').write_text(
        '<Package><Identity Name="Fixture"/><Applications><Application Executable="Client.exe"/></Applications>'
        '<Capabilities><Capability Name="runFullTrust"/></Capabilities></Package>',encoding='utf-8')
    data=bytearray(64+24+72)
    data[:2]=b'MZ'
    struct.pack_into('<I',data,60,64)
    data[64:68]=b'PE\0\0'
    struct.pack_into('<H',data,84,72)
    struct.pack_into('<H',data,88,0x20b)
    struct.pack_into('<H',data,158,0x4140)
    (extracted/'Client.exe').write_bytes(data)
    (root/'reports'/'binary_security_review.txt').write_text(
        '[PE-0001] working\\extracted_installer\\Client.exe\n  ASLR : True\n  DEP/NX : True\n  CFG : True\n  Error : None\n',encoding='utf-8')
    (root/'reports'/'package_manifest.txt').write_text('Package metadata fixture\n',encoding='utf-8')
    (root/'reports'/'secrets_review.txt').write_text('[SECRET-001] Confidence=MEDIUM\n  Validation : PLAUSIBLE\n',encoding='utf-8')
    create_manifest(root,framework_version=VERSION,methodology_version='1.9',catalog_version='2.0')
    assert verify_assessment(root)['status']=='PASS'
    return root


@pytest.mark.parametrize('case_id,identifier,status',[
    ('TC-IN-001','PACKAGE','VERIFIED_METADATA'),
    ('TC-PE-001','PE','VERIFIED_METADATA'),
    ('TC-CF-001','SECRETS','REVIEW_REQUIRED'),
])
def test_verified_static_checks(tmp_path,case_id,identifier,status):
    root=fixture(tmp_path)
    before=(root/'working/assessment_manifest.json').read_bytes()
    p=plan(root,case_id)
    assert [x['id'] for x in p['checks']]==[identifier]
    result=run(root,case_id,p['token'],[identifier])
    assert result['results'][0]['status']==status
    assert result['integrity_unchanged']
    assert not result['completes_test_case'] and not result['updates_dispositions']
    assert not (root/REVIEW_FILE).exists()
    assert (root/'working/assessment_manifest.json').read_bytes()==before


def test_reject_unknown_stale_and_tampered(tmp_path):
    root=fixture(tmp_path)
    p=plan(root,'TC-PE-001')
    with pytest.raises(ValueError,match='Unknown'):
        run(root,'TC-PE-001',p['token'],['arbitrary-command'])
    with pytest.raises(ValueError,match='changed'):
        run(root,'TC-PE-001','stale',['PE'])
    with pytest.raises(ValueError,match='distinct'):
        run(root,'TC-PE-001',p['token'],['PE','PE'])
    (root/'working/extracted_installer/Client.exe').write_bytes(b'changed')
    with pytest.raises(ValueError,match='integrity'):
        run(root,'TC-PE-001',p['token'],['PE'])


def test_static_does_not_offer_live_checks(tmp_path):
    root=fixture(tmp_path)
    assert plan(root,'TC-SV-001')['checks']==[]


def test_live_result_is_not_effective_access_or_raw_output(tmp_path,monkeypatch):
    root=fixture(tmp_path,mode='full')
    monkeypatch.setattr(av.checks,'_raw_checks',lambda root,case:[
        {'id':'CHECK-001','kind':'service','target':'FixtureService',
         'title':'Inspect service','source':'services_review.txt'}])
    monkeypatch.setattr(av.checks,'_powershell',lambda script:{
        'status':'OBSERVED','interpretation':'Read-only metadata; no effective-access conclusion.',
        'output':'PRIVATE_RUNTIME_ARGUMENT'})
    p=plan(root,'TC-SV-001')
    result=run(root,'TC-SV-001',p['token'],['CHECK-001'])
    assert result['results'][0]['status']=='OBSERVED'
    assert 'PRIVATE_RUNTIME_ARGUMENT' not in str(result)
    assert not (root/REVIEW_FILE).exists()


def test_changed_during_validation_is_inconclusive(tmp_path,monkeypatch):
    root=fixture(tmp_path)
    p=plan(root,'TC-PE-001')
    original=av._pe
    def changed(root,manifest):
        result=original(root,manifest)
        (root/'working/extracted_installer/Client.exe').write_bytes(b'changed')
        return result
    monkeypatch.setattr(av,'_pe',changed)
    result=run(root,'TC-PE-001',p['token'],['PE'])
    assert not result['integrity_unchanged']
    assert result['results'][0]['status']=='INCONCLUSIVE'
    assert result['results'][0]['evidence']==''

def test_overlapping_validation_is_rejected(tmp_path,monkeypatch):
    root=fixture(tmp_path)
    p=plan(root,'TC-PE-001')
    original=av._pe
    def overlapping(root,manifest):
        with pytest.raises(ValueError,match='already active'):
            run(root,'TC-PE-001',p['token'],['PE'])
        return original(root,manifest)
    monkeypatch.setattr(av,'_pe',overlapping)
    assert run(root,'TC-PE-001',p['token'],['PE'])['integrity_unchanged']
    assert not av._active
