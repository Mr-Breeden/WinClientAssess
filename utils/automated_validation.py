"""Tester-selected, bounded validation of verified WCA evidence.

No arbitrary commands, target execution, privilege changes, or automatic
dispositions. Live checks reuse the existing case-aware read-only templates.
"""
from __future__ import annotations

import hashlib
import json
import struct
import threading
from xml.etree.ElementTree import ParseError
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from modules.package_manifest import inspect_manifest
from utils.assessment_integrity import verify_assessment
from utils.assessment_state import AssessmentState
from utils.manual_test_workflow import _cases
from utils.privacy import sanitize_report_text
from utils import test_case_checks as checks

_active_lock = threading.Lock()
_active = set()

MAX_SELECTED = 6
MAX_PE = 2000
MAX_MANIFEST = 8 * 1024 * 1024
STATIC = {
    'TC-IN-001': ('PACKAGE', 'Check extracted MSIX manifest and declared executables', 'package_manifest.txt'),
    'TC-SG-001': ('PACKAGE', 'Check extracted MSIX manifest and declared executables', 'package_manifest.txt'),
    'TC-PE-001': ('PE', 'Independently recheck retained PE mitigation header flags', 'binary_security_review.txt'),
    'TC-CF-001': ('SECRETS', 'Summarize redacted secret indicators for review', 'secrets_review.txt'),
}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True).encode('utf-8')).hexdigest()


def _context(root, case_id):
    verified = verify_assessment(root)
    if verified.get('status') != 'PASS':
        raise ValueError('Assessment integrity must PASS for automated validation.')
    state = AssessmentState.load(root)
    if not state or state.data.get('status') != 'COMPLETED':
        raise ValueError('A completed assessment is required.')
    case = next((x for x in _cases(root) if x['id'] == case_id), None)
    if not case:
        raise ValueError('Unknown or non-applicable validation test case.')
    return verified['manifest'], case


def _payloads(manifest):
    return manifest.get('files', {}).get('payloads', {})


def _safe_member(root, relative, manifest):
    if relative not in _payloads(manifest):
        raise ValueError('Source is not a retained verified payload.')
    p = PurePosixPath(relative)
    if p.is_absolute() or '..' in p.parts or '\\' in relative or ':' in relative:
        raise ValueError('Invalid retained path.')
    path = root.joinpath(*p.parts)
    if path.is_symlink() or any(x.is_symlink() for x in path.parents if root in x.parents):
        raise ValueError('Linked payload is not supported.')
    if root.resolve() not in path.resolve().parents or not path.is_file():
        raise ValueError('Verified payload unavailable.')
    return path


def _plan(root, manifest, case):
    rows = []
    static = STATIC.get(case['id'])
    if static:
        identifier, title, report = static
        if 'reports/' + report in manifest.get('files', {}).get('reports', {}):
            rows.append({'id': identifier, 'kind': 'static', 'title': title, 'source': report})
    # Only fixed, already supported local inspection templates. No commands
    # or target paths are ever accepted from the browser.
    if manifest.get('mode') == 'full':
        for row in checks._raw_checks(root, case):
            if row['kind'] in ('acl', 'service', 'service_acl', 'task', 'registry', 'network', 'pipe'):
                rows.append({'id': row['id'], 'kind': 'live', 'title': row['title'],
                             'source': row['source'], '_check': row})
    return rows


def _token(manifest, case, rows):
    return _digest([manifest, case['fingerprint'], rows])


def plan(root, case_id):
    root = Path(root).resolve()
    manifest, case = _context(root, case_id)
    rows = _plan(root, manifest, case)
    return {'case_id': case_id, 'token': _token(manifest, case, rows),
            'checks': [{k: v for k, v in row.items() if k != '_check'} for row in rows],
            'max_selected': MAX_SELECTED,
            'notice': 'Select up to six checks per run. Results are observations, not vulnerability confirmation or automatic completion. Live checks use the WCA security context.'}


def _result(status, detail, evidence=''):
    return {'status': status, 'detail': detail, 'evidence': sanitize_report_text(evidence)}


def _package(root, manifest):
    base = 'working/extracted_installer/'
    members = {p.casefold(): p for p in _payloads(manifest) if p.startswith(base)}
    name = members.get((base + 'AppxManifest.xml').casefold())
    if not name:
        return _result('INCONCLUSIVE', 'No retained root AppxManifest.xml; bundle child packages and external content require separate review.')
    source = _safe_member(root, name, manifest)
    if source.stat().st_size > MAX_MANIFEST:
        return _result('BLOCKED', 'Manifest exceeds bounded inspection size.')
    parsed = inspect_manifest(source.read_bytes())
    apps = parsed['applications']
    if not apps or len(apps) > 100:
        return _result('INCONCLUSIVE', 'No bounded application entry-point inventory available.')
    missing = 0
    declared = 0
    lines = ['Package identity: ' + str(parsed['identity'].get('Name', '(not declared)')),
             'Declared capabilities: ' + ', '.join(parsed['capabilities'][:100])]
    for app in apps:
        name = str(app.get('Executable', '')).replace('\\', '/')
        if not name:
            continue
        declared += 1
        parts = PurePosixPath(name)
        valid = not parts.is_absolute() and '..' not in parts.parts and ':' not in name
        member = members.get((base + name).casefold()) if valid else None
        present = bool(member and _safe_member(root, member, manifest).is_file())
        missing += not present
        lines.append(('PRESENT ' if present else 'NOT IN RETAINED INVENTORY ') + name)
    if not declared:
        return _result('INCONCLUSIVE', 'No executable declarations to check.', '\n'.join(lines))
    return _result('REVIEW_REQUIRED' if missing else 'VERIFIED_METADATA',
                   f'{declared-missing}/{declared} declared executables present in retained payloads. No signing or runtime isolation conclusion.',
                   '\n'.join(lines))


def _read_flags(path):
    # Independent bounded PE header read: no executable loading or disassembly.
    with path.open('rb') as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b'MZ':
            raise ValueError('Not a DOS/PE header')
        offset = struct.unpack_from('<I', dos, 60)[0]
        if not 64 <= offset <= 16 * 1024 * 1024:
            raise ValueError('PE header offset outside bound')
        stream.seek(offset)
        header = stream.read(24)
        if len(header) != 24 or header[:4] != b'PE\0\0':
            raise ValueError('Invalid PE signature')
        size = struct.unpack_from('<H', header, 20)[0]
        if size < 72:
            raise ValueError('Missing optional header flags')
        optional = stream.read(size)
        if len(optional) != size or struct.unpack_from('<H', optional)[0] not in (0x10b, 0x20b):
            raise ValueError('Unsupported optional header')
        flags = struct.unpack_from('<H', optional, 70)[0]
    return {'aslr': bool(flags & 0x40), 'dep': bool(flags & 0x100), 'cfg': bool(flags & 0x4000)}


def _pe(root, manifest):
    # Existing resolver only accepts assessment-owned paths; additionally
    # insist that every checked binary is listed in the verified payload map.
    from utils.gui_server import parse_pe_verification_rows
    source = root / 'reports' / 'binary_security_review.txt'
    if source.stat().st_size > checks.MAX_REPORT_BYTES:
        return _result('BLOCKED', 'PE report exceeds the bounded validation size; use independent DUMPBIN review.')
    parsed = parse_pe_verification_rows(source.read_text(encoding='utf-8', errors='replace'), root=root)
    results = []
    omitted = parsed['omitted']
    matched = discrepancies = incomplete = missing_flags = 0
    for row in parsed['rows'][:MAX_PE]:
        try:
            relative = Path(row['path']).relative_to(root).as_posix()
            path = _safe_member(root, relative, manifest)
            actual = _read_flags(path)
            expected = {k: row.get(k) for k in actual}
            if row.get('error') not in ('', 'None', None) or any(v not in ('True', 'False') for v in expected.values()):
                raise ValueError('Original report has no comparable flags')
            equal = all(str(actual[k]) == expected[k] for k in actual)
            matched += equal
            discrepancies += not equal
            missing_flags += not all(actual.values())
            results.append(row['id'] + ' ' + path.name + ': ' +
                           ', '.join(k.upper() + '=' + str(v) for k, v in actual.items()) +
                           (' [MATCH]' if equal else ' [DIFFERENT]'))
        except (OSError, ValueError, KeyError, struct.error):
            incomplete += 1
            results.append(row['id'] + ': INCONCLUSIVE')
    status = ('INCONCLUSIVE' if not matched and not discrepancies else
              'REVIEW_REQUIRED' if discrepancies or missing_flags else
              'INCONCLUSIVE' if incomplete or omitted else 'VERIFIED_METADATA')
    detail = (f'{matched} matching, {discrepancies} differing, {missing_flags} with absent flags, '
              f'{incomplete} incomplete, {omitted} omitted. Header flags alone do not prove runtime mitigation; use DUMPBIN for CFG load configuration.')
    return _result(status, detail, '\n'.join(results))


def _secrets(root):
    from utils.secret_indicator_viewer import parse_indicators
    source = root / 'reports' / 'secrets_review.txt'
    if source.stat().st_size > 3_000_000:
        return _result('BLOCKED', 'Indicator report exceeds bounded review size.')
    rows = parse_indicators(source.read_text(encoding='utf-8', errors='replace'))
    summary = '\n'.join(f"{r['id']} {r['confidence']} {r['validation']}" for r in rows)
    return _result('REVIEW_REQUIRED' if rows else 'INCONCLUSIVE',
                   f'{len(rows)} redacted indicator references (viewer limit 1000); no secret values disclosed or credentials tested. Zero indicators does not prove absence.', summary)


def _live(row):
    check = row['_check']
    # Reuse existing fixed commands without repeating full integrity hashing for
    # every item in the batch. No connectivity probe or application IPC request.
    if check['kind'] == 'pipe':
        result = checks._pipe_accesschk(check['target'])
    else:
        result = checks._powershell(checks._script(check['kind'], check['target']))
    mapping = {'OBSERVED': 'OBSERVED', 'NOT_PRESENT': 'INCONCLUSIVE', 'UNAVAILABLE': 'BLOCKED'}
    # Existing collector output may contain private command lines. Display only
    # the interpretation; the existing per-target manual action exposes raw
    # local output when explicitly requested. Never persist it in this summary.
    status = mapping.get(result['status'], 'INCONCLUSIVE')
    if status == 'OBSERVED' and (not str(result.get('output') or '').strip() or str(result.get('output')).strip() == 'Command completed but produced no data.'):
        status = 'INCONCLUSIVE'
    return _result(status,
                   str(result.get('interpretation') or 'No security conclusion established.'),
                   'Local read-only collector status: ' + result['status'])


def run(root, case_id, token, selected):
    root = Path(root).resolve()
    with _active_lock:
        if root in _active:
            raise ValueError('Automated validation already active for this assessment.')
        _active.add(root)
    try:
        return _run(root, case_id, token, selected)
    finally:
        with _active_lock:
            _active.discard(root)


def _run(root, case_id, token, selected):
    if not isinstance(selected, list) or not 1 <= len(selected) <= MAX_SELECTED or any(not isinstance(x, str) for x in selected) or len(set(selected)) != len(selected):
        raise ValueError('Select one to six distinct validation checks.')
    manifest, case = _context(root, case_id)
    rows = _plan(root, manifest, case)
    if token != _token(manifest, case, rows):
        raise ValueError('Validation plan changed; reload checks before running.')
    by_id = {row['id']: row for row in rows}
    if any(x not in by_id for x in selected):
        raise ValueError('Unknown validation check.')
    started = datetime.now(timezone.utc).isoformat(timespec='seconds')
    results = []
    for identifier in selected:
        row = by_id[identifier]
        try:
            if identifier == 'PACKAGE':
                outcome = _package(root, manifest)
            elif identifier == 'PE':
                outcome = _pe(root, manifest)
            elif identifier == 'SECRETS':
                outcome = _secrets(root)
            else:
                outcome = _live(row)
        except (OSError, ValueError, KeyError, RuntimeError, struct.error, ParseError) as exc:
            outcome = _result('INCONCLUSIVE', 'Check did not complete: ' + type(exc).__name__)
        results.append({'id': identifier, 'title': row['title'], 'source': row['source'], **outcome})
    # Do not re-seal evidence or silently accept a changed assessment mid-run.
    # Concurrent manual decisions can invalidate the run; rerun after saves.
    final = verify_assessment(root)
    unchanged = final.get('status') == 'PASS' and final.get('manifest') == manifest
    if not unchanged:
        for row in results:
            row.update(status='INCONCLUSIVE', detail='Assessment changed during validation; reload and rerun.', evidence='')
    return {'case_id': case_id, 'started': started,
            'finished': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'manifest_sha256': _digest(manifest), 'integrity_unchanged': unchanged,
            'results': results, 'completes_test_case': False, 'updates_dispositions': False}
