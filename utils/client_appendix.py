"""Copy-only, integrity-gated client appendix export.

This is intentionally not a finding generator or a vulnerability confirmation engine.
Reviewer decisions are workflow state, and notes/raw evidence are never exported.
The source assessment and its SHA-256 manifest are never modified.
"""
from __future__ import annotations

import hashlib
import html
import os
import re
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import quote

from utils.assessment_integrity import verify_assessment
from utils.assessment_state import AssessmentState
from utils.guided_review import read_review
from utils.manual_test_workflow import _snapshot as read_manual_snapshot
from utils.privacy import sanitize_report_text
from utils.html_theme import THEME_CSS, THEME_SCRIPT, csp, toggle


class ClientAppendixError(ValueError):
    """Fail-closed appendix validation or export error."""


# Deliberately short allowlist. No secrets, raw Procmon, paths from snapshots,
# tester notes, executable payloads, source code, or JSON internal state.
APPROVED_REPORTS = (
    'application_profile.txt', 'coverage_summary.txt', 'signature_review.txt',
    'binary_security_review.txt', 'configuration_review.txt',
    'services_review.txt', 'permissions_review.txt',
    'network_surface_review.txt', 'ipc_review.txt',
    'collection_provenance.txt',
)
CRITICAL_STAGES = ('static_analysis', 'reporting', 'complete')
FULL_CRITICAL_STAGES = ('pre_install_snapshot', 'post_install_snapshot', 'installed_state_analysis')


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _esc(text: object) -> str:
    return html.escape(sanitize_report_text(text), quote=True)


def export_readiness(root: Path, *, verified_integrity=None) -> tuple[dict, dict, list[dict]]:
    """Return an immutable readiness view or raise before exporting anything."""
    root = Path(root).resolve()
    integrity = verify_assessment(root) if verified_integrity is None else verified_integrity
    if integrity.get('status') != 'PASS':
        raise ClientAppendixError('Assessment integrity is not PASS; do not export altered or incomplete evidence.')
    state = AssessmentState.load(root)
    if state is None or state.data.get('status') != 'COMPLETED':
        raise ClientAppendixError('Assessment is not finalized.')
    # The v1.8.x finalized schema remains compatible. Preserve existing,
    # verified assessments without forcing another Windows test; unknown
    # manifest/reviewer schemas are rejected by the source readers.
    stages = state.data.get('stages') or {}
    critical = CRITICAL_STAGES + (FULL_CRITICAL_STAGES if state.data.get('mode') == 'full' else ())
    incomplete = [name for name in critical if (stages.get(name) or {}).get('status') != 'COMPLETED']
    if incomplete:
        raise ClientAppendixError('Critical assessment stages are incomplete: ' + ', '.join(incomplete))
    modules = state.data.get('modules') or {}
    blockers = [name for name, value in modules.items() if str(value.get('status') or '').upper() == 'ERROR']
    if blockers:
        raise ClientAppendixError('Critical module collection errors must be resolved: ' + ', '.join(blockers[:8]))
    review = read_review(root)
    if not review or not review.get('items'):
        raise ClientAppendixError('No completed Guided Tester Review state is available.')
    items = list(review['items'].values())
    pending = [item for item in items if item.get('status') not in ('VALIDATED', 'NOT APPLICABLE', 'INFORMATIONAL')
               or item.get('changed_evidence')]
    if pending:
        raise ClientAppendixError(f'{len(pending)} review condition(s) remain pending or require evidence revalidation.')
    return state.data, integrity['manifest'], items


def client_note_preview(root: Path) -> list[dict]:
    """Authenticated-only projection of explicitly approved notes, never private notes.

    Does not require Appendix eligibility because the tester may want to edit
    notes while Guided Review candidates are still pending.
    """
    root = Path(root)
    if verify_assessment(root).get('status') != 'PASS':
        raise ClientAppendixError('Assessment integrity must PASS to preview client notes.')
    notes = []
    review = read_review(root) or {}
    for item in review.get('items', {}).values():
        if item.get('client_notes') and item.get('status') in ('VALIDATED','INFORMATIONAL','NOT APPLICABLE'):
            notes.append({'id': item.get('id', ''), 'title': sanitize_report_text(item.get('title', ''))[:160],
                          'notes': sanitize_report_text(item['client_notes'])[:4000]})
    try:
        manual = read_manual_snapshot(root, verified=False)
        for item in manual['items']:
            if item.get('client_notes'):
                notes.append({'id': item['id'], 'title': item['title'],
                              'notes': item['client_notes']})
    except ValueError:
        pass
    return notes


def _field(text: str, key: str, default: str = "Not recorded") -> str:
    """Extract one factual scalar from an already approved sanitized report."""
    found = re.search(r"^\s*" + re.escape(key) + r"\s*:\s*(.+?)\s*$", text, re.I | re.M)
    return found.group(1).strip() if found else default


def _appendix_html(state: dict, items: list[dict], evidence: list[str], reports: dict[str, str] | None = None, manual_notes: list[dict] | None = None, available_reports: set[str] | None = None) -> str:
    """Render a client-facing technical overview using only allowlisted report text.

    This is an evidence navigation and context summary, not a finding engine.
    Only explicitly marked client-facing notes enter HTML; internal notes never do.
    """
    reports = reports or {}
    manual_notes = manual_notes or []
    available_reports = available_reports or set()
    profile = reports.get('application_profile.txt', '')
    coverage = reports.get('coverage_summary.txt', '')
    services = reports.get('services_review.txt', '')
    network = reports.get('network_surface_review.txt', '')
    ipc = reports.get('ipc_review.txt', '')
    permissions = reports.get('permissions_review.txt', '')
    relevant = [item for item in items if item.get('status') in ('VALIDATED', 'INFORMATIONAL')]
    relevant.sort(key=lambda i: (str(i.get('source_module') or ''), str(i.get('title') or '')))

    # Generic module-family grouping; no vulnerability confirmation is inferred.
    families = (
        ('Installation and privilege boundaries', ('MSI', 'Installer', 'Service', 'Privilege', 'Permissions', 'Persistence', 'Updater', 'Attack Surface')),
        ('Runtime, communication and storage', ('Runtime', 'Network', 'IPC', 'Pipe', 'DLL', 'Storage')),
        ('Binary, configuration and trust', ('PE Security', 'Signature', 'Configuration', 'Component', 'Electron', '.NET', 'Secrets')),
    )
    buckets: dict[str, list[dict]] = {name: [] for name, _ in families}
    buckets['Other reviewed observations'] = []
    for item in relevant:
        mod = str(item.get('source_module') or '')
        category = next((name for name, tokens in families if any(token.casefold() in mod.casefold() for token in tokens)), 'Other reviewed observations')
        buckets[category].append(item)

    def elink(name: str, label: str | None = None) -> str:
        if name not in evidence:
            return ''
        return '<a class="evidence-link" href="evidence/' + quote(name, safe='._-') + '">' + _esc(label or name) + '</a>'

    def panel(title: str, body: str, filenames: tuple[str, ...] = ()) -> str:
        links = ' '.join(elink(name) for name in filenames if name in evidence)
        return ('<article class="panel surface-panel"><h3>' + _esc(title) + '</h3><p>' + body + '</p>'
                + ('<div class="support-links">' + links + '</div>' if links else '') + '</article>')

    # Bounded interpretation cues help client readers distinguish a detected
    # condition from a proven trust-boundary break. They are not risk scores.
    context_by_module = {
        'Services Review': 'An unquoted or unusual service path requires a writable candidate location and an actual privileged execution consequence before reporting.',
        'Privilege Boundary Review': 'Confirm effective lower-trust control and a privileged consumer; service and ACL reviews may concern the same underlying object.',
        'DLL Search Review': 'A missing DLL lookup alone is insufficient. Confirm an accessible candidate directory and a real load in the relevant process context.',
        'PE Security Review': 'Missing or partial mitigation metadata is a hardening observation. Independently verify the binary and applicability before deciding reportability.',
        'IPC / Named Pipe Review': 'Pipe visibility or broad transport permissions alone do not prove unauthorized operations.',
        'Network Surface Review': 'A listener alone does not establish external reachability or broken authorization.',
    }
    table_blocks = []
    for group, group_items in buckets.items():
        if not group_items:
            continue
        rows = []
        for item in group_items:
            # Only link technical reports that survived the privacy allowlist;
            # never reveal internal/withheld evidence filenames to the client.
            source_reports = item.get('artifacts') if isinstance(item.get('artifacts'), list) else []
            linked = [name for name in source_reports if isinstance(name, str) and name in evidence]
            if linked:
                support = '<span class="evidence-state evidence-included">Evidence Included</span> ' + ' '.join(elink(name) for name in dict.fromkeys(linked))
            elif any(name in available_reports for name in source_reports if isinstance(name, str)):
                support = ('<span class="evidence-state evidence-excluded">Intentionally Excluded</span> '
                           'Sensitive or non-approved supporting evidence was withheld from this sanitized appendix; consult the separate report.')
            else:
                support = ('<span class="evidence-state evidence-unavailable">Evidence Unavailable</span> '
                           'No linked approved technical report was available in this assessment.')
            reference = str(item.get('id') or '')
            source_record = str(item.get('source_record') or '')
            # Both IDs are stable review/evidence references. Do not export notes,
            # fingerprints, test credentials, local paths or internal reviewer state.
            ref_label = reference + ((' · ' + source_record) if source_record else '')
            note = context_by_module.get(str(item.get('source_module') or ''), '')
            observation = (_esc(item.get('title') or 'Observation') +
                           ('<small class="observation-context">' + _esc(note) + '</small>' if note else ''))
            rows.append('<tr><td>' + _esc(ref_label) + '</td><td>' + _esc(item.get('source_module') or 'Unspecified area') + '</td><td>'
                        + observation + '</td><td>'
                        + _esc('Reviewed' if item.get('status') == 'VALIDATED' else 'Informational')
                        + '</td><td>' + support + '</td></tr>')
        table_blocks.append('<details class="review-area"><summary>' + _esc(group) + ' <span class="count">' + str(len(group_items))
                            + '</span></summary><div class="table-scroll"><table><thead><tr><th>WCR / source reference</th><th>Source area</th><th>Observation</th><th>Review status</th><th>Approved supporting evidence</th></tr></thead><tbody>'
                            + ''.join(rows) + '</tbody></table></div></details>')
    # Explicit client-facing notes are independent of report allowlist. Review
    # candidate and manual-case notes never copy private tester notes/refs.
    approved = []
    for item in items:
        if item.get('status') in ('VALIDATED', 'INFORMATIONAL', 'NOT APPLICABLE') and item.get('client_notes'):
            approved.append((str(item.get('id') or ''), str(item.get('title') or ''), item['client_notes']))
    for item in manual_notes:
        if item.get('client_notes'):
            approved.append((str(item.get('id') or ''), str(item.get('title') or ''), item['client_notes']))
    note_panels = ''.join('<article class="panel surface-panel"><h3>' + _esc(key + ' — ' + title) +
       '</h3><p style="white-space:pre-wrap">' + _esc(note) + '</p></article>'
       for key, title, note in approved)
    client_note_section = ('<section id="client-notes" class="section"><h2>Tester-approved assessment notes</h2>'
       '<p class="section-intro">These optional client-facing comments were explicitly entered for this appendix. '
       'Formal findings and evidence belong in the independent penetration-test report.</p>' + note_panels +
       '</section>') if approved else ''
    docs = ''.join('<li>' + elink(name) + '</li>' for name in evidence)
    title = _esc(state.get('assessment_name') or 'Assessment')
    product = _field(profile, 'Product name')
    version = _field(profile, 'Product version')
    grade = _field(coverage, 'Coverage grade')
    service_count = _field(services, 'New services')
    listener_count = _field(network, 'Listening/bound endpoints')
    pipe_count = _field(ipc, 'Target-associated pipe records')
    write_count = _field(permissions, 'Broad-write review matches')
    storage_count = _field(profile, 'Target storage files')
    note = ('<div class="safety-note"><strong>How to interpret this appendix</strong><p>These are selected, '
            'reviewed technical observations—not independently confirmed vulnerabilities. A VALIDATED tester '
            'disposition does not prove exploitability, impact or a reportable finding. Consult the independent '
            'penetration-test report for substantiated issues. Missing or unobserved evidence is not proof of security.</p></div>')
    feature_panels = (
        panel('Installation footprint', 'New services: <strong>' + _esc(service_count) + '</strong>. '
              'Assessment technology: <strong>' + _esc(_field(profile, 'Technologies')) + '</strong>.',
              ('application_profile.txt', 'services_review.txt'))
        + panel('Privilege and writable paths', 'Privileged services: <strong>' + _esc(_field(services, 'Privileged services'))
              + '</strong>. Broad-write ACL matches: <strong>' + _esc(write_count) + '</strong>. '
              'Potential trust boundaries require manual effective-permission checks. Related service and permission observations can overlap.',
              ('permissions_review.txt', 'services_review.txt'))
        + panel('Network footprint', 'Listening or bound endpoints: <strong>' + _esc(listener_count)
              + '</strong>. Active connections: <strong>' + _esc(_field(network, 'Active connections')) + '</strong>. '
              'Listener presence does not establish unauthorized access.', ('network_surface_review.txt',))
        + panel('Named pipes and IPC', 'Target-associated pipe records: <strong>' + _esc(pipe_count)
              + '</strong>. Pipe permission review points: <strong>' + _esc(_field(ipc, 'Pipe permission POIs'))
              + '</strong>. Authorization testing remains manual.', ('ipc_review.txt',))
        + panel('Application storage', 'Target-associated storage files: <strong>' + _esc(storage_count)
              + '</strong>. Only paths and artifacts in the approved profile are summarized.', ('application_profile.txt',))
        + panel('Binary and configuration', 'PE mitigations, signing, configuration and component lifecycle are '
              'documented in the approved security-analysis reports; review context before interpreting indicators.',
              ('binary_security_review.txt', 'signature_review.txt', 'configuration_review.txt'))
    )
    css = THEME_CSS + r"""
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font:14px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}a{text-decoration:none}a:hover{text-decoration:underline}
.container{max-width:1190px;margin:auto;padding:0 24px}.masthead{padding:36px 0 30px}.masthead h1{font-size:clamp(27px,3vw,39px);line-height:1.13;margin:10px 0}.masthead p{max-width:780px;color:#d0dcea}.masthead .subline{color:#bad4e0;font-size:13px}.topline{display:flex;align-items:center;gap:16px}.eyebrow{letter-spacing:.14em;text-transform:uppercase;font-size:11px;font-weight:800;color:#a4dcea}
nav{position:sticky;top:0;z-index:5;background:var(--panel);border-bottom:1px solid var(--line)}nav .container{display:flex;align-items:center;gap:24px;padding-top:12px;padding-bottom:12px;overflow-x:auto;white-space:nowrap;font-size:12px;font-weight:750}
main{padding-top:26px;padding-bottom:55px}h2{font-size:20px;margin:0 0 10px}h3{font-size:15px;margin:0 0 10px}p{margin:0 0 12px}.section{margin-top:32px}.section-intro{max-width:760px}
.summary-strip .metric{background:var(--panel);border:1px solid var(--line)}.summary-strip .metric strong{font-size:clamp(15px,2vw,24px);max-width:100%;overflow-wrap:anywhere;word-break:break-word}.grid{display:grid;gap:14px}.two{grid-template-columns:repeat(2,minmax(0,1fr))}.three{grid-template-columns:repeat(3,minmax(0,1fr))}.surface-panel{border-top:3px solid var(--accent)!important}.support-links{display:flex;gap:6px;flex-wrap:wrap;margin-top:15px}
.observation-context{display:block;color:var(--muted);font-size:12px;line-height:1.45;margin-top:6px}.evidence-state{display:inline-block;padding:3px 7px;border-radius:6px;font-size:11px;font-weight:700;margin-right:5px}.evidence-included{color:#7fdfb6;border:1px solid #248668}.evidence-excluded{color:#bad1e8;border:1px solid #6e839a}.evidence-unavailable{color:#f5c777;border:1px solid #b17f27}.evidence-link{display:inline-block;border:1px solid var(--line);background:var(--panel2);padding:5px 9px;border-radius:7px;font-size:12px;overflow-wrap:anywhere}.review-area{padding:12px 16px;margin:10px 0;background:var(--panel);border:1px solid var(--line);border-radius:10px}.review-area summary{cursor:pointer;font-weight:800;list-style-position:inside}.count{float:right;padding:0 9px;background:var(--panel2);border-radius:18px;color:var(--muted)}.table-scroll{overflow-x:auto;margin-top:12px}table{width:100%;border-collapse:collapse;min-width:610px}th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{background:var(--panel2)}td{overflow-wrap:anywhere}
.evidence-list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;padding:0;list-style:none}.evidence-list li a{display:block}.footer{border-top:1px solid var(--line);font-size:12px;color:var(--muted);padding:20px 0 40px}.safety-note p{margin:6px 0 0}.metadata{display:flex;flex-wrap:wrap;gap:8px;margin-top:15px}.metadata span{padding:4px 10px;border:1px solid #53667f;border-radius:99px;font-size:12px;color:#d6e3f1}
@media(max-width:780px){.two,.three,.evidence-list{grid-template-columns:1fr}.container{padding:0 16px}nav .container{gap:14px}}
@media print{nav{display:none}.masthead p,.masthead .subline,.metadata span{color:#222!important}a{color:#222!important}.review-area{break-inside:avoid}}
"""
    return f"""<!doctype html><html lang="en" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp()}"><title>{title} — WCA Technical Appendix</title><style>{css}</style></head><body>
<header class="masthead"><div class="container"><div class="topline"><span class="eyebrow">Windows Client Assessment · Client technical appendix · v{_esc(state.get('framework_version') or 'unknown')}</span>{toggle()}</div><h1>{title}</h1>
<p>Reviewed technical context, observed system footprint and approved supporting evidence, organized by security area.</p><div class="subline">{_esc(product)} · {_esc(version)}</div>
<div class="metadata"><span>{_esc(state.get('mode') or 'Unknown mode')}</span><span>{_esc((state.get('target') or {}).get('type') or 'Unknown target type')}</span><span>Offline technical appendix</span></div></div></header>
<nav><div class="container"><a href="#overview">Overview</a><a href="#footprint">Technical footprint</a><a href="#observations">Reviewed observations</a>{'<a href="#client-notes">Approved notes</a>' if approved else ''}<a href="#evidence">Evidence library</a></div></nav>
<main class="container"><section id="overview"><div class="summary-strip">
<div class="metric"><span>Collection coverage</span><strong>{_esc(grade)}</strong></div><div class="metric"><span>Reviewed observations</span><strong>{len(relevant)}</strong></div><div class="metric"><span>Installed services</span><strong>{_esc(service_count)}</strong></div><div class="metric"><span>Bound network endpoints</span><strong>{_esc(listener_count)}</strong></div>
</div><div style="margin-top:18px">{note}</div></section>
<section id="footprint" class="section"><h2>Observed technical footprint</h2><p class="section-intro">Information below comes from approved, sanitized technical reports. The current coverage grade describes collection—not completed manual testing. Historical failed attempts and successful fallbacks remain documented in Collection Provenance; counts are not security verdicts.</p><div class="grid three">{feature_panels}</div></section>
<section id="observations" class="section"><h2>Reviewed security observations</h2><p class="section-intro">Grouped by review area with WCR identifiers for traceability to the internal assessment. Related service, permissions, and privilege-boundary reviews can describe the same underlying condition; they are not separate confirmed vulnerabilities. Refer to linked evidence and independently verify impact.</p>
{''.join(table_blocks) or '<div class="panel">No reviewed observations eligible for export.</div>'}</section>
{client_note_section}
<section id="evidence" class="section"><h2>Supporting technical reports</h2><p class="section-intro">Only approved, sanitized text artifacts are included. Each link opens an offline file shipped inside this ZIP.</p>
<ul class="evidence-list">{docs}</ul><p class="section-intro">Verify file integrity with SHA256SUMS.txt. No network, external fonts or JavaScript libraries are required.</p></section></main>
<footer class="container footer">WCA client technical appendix · Offline and copy-only · Findings require independent substantiation.</footer><script>{THEME_SCRIPT}</script></body></html>"""


def export_client_appendix(root: Path, output_zip: Path) -> Path:
    """Export a portable ZIP without changing the assessment or its manifest.

    A preflight validates every inventory hash. Every linked artifact must exist
    and be included. The export is staged beside the destination then atomically
    committed, so interruption cannot yield a partial final archive.
    """
    root = Path(root).resolve()
    output_zip = Path(output_zip).expanduser().resolve()
    if output_zip.suffix.lower() != '.zip':
        raise ClientAppendixError('Export destination must end in .zip')
    if output_zip == root or root in output_zip.parents:
        raise ClientAppendixError('Client Appendix destination must be outside the assessment tree.')
    state, manifest, items = export_readiness(root)
    allowed = manifest.get('files', {}).get('reports', {})
    included: dict[str, bytes] = {}
    for name in APPROVED_REPORTS:
        rel = 'reports/' + name
        if rel not in allowed:
            continue
        path = root / 'reports' / name
        if path.is_symlink() or not path.is_file():
            raise ClientAppendixError('Approved source report missing or untrusted: ' + name)
        data = path.read_text(encoding='utf-8', errors='replace')
        # Review reports have already been sanitized by WCA, but sanitize again
        # on export. This copy is not a source mutation.
        scrubbed = sanitize_report_text(data).encode('utf-8')
        included['evidence/' + name] = scrubbed
    if not included:
        raise ClientAppendixError('No approved sanitized technical reports were available.')
    filenames = [name.partition('/')[2] for name in sorted(included)]
    # State is already integrity-verified. Older assessments without manual
    # review records continue to export safely, with no invented notes.
    try:
        manual = read_manual_snapshot(root)
        approved_manual = [item for item in manual['items'] if item.get('client_notes')]
    except ValueError:
        approved_manual = []
    included['assessment_report.html'] = _appendix_html(
        state, items, filenames, {name.partition('/')[2]: data.decode('utf-8')
                                  for name, data in included.items() if name.startswith('evidence/')},
        manual_notes=approved_manual,
        available_reports={rel.split('/', 1)[1] for rel in allowed if rel.startswith('reports/')}
    ).encode('utf-8')
    included['README.txt'] = (
        f"WCA v{state.get('framework_version') or 'unknown'} — CLIENT APPENDIX\n"
        '============================\n'
        'Offline copy-only reviewed technical appendix. Open assessment_report.html.\n'
        'Dispositions are not proof of vulnerability; consult the separate client report.\n'
        'SHA256SUMS.txt lists SHA-256 digests for every other included file.\n'
        'No source assessment files were altered by export.\n'
    ).encode('utf-8')
    included['SHA256SUMS.txt'] = ''.join(
        f'{_sha(data)}  {name}\n' for name, data in sorted(included.items())
    ).encode('utf-8')
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(prefix='.wca-appendix-', suffix='.zip',
                                         dir=output_zip.parent, delete=False) as handle:
            temp_name = Path(handle.name)
        with zipfile.ZipFile(temp_name, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
            for name, data in sorted(included.items()):
                bundle.writestr(name, data)
        with zipfile.ZipFile(temp_name) as bundle:
            if bundle.testzip() is not None:
                raise ClientAppendixError('Client Appendix ZIP verification failed.')
            for name, data in included.items():
                if bundle.read(name) != data:
                    raise ClientAppendixError('Client Appendix member verification failed.')
            linked = re.findall(r'href="evidence/([^"]+)"', bundle.read('assessment_report.html').decode('utf-8'))
            if set('evidence/' + x for x in linked) != set(x for x in included if x.startswith('evidence/')):
                raise ClientAppendixError('Client Appendix evidence link verification failed.')
        os.replace(temp_name, output_zip)
    finally:
        if temp_name and temp_name.exists():
            temp_name.unlink()
    return output_zip
