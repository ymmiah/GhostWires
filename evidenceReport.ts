import type { ReconReport } from './types';

// Standalone offline document, no scripts, remote assets or service requests.
// Only structured defensive findings and coverage are included, not raw HTML,
// harvested contact lists, credentials, workspace receipts or AI narratives.
const esc = (value: unknown) => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]!));
export function printableEvidenceReport(report: ReconReport): string {
    const a = report.assessment;
    let origin = 'Unknown';
    try { origin = new URL(report.target.finalUrl).origin; } catch { /* no URL claim */ }
    const findings = a?.findings ?? [];
    const completed = a?.coverage.filter(c => c.status === 'completed').length;
    const sections = findings.map(f => `<article><div class="status">${esc(f.severity.toUpperCase())} · ${esc(f.status)} · ${esc(f.confidence)} confidence</div><h3>${esc(f.title)}</h3><p class="meta">Finding ${esc(f.id)} · ${esc(f.asset)} · ${esc(f.observedAt)}</p>
    ${f.advisory ? `<p><strong>Advisory:</strong> ${esc(f.advisory.cve || f.advisory.id)} · ${esc(f.advisory.affectedRange)} · fixed version: ${esc(f.advisory.fixedVersion || 'Unknown')} · KEV: ${f.advisory.knownExploited === true ? 'Listed; exploitation of this asset is unverified' : f.advisory.knownExploited === false ? 'Not listed in snapshot' : 'Unknown'}</p>` : ''}
    <p><strong>Evidence</strong></p><ul>${f.evidence.map(e => '<li>'+esc(e)+'</li>').join('')}</ul>
    <p><strong>Impact:</strong> ${esc(f.impact)}</p><p><strong>Fix:</strong> ${esc(f.remediation)}</p><p><strong>Verify:</strong> ${esc(f.verification)}</p>
    <p><strong>Limitations:</strong> ${esc(f.limitations.join('; ') || 'None recorded')}</p><p class="refs"><strong>References:</strong> ${esc(f.references.join('; '))}</p></article>`).join('');
    const coverage = a?.coverage.map(c => `<tr><th scope="row">${esc(c.label)}</th><td>${esc(c.status)}</td><td>${esc(c.detail)}</td></tr>`).join('') || '<tr><td colspan="3">Coverage unknown; the report does not contain structured check records.</td></tr>';
    return `<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>GhostWires evidence report</title><style>
    *{box-sizing:border-box}body{margin:0 auto;max-width:920px;padding:32px;font:15px/1.55 system-ui,sans-serif;color:#172831;background:#fff}header{border-bottom:3px solid #28695d;padding-bottom:18px}h1{font-size:28px;margin:8px 0}h2{font-size:21px;margin:28px 0 10px}h3{font-size:17px;margin:5px 0}.brand{font-weight:700;letter-spacing:.12em;color:#28695d}.meta,.refs{color:#425568;font-size:12px;overflow-wrap:anywhere}.notice{border-left:3px solid #bd812b;padding:8px 12px;background:#f7f3e9}article{border-top:1px solid #cbd5dc;padding:16px 0;overflow-wrap:anywhere}.status{font-size:12px;font-weight:700;color:#41576a}p,ul{margin:8px 0}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #cbd5dc;text-align:left;padding:9px;vertical-align:top;overflow-wrap:anywhere}thead{background:#edf3f2}@media print{body{max-width:none;padding:0;font-size:11pt}@page{size:A4;margin:15mm}thead{display:table-header-group}article{break-inside:avoid}h2,h3{break-after:avoid}}
    </style></head><body><header><div class="brand">GHOSTWIRES</div><h1>Security assessment evidence</h1><p>Target: ${esc(origin)} · Recorded ${esc(report.generatedAt)} · ${esc(report.engine)}</p><p>Scope: ${esc(a?.mode || 'Unknown')} · ${esc(a?.scope || 'Not recorded')}</p></header>
    <h2>Assessment summary</h2><p>${a ? findings.length + ' structured findings · ' + completed + '/' + a.coverage.length + ' checks completed' : 'Structured findings and coverage not recorded.'}</p><p class="notice">Observations and version-based advisory candidates are not proof of exploitability or compromise. A zero count is not proof of safety. AI narratives, raw contact lists and workspace receipts are excluded.</p>
    <h2>Findings</h2>${sections || '<p>No structured finding returned; examine the coverage below before drawing conclusions.</p>'}
    <h2>Coverage and gaps</h2><table><thead><tr><th>Check</th><th>State</th><th>Evidence / limitation</th></tr></thead><tbody>${coverage}</tbody></table>
    <h2>Assessment limitations</h2><ul>${(a?.limitations ?? ['Limitations not recorded']).map(l=>'<li>'+esc(l)+'</li>').join('')}</ul><p class="meta">Use the browser print dialog to save as PDF. Review this report before sharing.</p></body></html>`;
}
