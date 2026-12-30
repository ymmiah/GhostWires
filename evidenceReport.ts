import type { ReconReport } from './types';
import { contextForFinding, compareSnapshots, snapshotFromAssessment, type ComparisonSnapshot } from './contextEngine';

// Standalone offline document, no scripts, remote assets or service requests.
// Only structured defensive findings and coverage are included, not raw HTML,
// harvested contact lists, credentials, workspace receipts or AI narratives.
const esc = (value: unknown) => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]!));
export function printableEvidenceReport(report: ReconReport, baseline?: {snapshot:ComparisonSnapshot;source:string}|null): string {
    const a = report.assessment;
    let origin = 'Unknown';
    try { origin = new URL(report.target.finalUrl).origin; } catch { /* no URL claim */ }
    const findings = a?.findings ?? [];
    const completed = a?.coverage.filter(c => c.status === 'completed').length;
    const counts = ['critical','high','medium','low','info'].map(severity => ({severity,count:findings.filter(f=>f.severity===severity).length}));
    const displayDate=(v:string)=>{const d=new Date(v);return Number.isFinite(d.getTime())?d.toLocaleString('en-GB',{timeZone:'UTC',day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})+' UTC':'Unknown';};
    const sections = findings.map(f => `<article><div class="status"><span class="severity ${esc(f.severity)}">${esc(f.severity.toUpperCase())}</span> · ${esc(f.status)} · ${esc(f.confidence)} confidence</div><h3>${esc(f.title)}</h3><p class="meta">Finding ${esc(f.id)} · ${esc(f.asset)} · ${esc(f.observedAt)}</p>
    ${f.advisory ? `<p><strong>Advisory:</strong> ${esc(f.advisory.cve || f.advisory.id)} · ${esc(f.advisory.affectedRange)} · fixed version: ${esc(f.advisory.fixedVersion || 'Unknown')} · KEV: ${f.advisory.knownExploited === true ? 'Listed; exploitation of this asset is unverified' : f.advisory.knownExploited === false ? 'Not listed in snapshot' : 'Unknown'}</p>` : ''}
    <p><strong>Evidence</strong></p><ul>${f.evidence.map(e => '<li>'+esc(e)+'</li>').join('')}</ul>
    <p><strong>Impact:</strong> ${esc(f.impact)}</p><p><strong>Fix:</strong> ${esc(f.remediation)}</p><p><strong>Verify:</strong> ${esc(f.verification)}</p>
    <p><strong>Limitations:</strong> ${esc((a ? contextForFinding(a,f).unknown : f.limitations).map(x=>x.replace(/[.;]+$/,'')).join('; ') || 'None recorded')}</p><p class="refs"><strong>References:</strong> ${esc(f.references.join('; '))}</p></article>`).join('');
    const coverage = a?.coverage.map(c => `<tr><th scope="row">${esc(c.label)}${c.asset ? '<br><small>'+esc(c.asset)+'</small>' : ''}</th><td>${esc(c.status)}</td><td>${esc(c.detail)}</td></tr>`).join('') || '<tr><td colspan="3">Coverage unknown; the report does not contain structured check records.</td></tr>';
    let comparison='';
    if (a && baseline) {
      try {
        const rows=compareSnapshots(baseline.snapshot,snapshotFromAssessment(a));
        comparison='<h2>Before / after evidence</h2><p>Baseline: '+esc(baseline.snapshot.capturedAt)+' · '+esc(baseline.source)+'. No row proves remediation.</p><table><thead><tr><th>Observation</th><th>State</th><th>Reason</th></tr></thead><tbody>'+rows.map(row=>'<tr><td>'+esc(row.finding.title)+'<br>'+esc(row.finding.asset)+'</td><td>'+esc(row.state)+'</td><td>'+esc(row.reason)+'</td></tr>').join('')+'</tbody></table>';
      } catch { comparison='<h2>Before / after evidence</h2><p>Comparison unavailable: exact comparable scope, time or evidence could not be established.</p>'; }
    }
    return `<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>GhostWires evidence report</title><style>
    *{box-sizing:border-box}body{margin:0 auto;max-width:920px;padding:32px;font:15px/1.55 system-ui,sans-serif;color:#172831;background:#fff}header{border-bottom:2px solid #28695d;padding-bottom:9px}h1{font-size:27px;margin:5px 0}h2{font-size:20px;margin:20px 0 7px}h3{font-size:17px;margin:5px 0}.brand{font-weight:700;letter-spacing:.12em;color:#28695d}.meta,.refs{color:#425568;font-size:12px;overflow-wrap:anywhere}.notice{border-left:2px solid #8c9b9b;padding:4px 9px;color:#485760;font-size:12px;line-height:1.45}.totals{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}.totals span{font-size:12px;white-space:nowrap}article{border-top:1px solid #cbd5dc;padding:10px 0;overflow-wrap:anywhere}.status{font-size:12px;font-weight:700;color:#41576a}.severity{padding:3px 7px;border:1px solid #9ca3af;border-radius:3px}.severity.critical,.severity.high{color:#9a2424;border-color:#9a2424}.severity.medium{color:#8b5600;border-color:#8b5600}.severity.low{color:#28695d;border-color:#28695d}p,ul{margin:5px 0}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #cbd5dc;text-align:left;padding:7px;vertical-align:top;overflow-wrap:anywhere}thead{background:#edf3f2}@media print{body{max-width:none;padding:0;font-size:10.5pt;line-height:1.4}@page{size:A4;margin:14mm 15mm 16mm;@bottom-left{content:"GhostWires · Assessment evidence";font-size:8pt;color:#425568;}@bottom-right{content:"Page " counter(page) " of " counter(pages);font-size:8pt;color:#425568;}}thead{display:table-header-group}article{break-inside:avoid}h2,h3{break-after:avoid}}
    </style></head><body><header><div class="brand">GHOSTWIRES</div><h1>Security assessment evidence</h1><p><strong>Target:</strong> ${esc(origin)} · <strong>Captured:</strong> ${esc(displayDate(report.generatedAt))}</p><p class="meta">${esc(report.engine)} · Scope: ${esc(a?.mode || 'Unknown')} · ${esc(a?.scope || 'Not recorded')}</p></header>
    <h2>Assessment summary</h2><p>${a ? findings.length + (findings.length===1?' structured finding · ':' structured findings · ') + (a.coverage.length ? completed + '/' + a.coverage.length + ' checks completed' : 'Coverage unknown — no check records') : 'Structured findings and coverage not recorded.'}</p><div class="totals">${a ? counts.map(c=>'<span class="severity '+esc(c.severity)+'">'+esc(c.severity.toUpperCase())+' '+c.count+'</span>').join('') : ''}</div><p class="notice">Observations and version-based advisory candidates are not proof of exploitability or compromise. A zero count is not proof of safety. AI narratives, raw contact lists and workspace receipts are excluded.</p>
    <h2>Findings</h2>${sections || '<p>No structured finding returned; examine the coverage below before drawing conclusions.</p>'}
    <h2>Coverage and gaps</h2><table><thead><tr><th>Check</th><th>State</th><th>Evidence / limitation</th></tr></thead><tbody>${coverage}</tbody></table>
    ${comparison}
    <h2>Assessment limitations</h2><ul>${(a?.limitations ?? ['Limitations not recorded']).map(l=>'<li>'+esc(l)+'</li>').join('')}</ul><p class="meta">Review this report before sharing. Export contains only the recorded structured evidence.</p></body></html>`;
}
