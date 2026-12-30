import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { detectExposures } from '../../server/assessment/detect.ts';
import { auditHeaders } from '../../server/headersAudit.ts';
import { evaluateMailRecords } from '../../server/dnsIntel.ts';
import { affectedProductEvidence } from '../../server/assessment/technologyAdvisories.ts';

// No actual targets or advisory services: direct calls are against frozen input.
let outboundAttempts = 0;
globalThis.fetch = async () => { outboundAttempts++; throw new Error('Network forbidden by benchmark'); };
const challenge=process.argv.includes('--challenge');
const bytes=readFileSync(new URL(challenge?'./challenge-v1.json':'./corpus-v1.json', import.meta.url));
const hash=createHash('sha256').update(bytes).digest('hex');
if(hash!==(challenge?'d942765f99003670e60fad0f6f32ee78823c91b68b1225a689ec3652d02e6366':'8a2c52c8dc548c3871ef63b319543a7800eaac7fd792227f41ab5bdd5785456d')) throw new Error('Frozen corpus changed');
const corpus=JSON.parse(bytes);
const uniq=x=>[...new Set(x)].sort();
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const signalRules=[
 ['spf-all',/^SPF permits all/],['spf-neutral',/^SPF uses neutral/],['spf-soft',/^SPF uses soft-fail/],['spf-duplicate',/^Multiple SPF/],['spf-missing',/^No SPF/],['dmarc-monitor',/^DMARC policy is monitor-only/],['dmarc-invalid',/^DMARC policy could not/],['dmarc-duplicate',/^Multiple DMARC/],['dmarc-missing',/^No DMARC/],['mx-missing',/^No explicit MX/],['null-mx',/^A null MX/],['caa-missing',/^No CAA/],['spf-unknown',/^SPF lookup unavailable/],['dmarc-unknown',/^DMARC lookup unavailable/],['mx-unknown',/^MX lookup unavailable/],['caa-unknown',/^CAA lookup unavailable/],
];
const rows=[];
for(const c of corpus.cases){
 let expected=c.expected, actual, expectedPos=[],actualPos=[],coverageCorrect=true;
 if(c.group==='response'){
  const p=c.page;const result=detectExposures({url:p.url,status:p.status,text:p.body,headers:new Headers(p.headers),truncated:p.truncated},corpus.asOf);
  expected={findings:uniq(expected.findings),coverage:expected.coverage};
  actual={findings:uniq(result.findings.map(f=>f.checkId)),coverage:result.coverage.find(f=>f.checkId==='response-exposure')?.status};
  expectedPos=expected.findings;actualPos=actual.findings;coverageCorrect=expected.coverage===actual.coverage;
  if(JSON.stringify(result).includes('FAKE_FIXTURE_VALUE')) throw new Error(`Synthetic secret marker escaped in ${c.id}`);
 }else if(c.group==='headers'){
  const row=auditHeaders(new Headers(c.headers),[],c.https).findings.find(f=>f.header===c.header);
  actual={state:!row?.present?'missing':row.note.startsWith('Weak:')?'weak':'present'};
  expectedPos=expected.state==='present'?[]:[expected.state];actualPos=actual.state==='present'?[]:[actual.state];
 }else if(c.group==='mail'){
  const r=evaluateMailRecords(c.records);const signals=r.findings.map(f=>signalRules.find(x=>x[1].test(f))?.[0]??`unclassified:${f}`);
  expected={signals:uniq(expected.signals),states:expected.states??{}};
  actual={signals:uniq(signals),states:Object.fromEntries(Object.keys(expected.states).map(k=>[k,r.recordStates?.[k]]))};
  expectedPos=expected.signals;actualPos=actual.signals;coverageCorrect=same(expected.states,actual.states);
 }else if(c.group==='cpe'){
  actual=affectedProductEvidence(c.configuration,c.vendor,c.product,c.version);
  expectedPos=expected.match?['match']:[];actualPos=actual.match?['match']:[];coverageCorrect=expected.incomplete===actual.incomplete;
 }else throw new Error('Unrecognised group');
 const tp=expectedPos.filter(x=>actualPos.includes(x)); const fp=actualPos.filter(x=>!expectedPos.includes(x)); const fn=expectedPos.filter(x=>!actualPos.includes(x));
 rows.push({id:c.id,group:c.group,expected,actual,passed:same(expected,actual),tp,fp,fn,coverageCorrect});
}
const metrics=rs=>{const tp=rs.reduce((n,r)=>n+r.tp.length,0),fp=rs.reduce((n,r)=>n+r.fp.length,0),fn=rs.reduce((n,r)=>n+r.fn.length,0);const clean=rs.filter(r=>!r.tp.length&&!r.fn.length);return {cases:rs.length,passed:rs.filter(r=>r.passed).length,truePositive:tp,falsePositive:fp,falseNegative:fn,precision:tp+fp?tp/(tp+fp):null,recall:tp+fn?tp/(tp+fn):null,negativeCases:clean.length,negativeCasesWithFalseAlarms:clean.filter(r=>r.fp.length).length,coverageMismatches:rs.filter(r=>!r.coverageCorrect).length};};
const implementationSha256=Object.fromEntries(['server/assessment/detect.ts','server/headersAudit.ts','server/dnsIntel.ts','server/assessment/technologyAdvisories.ts'].map(path=>[path,createHash('sha256').update(readFileSync(new URL('../../'+path,import.meta.url))).digest('hex')]));
const report={implementationSha256,schema:'ghostwires-benchmark-results/v1',corpusSha256:hash,asOf:corpus.asOf,sourceRevision:process.env.GHOSTWIRES_BENCHMARK_REVISION||'working-tree',scope:corpus.labelMethod,outboundFetchAttempts:outboundAttempts,overall:metrics(rows),byGroup:Object.fromEntries([...new Set(rows.map(r=>r.group))].map(g=>[g,metrics(rows.filter(r=>r.group===g))])),rows};
if(outboundAttempts)throw new Error('Network attempt detected');
const out=process.env.GHOSTWIRES_BENCHMARK_OUT||(challenge?'browser-evidence/accuracy-challenge.json':'browser-evidence/accuracy-benchmark.json'); mkdirSync(dirname(out),{recursive:true});writeFileSync(out,JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({overall:report.overall,byGroup:report.byGroup,failingCases:rows.filter(r=>!r.passed).map(({id,expected,actual})=>({id,expected,actual}))},null,2));
if(process.argv.includes('--gate')&&rows.some(r=>!r.passed)) process.exitCode=1;
