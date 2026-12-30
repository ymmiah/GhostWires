import type { AssessmentCoverage, ReconReport, SurfaceAssessment, SurfaceFinding } from './types';
import { digestBytes } from './evidenceHash';

const responseChecks = new Set(['php-version','php-error','phpinfo','environment-file','php-source','git-metadata','directory-index','admin-phpmyadmin','admin-adminer','database-error-mysql','database-error-postgresql','database-error-sqlserver','database-error-oracle','database-error-sqlite','database-error-mongodb','database-error-redis','database-error-elasticsearch','database-error-unknown']);

export function contextForFinding(a: SurfaceAssessment, f: SurfaceFinding) {
    const advisory = f.status === 'potential-vulnerability';
    const response = f.checkId === 'php-eol' ? 'php-lifecycle' : f.checkId === 'technology-cve' ? 'technology-advisories' : f.checkId === 'composer-advisories' ? 'composer-advisories' : responseChecks.has(f.checkId) ? 'response-exposure' : '';
    const coverage = a.coverage.filter(c => c.checkId === response && (c.asset === f.asset || ((response === 'technology-advisories' || response === 'composer-advisories') && !c.asset)));
    const tech = a.technologyAdvisories?.filter(t => t.findingIds.includes(f.id)) || [];
    const unknown = [...f.limitations];
    if (!coverage.length) unknown.push('Exact matching check coverage is not recorded.');
    else if (coverage.some(c=>c.status!=='completed')) unknown.push('Matching check coverage is incomplete.');
    if (advisory) unknown.push('Installed build, applicable configuration and exploitability require owner evidence.');
    else unknown.push('An observed response signature does not establish the underlying source-code defect.');
    return { finding: f, conclusion: advisory ? 'Version/lifecycle or advisory candidate — not confirmed exploitable.' : 'Observed response indicator — root cause requires verification.', coverage, tech, unknown: [...new Set(unknown)] };
}
type SnapshotFinding = Pick<SurfaceFinding,'id'|'checkId'|'asset'|'title'|'status'|'severity'>;
type SnapshotCoverage = Pick<AssessmentCoverage,'checkId'|'asset'|'status'>;
export interface ComparisonSnapshot { schema:'ghostwires-comparison/v1'; scope:string; mode:'public'|'owner'; capturedAt:string; findings:SnapshotFinding[]; coverage:SnapshotCoverage[] }
const MAX = 512*1024;
function text(v:unknown,limit:number):v is string{return typeof v==='string'&&v.length>0&&v.length<=limit&&!/[\x00-\x1f\x7f]/.test(v);}
function origin(v:unknown): string {
 if(!text(v,2048))throw new Error('Invalid target scope.');
 const u=new URL(v);if(!['https:','http:'].includes(u.protocol)||u.username||u.password)return '';
 return u.origin;
}
function safeAsset(v:unknown,scope:string):string {
 if(!text(v,2048)||origin(v)!==scope)throw new Error('Asset outside recorded origin.');
 const u=new URL(v);if(u.search||u.hash)throw new Error('URL query and fragment evidence cannot be compared safely.');return u.href;
}
function exactKeys(v:unknown,required:string[],optional:string[]=[]){if(!v||typeof v!=='object'||Array.isArray(v))return false;const ks=Object.keys(v);return required.every(k=>ks.includes(k))&&ks.every(k=>required.includes(k)||optional.includes(k));}
function key(f:SnapshotFinding){return JSON.stringify([f.id,f.checkId,f.asset]);}
export function validateSnapshot(v:unknown):ComparisonSnapshot {
 const a=v as ComparisonSnapshot;
 if(!exactKeys(a,['schema','scope','mode','capturedAt','findings','coverage'])||a.schema!=='ghostwires-comparison/v1'||!['public','owner'].includes(a.mode)||a.scope!==origin(a.scope)||!text(a.capturedAt,40)||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(a.capturedAt)||!Number.isFinite(Date.parse(a.capturedAt))||new Date(a.capturedAt).toISOString()!==a.capturedAt||!Array.isArray(a.findings)||a.findings.length>500||!Array.isArray(a.coverage)||a.coverage.length>500)throw new Error('Invalid or oversized comparison snapshot.');
 const findings=a.findings.map(f=>{
  if(!exactKeys(f,['id','checkId','asset','title','status','severity'])||!text(f.id,250)||!text(f.checkId,160)||!text(f.title,1000)||!['potential-vulnerability','observed-exposure'].includes(f.status)||!['critical','high','medium','low','info'].includes(f.severity))throw new Error('Invalid finding record.');
  return {id:f.id,checkId:f.checkId,asset:safeAsset(f.asset,a.scope),title:f.title,status:f.status,severity:f.severity};
 });
 if(new Set(findings.map(key)).size!==findings.length)throw new Error('Duplicate finding identity.');
 const coverage=a.coverage.map(c=>{
  if(!exactKeys(c,['checkId','status'],['asset'])||!text(c.checkId,160)||!['completed','partial','not-assessed','blocked','error'].includes(c.status))throw new Error('Invalid coverage record.');
  return {checkId:c.checkId,...(c.asset!==undefined?{asset:safeAsset(c.asset,a.scope)}:{}),status:c.status};
 });
 return {schema:'ghostwires-comparison/v1',scope:a.scope,mode:a.mode,capturedAt:a.capturedAt,findings,coverage};
}
export function snapshotFromAssessment(a:SurfaceAssessment):ComparisonSnapshot {
 return validateSnapshot({schema:'ghostwires-comparison/v1',scope:a.scope,mode:a.mode,capturedAt:a.generatedAt,findings:a.findings.map(({id,checkId,asset,title,status,severity})=>({id,checkId,asset,title,status,severity})),coverage:a.coverage.map(({checkId,asset,status})=>({checkId,asset,status}))});
}
const encode=(s:string)=>{const b=new TextEncoder().encode(s);if(b.byteLength>MAX)throw new Error('Comparison bundle exceeds 512 KiB.');return b.buffer;};
export async function sealSnapshot(a:ComparisonSnapshot) {const snapshot=validateSnapshot(a);return JSON.stringify({snapshot,sha256:await digestBytes(encode(JSON.stringify(snapshot)),'SHA-256')},null,2);}
export async function openSnapshot(raw:string) {encode(raw);const p=JSON.parse(raw);if(!p||Object.keys(p).sort().join(',')!=='sha256,snapshot'||!/^([a-f0-9]{64})$/.test(p.sha256))throw new Error('Invalid snapshot envelope.');const s=validateSnapshot(p.snapshot);if(await digestBytes(encode(JSON.stringify(s)),'SHA-256')!==p.sha256)throw new Error('Snapshot integrity mismatch.');return s;}
export function compareSnapshots(old:ComparisonSnapshot,current:ComparisonSnapshot) {
 old=validateSnapshot(old);current=validateSnapshot(current);
 if(old.scope!==current.scope||old.mode!==current.mode||Date.parse(old.capturedAt)>=Date.parse(current.capturedAt))throw new Error('Use the same origin and assessment mode, with a strictly earlier baseline.');
 const before=new Map(old.findings.map(f=>[key(f),f])),after=new Map(current.findings.map(f=>[key(f),f]));
 const rows:{finding:SnapshotFinding;state:'still observed'|'new observation'|'not observed on recheck'|'not rechecked';reason:string}[]=[];
 for(const [k,f] of before){
  if(after.has(k)){rows.push({finding:after.get(k)!,state:'still observed',reason:'Same finding identity and exact asset returned.'});continue;}
  const recheck=current.coverage.filter(c=>c.checkId==='response-exposure'&&c.asset===f.asset);
  const oldCheck=old.coverage.filter(c=>c.checkId==='response-exposure'&&c.asset===f.asset);
  // Version/advisory inventory can change or disappear independently of remediation.
  const comparable=f.status==='observed-exposure'&&responseChecks.has(f.checkId)&&recheck.length>0&&oldCheck.length>0&&[...recheck,...oldCheck].every(c=>c.status==='completed');
  rows.push({finding:f,state:comparable?'not observed on recheck':'not rechecked',reason:comparable?'Same exact response scope completed; finding was not returned. This is not proof of a fix.':'Exact comparable response coverage or advisory applicability is not established.'});
 }
 for(const [k,f] of after)if(!before.has(k))rows.push({finding:f,state:'new observation',reason:'Finding not returned by baseline; this does not prove it is newly introduced.'});
 return rows;
}
export function exposureRelationships(r:ReconReport) {
 const items:{label:string;value:string;source:string;meaning:string}[]=[];
 const add=(label:string,value:string,source:string,meaning:string)=>{if(value&&items.length<100)items.push({label,value,source,meaning});};
 for(const ip of [...new Set(r.target.resolvedIPs)])add('Connection address',ip,'Pinned HTTP target address','Observed address for this request; ownership not established.');
 for(const ip of [...new Set([...r.dns.a,...r.dns.aaaa])])add('DNS address',ip,'DNS A/AAAA response','Resolver observation; not proof of hosting ownership.');
 if(r.tls.available){if(r.tls.subject)add('Certificate subject',r.tls.subject,'TLS handshake','Certificate identity claim.');for(const name of r.tls.sans.slice(0,20))add('Certificate name',name,'TLS SAN extension','Certificate scope only; reachability not established.');}
 for(const name of !r.ct.enabled||r.ct.error?[]:r.ct.subdomains.slice(0,20))add('CT observation',name,'Public certificate record','Historical/public certificate association only.');
 for(const t of r.tech.slice(0,30))add('Technology',t.name+(t.version?' '+t.version:''),t.evidence,'Observed signature or publisher claim; installed runtime unverified.');
 return items;
}
export function inspectDkimRecord(value:string){
 if(!value.trim()||value.length>8192||/[\x00-\x1f\x7f]/.test(value))throw new Error('Supply one bounded, unfolded DNS TXT record.');
 const tags=new Map<string,string>();
 for(const part of value.split(';')){if(!part.trim())continue;const m=part.trim().match(/^([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*(.*)$/);if(!m||tags.has(m[1]))throw new Error('Malformed or duplicate tag.');tags.set(m[1],m[2].trim());}
 if(tags.has('v')&&tags.get('v')!=='DKIM1')throw new Error('Unsupported DKIM version label.');
 if(!tags.has('p'))throw new Error('No p= public-key tag supplied.');
 const key=tags.get('p')!.replace(/ /g,'');
 if(!key)return 'An empty p= tag was supplied (revocation marker). DNS publication was not checked.';
 if(!/^[A-Za-z0-9+/]+={0,2}$/.test(key)||key.replace(/=+$/,'').length%4===1)throw new Error('Public-key value is not plausible base64.');
 return 'A non-empty base64-shaped public-key value was supplied. Key strength, validity, DNS publication and message signature are not verified.';
}
