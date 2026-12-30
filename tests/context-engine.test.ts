import test from 'node:test';
import assert from 'node:assert/strict';
import {assessment} from './fixtures/assessment';
import { contextForFinding,snapshotFromAssessment,compareSnapshots,openSnapshot,sealSnapshot,inspectDkimRecord,exposureRelationships } from '../contextEngine';
import {detectExposures} from '../server/assessment/detect';
import type {ReconReport,SurfaceAssessment} from '../types';
const path='https://example.com/';
const make=(time:string,present=true,state:'completed'|'partial'|'blocked'='completed')=>{
 const a=assessment();a.generatedAt=time;
 a.findings=present?[{...a.findings[0],id:'php-version-fixture',checkId:'php-version',status:'observed-exposure',advisory:undefined,asset:path,observedAt:time}]:[];
 a.coverage=[{checkId:'response-exposure',asset:path,status:state,label:'Response',detail:'Fixture check'}];return a;
};
const times=['2026-12-29T11:00:00.000Z','2026-12-30T11:00:00.000Z'];
test('context uses exact asset and check, never calls an advisory a confirmed exploit',()=>{
 const a=assessment();const c=contextForFinding(a,a.findings[0]);assert.match(c.conclusion,/not confirmed exploitable/);assert.ok(c.unknown.includes('Exact matching check coverage is not recorded.'));
 const p=make(times[0]);p.coverage[0].asset='https://example.com/other';assert.equal(contextForFinding(p,p.findings[0]).coverage.length,0);
});
test('comparison rules distinguish still/new/no match/failed check and never claim fixed',()=>{
 const old=snapshotFromAssessment(make(times[0]));
 assert.equal(compareSnapshots(old,snapshotFromAssessment(make(times[1])))[0].state,'still observed');
 assert.equal(compareSnapshots(old,snapshotFromAssessment(make(times[1],false)))[0].state,'not observed on recheck');
 for(const status of ['partial','blocked'] as const)assert.equal(compareSnapshots(old,snapshotFromAssessment(make(times[1],false,status)))[0].state,'not rechecked');
 const other=make(times[1],false);other.coverage[0].asset='https://example.com/other';assert.equal(compareSnapshots(old,snapshotFromAssessment(other))[0].state,'not rechecked');
 assert.equal(compareSnapshots(snapshotFromAssessment(make(times[0],false)),snapshotFromAssessment(make(times[1])))[0].state,'new observation');
 const advisory=assessment();advisory.generatedAt=times[0];assert.equal(compareSnapshots(snapshotFromAssessment(advisory),snapshotFromAssessment(make(times[1],false)))[0].state,'not rechecked');
 assert.throws(()=>compareSnapshots(old,old),/strictly earlier/);
 const publicScan=make(times[1],false);publicScan.mode='public';assert.throws(()=>compareSnapshots(old,snapshotFromAssessment(publicScan)),/same origin and assessment mode/);
});
test('sealed baseline verifies digest, rejects duplicate and unsafe query-bearing evidence',async()=>{
 const old=snapshotFromAssessment(make(times[0]));
 const sealed=await sealSnapshot(old);assert.deepEqual(await openSnapshot(sealed),old);
 const modified=JSON.parse(sealed);modified.snapshot.findings[0].title='tampered';await assert.rejects(openSnapshot(JSON.stringify(modified)),/integrity mismatch/);
 const a=make(times[0]);a.findings.push(a.findings[0]);assert.throws(()=>snapshotFromAssessment(a),/Duplicate/);
 a.findings.pop();a.findings[0].asset+='?key=x';assert.throws(()=>snapshotFromAssessment(a),/query and fragment/);
});
test('error or blocked response coverage cannot be counted as completed',()=>{
 for(const status of [401,403,429,500]){const d=detectExposures({url:path,status,headers:new Headers({'content-type':'text/html'}),text:'<html>error</html>'},times[0]);assert.equal(d.coverage.find(c=>c.checkId==='response-exposure')?.status,'partial');}
});
test('DKIM parser only reports supplied shape and never asserts validity',()=>{
 assert.match(inspectDkimRecord('v=DKIM1; p=YWJj'),/not verified/);assert.match(inspectDkimRecord('p='),/revocation marker/);
 assert.throws(()=>inspectDkimRecord('v=DKIM1; p=x; p=y'),/duplicate/);assert.throws(()=>inspectDkimRecord('v=DKIM1; k=rsa'),/No p=/);assert.throws(()=>inspectDkimRecord('v=DKIM1; p=%%%'),/base64/);
});
test('exposure map separates observed relationships from ownership; failed CT omitted',()=>{
 const r={target:{resolvedIPs:['192.0.2.1']},dns:{a:['192.0.2.1'],aaaa:[]},tls:{available:false,sans:[]},ct:{error:'failed',subdomains:['wrong.example.com']},tech:[{name:'PHP',evidence:'header'}]} as unknown as ReconReport;
 const rows=exposureRelationships(r);assert.equal(rows.length,3);assert.ok(rows.every(x=>x.value!=='wrong.example.com'));assert.match(rows[0].meaning,/ownership not established/);
});
