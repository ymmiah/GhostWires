import {test,mock} from 'node:test';
import assert from 'node:assert/strict';
import {auditHeaders} from '../server/headersAudit';
import {affectedProductEvidence} from '../server/assessment/technologyAdvisories';
import {tlsIntel} from '../server/tlsIntel';
test('header presence does not falsely imply a valid header',()=>{
 const headers=new Headers({'strict-transport-security':'x-max-age=31536000','content-security-policy':'script-src frame-ancestors','x-content-type-options':'not-nosniff','x-frame-options':'ALLOW-FROM https://example.invalid'});
 const report=auditHeaders(headers,[],true);
 for(const id of ['strict-transport-security','x-content-type-options','x-frame-options'])assert.match(report.findings.find(f=>f.header===id)!.note,/Weak/);
 const absent=auditHeaders(new Headers({'content-security-policy':'script-src frame-ancestors'}),[],true);
 assert.equal(absent.findings.find(f=>f.header==='x-frame-options')?.present,false);
 const restricted=auditHeaders(new Headers({'content-security-policy':"default-src 'self'; frame-ancestors 'none'"}),[],true);
 assert.equal(restricted.findings.find(f=>f.header==='x-frame-options')?.present,true);
});
test('unsupported CPE applicability cannot be treated as a complete no-match',()=>{
 const c='cpe:2.3:a:php:php:*:*:*:*:*:*:*:*';
 const row=(m:object)=>[{nodes:[{cpeMatch:[{vulnerable:true,criteria:c,...m}]}]}];
 assert.deepEqual(affectedProductEvidence(row({versionEndExcluding:'8.2.0'}),'php','php','8.1.0'),{match:true,incomplete:false});
 assert.deepEqual(affectedProductEvidence(row({versionEndExcluding:'not-a-stable-version'}),'php','php','8.1.0'),{match:false,incomplete:true});
 assert.deepEqual(affectedProductEvidence(row({criteria:'malformed'}),'php','php','8.1.0'),{match:false,incomplete:true});
 assert.deepEqual(affectedProductEvidence(row({versionEndExcluding:'8.2.0'}),'php','php','8.3.0'),{match:false,incomplete:false});
});
test('TLS collection refuses missing or blocked pinned addresses before contacting a host',async()=>{
 for(const ip of [undefined,'127.0.0.1','::1'])assert.equal((await tlsIntel('example.invalid',ip)).available,false);
});

import {factDigest} from '../server/ai/intel';
import {safeExternalHref} from '../components/ui';
import type {ReconReport} from '../types';
test('AI fact digest omits raw page sample and contacts and preserves unknown source states',()=>{
 const r={target:{finalUrl:'https://example.invalid/',status:200,resolvedIPs:[],redirectChain:[]},dns:{a:[],aaaa:[],ns:[],mx:[],emailSecurity:{spf:null,dmarcPolicy:null,findings:[]},caa:[],reverse:{}},tls:{available:false,sans:[]},headers:{grade:'A',score:100,findings:[],disclosure:[],cookies:[]},tech:[],contacts:{emails:['private@example.invalid'],phones:['1234567'],socials:[],addresses:[]},robots:{disallow:[]},sitemap:{found:false,urlCount:0},securityTxt:{found:false},ct:{enabled:true,error:'unavailable',subdomains:[]},wayback:{},forms:[],meta:{title:'Contact hidden@example.invalid',description:'',headings:{h1:[]},og:{},jsonLdTypes:[],textSample:'PRIVATE_PAGE_SAMPLE'},accessibility:{score:100,issues:[]},links:[],images:[]} as unknown as ReconReport;
 const d=factDigest(r);const text=JSON.stringify(d);
 assert.ok(!text.includes('private@example.invalid')&&!text.includes('hidden@example.invalid')&&!text.includes('PRIVATE_PAGE_SAMPLE')&&!text.includes('1234567'));
 assert.equal(d.surface.ctSubdomains,null);assert.equal(d.surface.sitemapUrls,null);assert.equal(d.surface.securityTxt,'unknown');assert.deepEqual(d.accessibility,{status:'unknown or incomplete'});
});
test('untrusted displayed links only activate for HTTP(S) without URL credentials',()=>{
 for(const s of ['javascript:alert(1)','data:text/html,hello','https://u:p@example.invalid','not a url'])assert.equal(safeExternalHref(s),null);
 assert.equal(safeExternalHref('https://example.invalid/a'),'https://example.invalid/a');
});
