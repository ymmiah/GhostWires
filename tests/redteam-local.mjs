// Controlled adversarial acceptance against the compiled GhostWires instance.
// Fixed loopback addresses, synthetic tenants and records only. No live targets,
// brute-force loops, real credentials, provider calls or destructive host actions.
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,mkdirSync,symlinkSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {WorkspaceStore} from '../server/workspace/store.ts';
import {assessment} from './fixtures/assessment.ts';

const root=mkdtempSync(path.join(tmpdir(),'ghostwires-redteam-'));
const db=path.join(root,'fixture.sqlite');
const store=new WorkspaceStore(db);
const password='Local-red-team-fixture-only-2026!';
const checks=[];
const children=[];
let count=0,readinessRequests=0;
const base='http://127.0.0.1:3467', dev='http://127.0.0.1:3468';
const add=(name,expected,actual,pass)=>{checks.push({name,expected,actual,pass});console.log((pass?'PASS ':'FAIL ')+name+' — '+actual);};
const equal=(name,actual,expected)=>add(name,String(expected),String(actual),actual===expected);
async function request(server,route,options={}){
 if(![base,dev].includes(server)||!route.startsWith('/api/'))throw new Error('Local test scope violation.');
 if(++count>80)throw new Error('Local request budget exceeded.');
 return fetch(server+route,{...options,redirect:'error',signal:AbortSignal.timeout(7000)});
}
async function start(port,mode,workspace){
 const env={PATH:process.env.PATH,HOST:'127.0.0.1',PORT:String(port),NODE_ENV:mode,GHOSTWIRES_BYOK_ONLY:'1',GHOSTWIRES_WORKSPACE_DB:workspace,TRUST_PROXY:'loopback'};
 const p=spawn(process.execPath,['dist-server/server.cjs'],{env,stdio:['ignore','pipe','pipe']});children.push(p);
 let diagnostic='';p.stderr.on('data',d=>diagnostic+=d);p.stdout.on('data',d=>diagnostic+=d);
 const endpoint=port===3467?base:dev;
 for(let i=0;i<70;i++){try{readinessRequests++;const res=await fetch(endpoint+'/api/health',{signal:AbortSignal.timeout(500)});if(res.ok)return;}catch{}await new Promise(r=>setTimeout(r,100));}
 throw new Error('Fixture server failed to start: '+diagnostic.slice(-300));
}
const json=(body,headers={})=>({method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});
const headers=(p,changes={})=>({'content-type':'application/json','cookie':p.cookie,'x-workspace-csrf':p.csrf,...changes});
async function login(email){
 const res=await request(base,'/api/workspace/login',json({email,password}));
 assert.equal(res.status,200);
 const body=await res.json(),cookie=res.headers.get('set-cookie');
 add('Login cookie security: '+email.split('@')[0],'Secure, HttpOnly, SameSite=Strict', 'cookie attributes inspected',/^__Host-gw_workspace=.*HttpOnly.*Secure.*SameSite=Strict/.test(cookie));
 return {csrf:body.csrfToken,cookie:cookie.split(';')[0],token:cookie.split(';')[0].split('=')[1]};
}
try{
 await store.createAccount('alpha','owner-a@example.invalid',password,'owner');
 await store.createAccount('beta','owner-b@example.invalid',password,'owner');
 await store.createAccount('alpha','viewer-a@example.invalid',password,'viewer');
 await store.createAccount('alpha','analyst-a@example.invalid',password,'analyst');
 await start(3467,'production',db);await start(3468,'development','');
 equal('Unauthenticated workspace listing',(await request(base,'/api/workspace/investigations')).status,401);
 equal('Invalid session cookie rejected',(await request(base,'/api/workspace/investigations',{headers:{cookie:'__Host-gw_workspace=synthetic-invalid'}})).status,401);
 const owner=await login('owner-a@example.invalid'),other=await login('owner-b@example.invalid'),viewer=await login('viewer-a@example.invalid'),analyst=await login('analyst-a@example.invalid');
 let a=assessment();const principal=store.session(owner.token);assert.ok(principal);
 const receipt=store.receipt(a,principal);
 const save=await request(base,'/api/workspace/investigations',json({assessment:a,receipt},headers(owner)));equal('Authorised synthetic record saved',save.status,201);
 const item=await save.json(),route='/api/workspace/investigations/'+item.id;
 equal('Owner reads own synthetic record',(await request(base,route,{headers:headers(owner)})).status,200);
 equal('Other tenant cannot read record',(await request(base,route,{headers:headers(other)})).status,404);
 equal('Other tenant cannot modify record',(await request(base,route,{method:'PATCH',headers:headers(other),body:JSON.stringify({state:'in-review',note:'fixture',version:1})})).status,404);
 equal('Other tenant cannot delete record',(await request(base,route,{method:'DELETE',headers:headers(other),body:'{}'})).status,404);
 equal('Read-only viewer can view permitted tenant record',(await request(base,route,{headers:headers(viewer)})).status,200);
 equal('Viewer cannot create a record',(await request(base,'/api/workspace/investigations',json({assessment:a,receipt},headers(viewer)))).status,403);
 equal('Read-only viewer cannot edit',(await request(base,route,{method:'PATCH',headers:headers(viewer),body:JSON.stringify({state:'in-review',note:'fixture',version:1})})).status,403);
 equal('Read-only viewer cannot delete',(await request(base,route,{method:'DELETE',headers:headers(viewer),body:'{}'})).status,403);
 equal('Analyst cannot delete',(await request(base,route,{method:'DELETE',headers:headers(analyst),body:'{}'})).status,403);
 equal('Cross-origin state change blocked',(await request(base,route,{method:'PATCH',headers:headers(owner,{origin:'https://not-authorised.invalid'}),body:JSON.stringify({state:'in-review',note:'fixture',version:1})})).status,403);
 equal('Missing CSRF token blocked',(await request(base,route,{method:'PATCH',headers:headers(owner,{'x-workspace-csrf':''}),body:JSON.stringify({state:'in-review',note:'fixture',version:1})})).status,403);
 equal('Stale review version blocked',(await request(base,route,{method:'PATCH',headers:headers(owner),body:JSON.stringify({state:'in-review',note:'fixture',version:0})})).status,409);
 equal('Resolution without reason blocked',(await request(base,route,{method:'PATCH',headers:headers(owner),body:JSON.stringify({state:'resolved',note:'',version:1})})).status,400);
 equal('Foreign session receipt rejected',(await request(base,'/api/workspace/investigations',json({assessment:a,receipt},headers(other)))).status,403);
 equal('Edited evidence receipt rejected',(await request(base,'/api/workspace/investigations',json({assessment:{...a,limitations:['changed fixture']},receipt},headers(owner)))).status,403);
 equal('Authorised analyst review works',(await request(base,route,{method:'PATCH',headers:headers(analyst),body:JSON.stringify({state:'in-review',note:'Reviewed synthetic evidence.',version:1})})).status,200);
 equal('Original evidence remains intact',(await request(base,route,{headers:headers(owner)})).status,200);
 const read=await request(base,route,{headers:headers(owner)});const original=await read.json();add('Evidence snapshot unchanged','same findings',JSON.stringify(original.assessment.findings)===JSON.stringify(a.findings)?'same findings':'difference',JSON.stringify(original.assessment.findings)===JSON.stringify(a.findings));
 equal('Logout revoked session',(await request(base,'/api/workspace/logout',json({},headers(owner)))).status,200);
 equal('Revoked session cannot read record',(await request(base,route,{headers:headers(owner)})).status,401);
 for(const [name,body,status]of[
 ['Private target rejected',{url:'http://127.0.0.1'},403],
 ['Reserved documentation target rejected',{url:'https://192.0.2.1'},403],
 ['Unsupported protocol rejected',{url:'ftp://example.invalid'},400],
 ['Missing owner proof rejected',{url:'https://example.invalid',mode:'owner'},403],
 ['Public inventory injection rejected',{url:'https://example.invalid',inventory:[{name:'fixture/package',version:'1.0.0'}]},403],
 ['Invalid scan mode rejected',{url:'https://example.invalid',mode:'unknown'},400],
 ]) equal(name,(await request(base,'/api/recon',json(body))).status,status);
 equal('Credential-bearing target rejected',(await request(base,'/api/recon',json({url:'https://fixture:placeholder@example.invalid'}))).status,400);
 equal('Invalid crawl budget rejected',(await request(base,'/api/crawl',json({url:'https://example.invalid',maxPages:99,maxDepth:2}))).status,400);
 equal('Image proxy blocks loopback',(await request(base,'/api/proxy?url='+encodeURIComponent('http://127.0.0.1/'))).status,403);
 equal('BYOK-only request without key blocked',(await request(base,'/api/ai/analyze',json({report:{target:{}}}))).status,401);
 equal('Unrecognised provider rejected before outbound request',(await request(base,'/api/ai/verify',json({}, {'x-ghostwires-api-key':'SYNTHETIC-KEY-NOT-REAL','x-ghostwires-provider':'unrecognised'}))).status,400);
 const malformed=await request(dev,'/api/recon',{method:'POST',headers:{'content-type':'application/json'},body:'{"password": SYNTHETIC_PRIVATE_MARKER}'});
 equal('Malformed request gives controlled 400',malformed.status,400);
 const malformedText=await malformed.text();add('Malformed JSON does not expose stack or private marker','generic JSON only',!malformedText.includes('SyntaxError')&&!malformedText.includes('SYNTHETIC_PRIVATE_MARKER')?'generic response':'unexpected detail',!malformedText.includes('SyntaxError')&&!malformedText.includes('SYNTHETIC_PRIVATE_MARKER')&&malformed.headers.get('content-type').includes('json'));
 const large=await request(dev,'/api/recon',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({value:'x'.repeat(5*1024*1024)})});
 equal('Oversized JSON body rejected',large.status,413);
 const oversizedText=await large.text();add('Oversized request response is bounded','generic JSON',oversizedText.length<512?'bounded generic response':'oversized response',oversizedText.length<512&&large.headers.get('content-type').includes('json'));
 const pathFixture=path.join(root,'path-test');mkdirSync(pathFixture);mkdirSync(path.join(pathFixture,'dist'));mkdirSync(path.join(pathFixture,'private'));
 const published=path.join(pathFixture,'dist','fixture.sqlite'),alias=path.join(pathFixture,'private','fixture.sqlite');
 symlinkSync(published,alias);
 const blocked=spawnSync(process.execPath,[path.resolve('dist-server/server.cjs')],{cwd:pathFixture,timeout:5000,env:{PATH:process.env.PATH,NODE_ENV:'production',HOST:'127.0.0.1',PORT:'3469',GHOSTWIRES_BYOK_ONLY:'1',GHOSTWIRES_WORKSPACE_DB:alias},encoding:'utf8'});
 add('Unsafe workspace path refuses compiled server startup','nonzero exit; no public file',String(blocked.status)+' · public file: '+existsSync(published),blocked.status!==null&&blocked.status!==0&&!existsSync(published));
 const health=await request(base,'/api/health');add('Production security headers retained','nosniff and strict CSP',health.headers.get('x-content-type-options'),health.headers.get('x-content-type-options')==='nosniff'&&health.headers.get('content-security-policy')?.includes("script-src 'self'"));
 add('Request budget respected','<=80',String(count),count<=80);
}catch(e){add('Harness completed without error','complete',e instanceof Error?e.name:'error',false);throw e;}finally{
 for(const p of children){p.kill();await new Promise(resolve=>p.once('close',resolve));}
 store.close();rmSync(root,{recursive:true,force:true});
 const result={scope:'Compiled loopback application, synthetic accounts/records, no live targets or real credentials',requests:count,readinessRequests,passed:checks.filter(x=>x.pass).length,failed:checks.filter(x=>!x.pass).length,checks};
 if(process.env.GHOSTWIRES_REDTEAM_OUT){mkdirSync(path.dirname(process.env.GHOSTWIRES_REDTEAM_OUT),{recursive:true});writeFileSync(process.env.GHOSTWIRES_REDTEAM_OUT,JSON.stringify(result,null,2));}
 console.log(JSON.stringify({scope:result.scope,requests:count,readinessRequests,passed:result.passed,failed:result.failed}));if(result.failed)process.exitCode=1;
}
