import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,symlinkSync,rmSync,existsSync} from 'node:fs';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {WorkspaceStore} from '../server/workspace/store';
import {rateLimit} from '../server/rateLimit';

test('private workspace path enforcement rejects symlink files or parent aliases resolving into static dist',()=>{
 const cwd=process.cwd(),root=mkdtempSync(path.join(tmpdir(),'gw-redteam-path-'));
 try{
  process.chdir(root);mkdirSync('dist');mkdirSync('private');
  const published=path.join(root,'dist','synthetic.sqlite'),alias=path.join(root,'private','synthetic.sqlite');
  symlinkSync(published,alias);
  assert.throws(()=>new WorkspaceStore(alias),/not symlinks/i);
  assert.equal(existsSync(published),false);
  symlinkSync(path.join(root,'dist'),path.join(root,'private','alias'),'dir');
  assert.throws(()=>new WorkspaceStore(path.join(root,'private','alias','db.sqlite')),/resolve into public dist/i);
  assert.equal(existsSync(path.join(root,'dist','db.sqlite')),false);
  const legitimate=new WorkspaceStore(path.join(root,'private','safe.sqlite'));legitimate.close();
 }finally{process.chdir(cwd);rmSync(root,{recursive:true,force:true});}
});
test('bounded rate limiter fails closed on new identifiers and recovers after expiry',()=>{
 let now=0;const limit=rateLimit('synthetic',2,1000,2,()=>now);
 const invoke=(ip:string)=>{let status=200,called=false;const response={setHeader(){},status(v:number){status=v;return this;},json(){}};limit({ip} as any,response as any,()=>{called=true});return {status,called};};
 assert.equal(invoke('a').called,true);assert.equal(invoke('b').called,true);
 assert.equal(invoke('c').status,429);assert.equal(invoke('a').called,true);assert.equal(invoke('a').status,429);
 now=1001;assert.equal(invoke('c').called,true);
});

import {getProvider} from '../server/ai/providers';
import {withAiSlot} from '../server/assessment/slots';
import {mock} from 'node:test';
test('visitor BYOK cannot be redirected to an operator endpoint; upstream redirects rejected',async()=>{
 const previous=process.env.NIM_BASE_URL;process.env.NIM_BASE_URL='http://127.0.0.1:9999/local-fixture';
 let invoked=0;
 const fake=mock.method(globalThis,'fetch',async (url:unknown,opts:any)=>{
   invoked++;assert.equal(url,'https://integrate.api.nvidia.com/v1/chat/completions');assert.equal(opts.redirect,'error');
   return new Response(JSON.stringify({choices:[{message:{content:'fixture'}}]}),{status:200});
 });
 try{const result=await getProvider('nim','SYNTHETIC-NOT-A-REAL-KEY').complete([{role:'user',content:'fixture'}]);assert.equal(result,'fixture');assert.equal(invoked,1);}
 finally{fake.mock.restore();if(previous===undefined)delete process.env.NIM_BASE_URL;else process.env.NIM_BASE_URL=previous;}
});
test('optional provider response body and incomplete streaming are bounded (mocked transport)',async()=>{
 let body=new Response('x'.repeat(2*1024*1024+1),{status:200});
 const fake=mock.method(globalThis,'fetch',async()=>body);
 try{
   const provider=getProvider('nim','SYNTHETIC-LOCAL-FIXTURE');
   await assert.rejects(provider.complete([{role:'user',content:'fixture'}]),/exceeds supported size/);
   body=new Response('data: {"choices":[{"delta":{"content":"fixture"}}]}\n',{status:200});
   await assert.rejects(provider.stream([{role:'user',content:'fixture'}],()=>{}),/without a completion marker/);
 }finally{fake.mock.restore();}
});
test('optional AI concurrency rejects excess requests and releases on failure',async()=>{
 let release:()=>void;let release2:()=>void;
 const a=withAiSlot(()=>new Promise<void>(r=>{release=r;}));
 const b=withAiSlot(()=>new Promise<void>(r=>{release2=r;}));
 await assert.rejects(withAiSlot(async()=>0),/busy/);release!();release2!();await Promise.all([a,b]);
 await assert.rejects(withAiSlot(async()=>{throw Error('fixture');}),/fixture/);
 assert.equal(await withAiSlot(async()=>42),42);
});
test('provider deadline remains active while waiting for a stalled response body',async()=>{
 let cancelled=false;
 const fake=mock.method(globalThis,'fetch',async()=>new Response(new ReadableStream({start(){},cancel(){cancelled=true;}}),{status:200}));
 try{
   const provider=getProvider('nim','SYNTHETIC-LOCAL-FIXTURE');
   await assert.rejects(provider.complete([{role:'user',content:'fixture'}],{timeoutMs:1000}),/timed out/i);
   assert.equal(cancelled,true);
 }finally{fake.mock.restore();}
});
