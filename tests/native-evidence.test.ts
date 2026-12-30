import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectIndicator } from '../evidenceIndicator';
import { sealEvidenceRegister, validateEvidenceRecord, verifyEvidenceRegister } from '../evidenceRegister';

const record = {id:'fixture-01',category:'Mail security',source:'Authorised test report A',observedAt:'2026-12-30T14:00:00.000Z',summary:'Synthetic DNS observation.',state:'unreviewed',evidenceSha256:null};
test('indicators are format-only and do not expose URL paths, queries or credentials',()=>{
 assert.equal(inspectIndicator('Example.invalid').display,'example.invalid');
 assert.equal(inspectIndicator('192.0.2.1').kind,'IPv4 address');
 assert.equal(inspectIndicator('2001:db8::1').kind,'IPv6 address');
 assert.equal(inspectIndicator('a'.repeat(64)).kind,'SHA-256 digest');
 const u=inspectIndicator('https://example.invalid/privatepath?token=private#fragment');
 assert.equal(u.display,'https://example.invalid');assert.match(u.note,/No reputation/);
 for (const invalid of ['user@example.invalid','https://u:p@example.invalid','192.0.2.999','javascript:alert(1)','a b','https://localhost','a'.repeat(2049)]) assert.throws(()=>inspectIndicator(invalid));
});
test('strict typed evidence accepts only bounded records and explicitly rejects unknown fields and secrets',()=>{
 assert.deepEqual(validateEvidenceRecord(record),record);
 for (const invalid of [{...record,unknown:1},{...record,category:'other'},{...record,state:'verified vulnerability'},{...record,observedAt:'2026-02-30T14:00:00.000Z'},{...record,summary:'password=testing'},{...record,source:'someone@example.invalid'},{...record,summary:'x'.repeat(601)},{...record,evidenceSha256:'g'.repeat(64)}])assert.throws(()=>validateEvidenceRecord(invalid));
});
test('sealed evidence round-trip uses stable canonical record order and detects tampering',async()=>{
 const sealed=await sealEvidenceRegister([record]);
 assert.deepEqual(await verifyEvidenceRegister(sealed),[record]);
 const modified=JSON.parse(sealed);modified.records[0].summary='Different observation';
 await assert.rejects(verifyEvidenceRegister(JSON.stringify(modified)),/digest does not match/i);
 modified.records[0].injected='extra';await assert.rejects(verifyEvidenceRegister(JSON.stringify(modified)),/unsupported fields/);
 await assert.rejects(verifyEvidenceRegister('bad'),/Invalid JSON/);
 await assert.rejects(sealEvidenceRegister([record,record]),/Duplicate/);
 await assert.rejects(sealEvidenceRegister(Array.from({length:101},(_,i)=>({...record,id:'a'+i}))),/at most 100/);
 await assert.rejects(verifyEvidenceRegister('x'.repeat(256*1024+1)),/256 KiB/);
});
