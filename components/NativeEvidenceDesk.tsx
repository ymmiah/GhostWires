import React, { useRef, useState } from 'react';
import { inspectIndicator, type IndicatorInspection } from '../evidenceIndicator';
import { EVIDENCE_CATEGORIES, EVIDENCE_STATES, validateEvidenceRecord, sealEvidenceRegister, verifyEvidenceRegister, MAX_RECORDS, type EvidenceRecord, type Category, type Review } from '../evidenceRegister';

const field = 'block w-full rounded-md bg-hacker-dark border border-hacker-green/30 p-3 mt-2 text-sm text-text-primary';
const button = 'nav-active';
export function IndicatorDesk() {
    const [value,setValue] = useState('');
    const [result,setResult] = useState<IndicatorInspection|null>(null);
    const [error,setError] = useState('');
    return <section aria-label="Indicator inspector" className="rounded-lg border border-hacker-green/20 bg-hacker-dark-2 p-5 space-y-4">
        <h2 className="text-2xl font-semibold">Indicator inspector</h2>
        <p className="text-sm text-text-secondary">Validate the shape of a domain, web URL, IP address or hexadecimal digest locally. No network requests, enrichment or risk rating.</p>
        <label className="block">Indicator<input className={field} aria-label="Indicator" value={value} maxLength={2048} onChange={e=>{setValue(e.target.value);setResult(null);setError('');}} /></label>
        <button className={button} onClick={()=>{setResult(null);setError('');try{setResult(inspectIndicator(value));}catch(e){setError(e instanceof Error?e.message:'Invalid indicator.');}}}>Inspect format</button>
        {error && <p role="alert" className="text-hacker-red">{error}</p>}
        {result && <div role="status" className="rounded-md border border-hacker-green/30 p-4"><strong>{result.kind}</strong><p className="font-mono break-all my-2">{result.display}</p><p className="text-sm text-text-secondary">{result.note}</p></div>}
    </section>;
}
export function EvidenceRegister() {
    const [records,setRecords] = useState<EvidenceRecord[]>([]);
    const [category,setCategory] = useState<Category>('Configuration');
    const [source,setSource] = useState('');
    const [summary,setSummary] = useState('');
    const [observed,setObserved] = useState('');
    const [digest,setDigest] = useState('');
    const [error,setError] = useState('');
    const [status,setStatus] = useState('');
    const [busy,setBusy] = useState(false);
    const importRef=useRef<HTMLInputElement>(null);
    const gen=useRef(0);
    const add=()=>{
        setError('');setStatus('');
        try {
            if(records.length>=MAX_RECORDS)throw new Error('Register is full (100 records).');
            if(!observed)throw new Error('Choose the observation date and time; do not guess.');
            const r=validateEvidenceRecord({id:crypto.randomUUID(),category,source,summary,observedAt:new Date(observed).toISOString(),state:'unreviewed',evidenceSha256:digest.trim().toLowerCase()||null});
            setRecords(prev=>[...prev,r]);setSource('');setSummary('');setDigest('');setObserved('');setStatus('Observation added as unreviewed.');
        }catch(e){setError(e instanceof Error?e.message:'Unable to add record.');}
    };
    const download=async()=>{
        setBusy(true);setError('');setStatus('');const stamp=++gen.current;
        try{
            const sealed=await sealEvidenceRegister(records);
            if(stamp!==gen.current)return;
            const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([sealed],{type:'application/json'}));link.download='ghostwires-evidence-register.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);setStatus('Digest-checked bundle exported.');
        }catch(e){if(stamp===gen.current)setError(e instanceof Error?e.message:'Unable to export.');}
        finally{if(stamp===gen.current)setBusy(false);}
    };
    const load=async(file:File|undefined)=>{
        if(!file)return;setBusy(true);setError('');setStatus('');const stamp=++gen.current;
        try{
            if(file.size>256*1024)throw new Error('Bundle exceeds 256 KiB.');
            const imported=await verifyEvidenceRegister(await file.text());
            if(stamp!==gen.current)return;
            if(records.length)throw new Error('Clear the current register before importing. No records were changed.');
            // Imported review conclusions are not independently verified here. Retain original
            // source/observation labels but reset state for fresh review.
            setRecords(imported.map(r=>({...r,state:'unreviewed'})));setStatus('Digest matches. Imported observations require a fresh review.');
        }catch(e){if(stamp===gen.current)setError(e instanceof Error?e.message:'Unable to import.');}
        finally{if(stamp===gen.current){setBusy(false);if(importRef.current)importRef.current.value='';}}
    };
    return <section aria-label="Evidence register" className="space-y-4">
      <div className="rounded-lg border border-hacker-green/20 bg-hacker-dark-2 p-5 space-y-4">
        <h2 className="text-2xl font-semibold">Evidence register</h2>
        <p className="text-sm text-text-secondary">Record your own authorised, redacted observations. Nothing is uploaded or saved automatically. A digest verifies consistency, not identity or authenticity. Review before exporting.</p>
        <fieldset disabled={busy} className="space-y-4">
          <label className="block">Category<select aria-label="Evidence category" className={field} value={category} onChange={e=>setCategory(e.target.value as Category)}>{EVIDENCE_CATEGORIES.map(c=><option key={c}>{c}</option>)}</select></label>
          <label className="block">Source reference (no personal data or secrets)<input aria-label="Evidence source" className={field} maxLength={160} value={source} onChange={e=>setSource(e.target.value)}/></label>
          <label className="block">Observation date and time (local time)<input aria-label="Observation time" type="datetime-local" className={field} value={observed} onChange={e=>setObserved(e.target.value)}/></label>
          <label className="block">Redacted observation<textarea aria-label="Evidence summary" className={field} rows={3} maxLength={600} value={summary} onChange={e=>setSummary(e.target.value)}/></label>
          <label className="block">Original evidence SHA-256 (optional)<input aria-label="Evidence SHA-256" className={field} maxLength={64} value={digest} onChange={e=>setDigest(e.target.value)}/></label>
          <button className={button} onClick={add}>Add observation</button>
        </fieldset>
      </div>
      <div className="rounded-lg border border-hacker-green/20 bg-hacker-dark-2 p-5 space-y-4">
        <h3 className="font-semibold text-lg">{records.length} recorded observations</h3>
        {!records.length && <p className="text-text-secondary">No observations recorded. This is not a clean bill of health.</p>}
        {records.map((r,i)=><article key={r.id} className="border-t border-hacker-green/20 pt-4 space-y-2"><p className="text-xs text-text-secondary">{r.category} · {r.observedAt}</p><p className="font-semibold break-words">{r.summary}</p><p className="text-sm break-words">Source: {r.source}</p><p className="text-xs break-all text-text-secondary">Evidence digest: {r.evidenceSha256||'Not supplied'}</p><label className="block text-sm">Human review<select aria-label={'Review observation '+(i+1)} className={field} value={r.state} disabled={busy} onChange={e=>setRecords(prev=>prev.map(x=>x.id===r.id?{...x,state:e.target.value as Review}:x))}>{EVIDENCE_STATES.map(s=><option key={s}>{s}</option>)}</select></label><p className="text-xs text-text-secondary">Review state is user-entered; GhostWires has not independently confirmed it.</p></article>)}
        <div className="flex flex-wrap gap-2">
          <button className={button} disabled={!records.length||busy} onClick={download}>Export checked bundle</button>
          <button className="nav-item" disabled={!records.length||busy} onClick={()=>{if(window.confirm('Clear all local observations? Export first if you need them.')){setRecords([]);setStatus('Register cleared.');setError('');}}}>Clear register</button>
        </div>
        <label className="block text-sm">Import a checked GhostWires bundle (empty register only)<input ref={importRef} aria-label="Import evidence bundle" type="file" accept=".json,application/json" disabled={busy||records.length>0} className="block mt-2 max-w-full" onChange={e=>load(e.target.files?.[0])}/></label>
        {status&&<p role="status" className="text-hacker-green text-sm">{status}</p>}{error&&<p role="alert" className="text-hacker-red text-sm">{error}</p>}
      </div>
    </section>;
}
