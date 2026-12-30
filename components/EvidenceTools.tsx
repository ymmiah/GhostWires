import React, { useRef, useState } from 'react';
import { IndicatorDesk, EvidenceRegister } from './NativeEvidenceDesk';
import { digestBytes, compareDigest, type HashAlgorithm } from '../evidenceHash';

function HashLaboratory() {
    const [algorithm, setAlgorithm] = useState<HashAlgorithm>('SHA-256');
    const [text, setText] = useState('');
    const [file, setFile] = useState<File | null>(null);
    const [expected, setExpected] = useState('');
    const [digest, setDigest] = useState('');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const generation = useRef(0);
    const invalidate = () => { generation.current++; setDigest(''); setError(''); setBusy(false); };
    const calculate = async () => {
        const run = ++generation.current;
        setError(''); setDigest(''); setBusy(true);
        try {
            if (file && file.size > 20 * 1024 * 1024) throw new Error('Choose a file no larger than 20 MiB.');
            const data = file ? await file.arrayBuffer() : new TextEncoder().encode(text).buffer;
            const hash = await digestBytes(data, algorithm);
            if (run === generation.current) setDigest(hash);
        } catch (err) { if (run === generation.current) setError(err instanceof Error ? err.message : 'Unable to calculate digest.'); }
        finally { if (run === generation.current) setBusy(false); }
    };
    const match = digest && expected.trim() ? compareDigest(digest, expected) : null;
    return <section aria-label="Hash laboratory" className="space-y-5">
        <header><p className="text-xs uppercase tracking-wider text-text-secondary">Local utilities</p><h2 className="text-3xl font-semibold mt-2">Hash laboratory</h2><p className="text-sm text-text-secondary mt-2">Calculate a file or text fingerprint without uploading it. A matching digest establishes byte equality with the supplied digest, not authorship or safety.</p></header>
        <div className="rounded-lg border border-hacker-green/20 bg-hacker-dark-2 p-5 space-y-4">
            <label className="block text-sm">Algorithm<select aria-label="Hash algorithm" className="block rounded-md bg-hacker-dark border border-hacker-green/30 p-2 mt-2" value={algorithm} onChange={e => { invalidate(); setAlgorithm(e.target.value as HashAlgorithm); }}>{['SHA-256', 'SHA-384', 'SHA-512'].map(a => <option key={a}>{a}</option>)}</select></label>
            <label className="block text-sm">Text<textarea aria-label="Hash text" maxLength={1000000} className="block w-full mt-2 bg-hacker-dark border border-hacker-green/30 rounded-md p-3 font-mono text-sm" rows={4} value={text} disabled={!!file} onChange={e => { invalidate(); setText(e.target.value); }} /></label>
            <label className="block text-sm">Or select a local file (20 MiB maximum)<input aria-label="Hash file" type="file" className="block mt-2 max-w-full" onChange={e => { invalidate(); setFile(e.target.files?.[0] || null); }} /></label>
            {file && <p className="text-xs text-text-secondary break-all">Selected file: {file.name} · {file.size} bytes</p>}
            <button className="nav-active" onClick={calculate} disabled={busy}>{busy ? 'Calculating…' : 'Calculate digest'}</button>
            {error && <p role="alert" className="text-hacker-red text-sm">{error}</p>}
            {digest && <div className="space-y-3"><label className="block text-sm">Calculated digest<output aria-label="Calculated digest" className="mt-2 block select-all break-all font-mono bg-hacker-dark rounded-md p-3">{digest}</output></label>
            <label className="block text-sm">Expected digest (optional)<input aria-label="Expected digest" value={expected} maxLength={256} onChange={e=>setExpected(e.target.value)} className="block mt-2 w-full rounded-md p-2 bg-hacker-dark border border-hacker-green/30 font-mono" /></label>
            {match && <p role="status" className={match === 'match' ? 'text-hacker-green' : 'text-hacker-red'}>{match === 'match' ? 'Digest matches.' : match === 'invalid' ? 'Expected digest has the wrong length or format.' : 'Digest does not match.'}</p>}</div>}
        </div>
        <div className="border border-hacker-green/20 bg-hacker-dark-2 rounded-lg p-4 text-sm"><h3 className="font-semibold">Privacy</h3><p className="text-text-secondary mt-2">No API key, upload, network lookup or password cracking. Digest computation uses your browser's Web Crypto implementation.</p></div>
    </section>;
}


export function EvidenceTools() {
    const [tool,setTool] = useState<'hash'|'indicator'|'register'>('hash');
    return <section aria-label="Evidence tools" className="max-w-6xl mx-auto space-y-5">
        <div><p className="text-xs uppercase tracking-wider text-text-secondary">GhostWires native utilities</p><h2 className="text-3xl font-semibold mt-2">Evidence workbench</h2><p className="text-sm text-text-secondary mt-1">Local, independent tools for defensive evidence. No external submissions.</p></div>
        <nav aria-label="Evidence tool navigation" className="flex flex-wrap gap-2 border-b border-hacker-green/20 pb-3">
            <button className={tool==='hash'?'nav-active':'nav-item'} aria-pressed={tool==='hash'} onClick={()=>setTool('hash')}>Hash laboratory</button>
            <button className={tool==='indicator'?'nav-active':'nav-item'} aria-pressed={tool==='indicator'} onClick={()=>setTool('indicator')}>Indicator inspector</button>
            <button className={tool==='register'?'nav-active':'nav-item'} aria-pressed={tool==='register'} onClick={()=>setTool('register')}>Evidence register</button>
        </nav>
        <div hidden={tool!=='hash'}><HashLaboratory/></div>
        <div hidden={tool!=='indicator'}><IndicatorDesk/></div>
        <div hidden={tool!=='register'}><EvidenceRegister/></div>
        <p className="text-xs text-text-secondary">Tools keep data in this browser view only. Navigating back to Assessment or closing the page discards unsaved evidence. Export before leaving if you need it.</p>
    </section>;
}
