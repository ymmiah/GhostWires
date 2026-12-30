export interface IndicatorInspection { kind: 'SHA-256 digest' | 'SHA-384 digest' | 'SHA-512 digest' | 'IPv4 address' | 'IPv6 address' | 'Domain' | 'Web URL'; display: string; note: string; }
function domain(s: string): boolean {
    return s.length <= 253 && s.includes('.') && s.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part)) && /[a-z]/i.test(s.split('.').at(-1)!);
}
function ipv4(s: string): boolean {
    return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) && s.split('.').every(x => String(Number(x)) === x && Number(x) <= 255);
}
const noInference = 'Format only. No reputation, ownership, reachability or safety conclusion.';
export function inspectIndicator(input: string): IndicatorInspection {
    const s = input.trim();
    if (!s || s.length > 2048 || /[\x00-\x20\x7f]/.test(s)) throw new Error('Enter a single, bounded indicator without spaces or control characters.');
    if (/^[a-f0-9]+$/i.test(s)) {
        const algorithm = ({64:'SHA-256 digest',96:'SHA-384 digest',128:'SHA-512 digest'} as const)[s.length as 64 | 96 | 128];
        if (algorithm) return {kind:algorithm,display:s.toLowerCase(),note:'Hexadecimal length matches this digest format; algorithm and file identity are not established.'};
    }
    if (ipv4(s)) return {kind:'IPv4 address',display:s,note:noInference};
    if (/^[0-9a-f:]+$/i.test(s) && s.includes(':')) {
        try { const u = new URL('http://[' + s + ']/'); return {kind:'IPv6 address',display:u.hostname.slice(1,-1),note:noInference}; } catch { throw new Error('Invalid IPv6 address.'); }
    }
    if (domain(s)) return {kind:'Domain',display:s.toLowerCase(),note:noInference};
    if (/^https?:\/\//i.test(s)) {
        const u = new URL(s);
        if (u.username || u.password) throw new Error('Credential-bearing URLs are not accepted.');
        // Expose origin only; even URL paths may hold identifiers.
        if (!(domain(u.hostname) || ipv4(u.hostname) || u.hostname.startsWith('['))) throw new Error('Unsupported web host.');
        return {kind:'Web URL',display:u.origin,note:'Origin only; path, query and fragment omitted. ' + noInference};
    }
    throw new Error('Unsupported format. Use a domain, standard IP address, HTTP(S) URL or hexadecimal SHA digest.');
}
