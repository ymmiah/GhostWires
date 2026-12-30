// GhostWires Mk.IV — HTTP security header audit
import type { HeadersAudit, HeaderFinding, Severity } from '../types';

interface Check { header: string; weight: number; missing: Severity; note: string; validate?: (v: string) => string | null; }

function hstsWeak(value:string):string|null{
 const matches=value.split(';').map(x=>x.trim()).filter(x=>/^max-age\s*=/i.test(x));
 if(matches.length!==1||!/^max-age\s*=\s*\d+$/i.test(matches[0]))return 'one valid max-age directive was not established';
 const number=Number(matches[0].split('=')[1].trim());
 return !Number.isSafeInteger(number)||number<15552000?'max-age is invalid or under 180 days':null;
}
function cspFrameAncestors(value:string):boolean{
 // Only recognise simple, unambiguous restriction; other policies need manual interpretation.
 const parts=value.split(';').map(x=>x.trim()).filter(x=>/^frame-ancestors(?:\s|$)/i.test(x));
 return !value.includes(',')&&parts.length===1&&/^frame-ancestors\s+'(?:none|self)'$/i.test(parts[0]);
}
function cspWeak(value: string): string | null {
 const directives = new Map<string, string[]>();
 for (const part of value.split(';')) {
   const [name, ...tokens] = part.trim().split(/\s+/);
   if (!name) continue;
   const key = name.toLowerCase();
   // A comma may separate multiple policies; basic checks must not infer how
   // those policies intersect. Flag for interpretation rather than strong credit.
   if (part.includes(',') || directives.has(key)) return 'multiple or duplicate CSP directives need interpretation';
   directives.set(key, tokens);
 }
 const known = new Set(['default-src','script-src','script-src-elem','script-src-attr','style-src','style-src-elem','style-src-attr','img-src','font-src','connect-src','media-src','object-src','frame-src','child-src','worker-src','manifest-src','base-uri','form-action','frame-ancestors','sandbox','upgrade-insecure-requests','block-all-mixed-content','trusted-types','require-trusted-types-for','report-uri','report-to']);
 if (![...directives.keys()].some(k=>known.has(k))) return 'no recognised CSP directives were established';
 const defaultSrc = directives.get('default-src') || [];
 if (defaultSrc.includes('*')) return 'default-src is wildcard';
 const script = directives.get('script-src') || defaultSrc;
 const elems = directives.get('script-src-elem') || script;
 const attrs = directives.get('script-src-attr') || script;
 const hasNonceOrHash = (tokens: string[]) => tokens.some(t => /^'(?:nonce-|sha(?:256|384|512)-)[A-Za-z0-9+/_=-]+'$/.test(t));
 const inline = (tokens: string[]) => tokens.includes("'unsafe-inline'") && !hasNonceOrHash(tokens);
 if (script.includes("'unsafe-eval'") || inline(elems) || inline(attrs)) return 'script policy allows unsafe evaluation or unqualified inline scripts';
 return null;
}
const REFERRER_POLICIES = new Set(['no-referrer','no-referrer-when-downgrade','origin','origin-when-cross-origin','same-origin','strict-origin','strict-origin-when-cross-origin','unsafe-url']);
function referrerWeak(value: string): string | null {
 const recognised = value.split(',').map(x=>x.trim().toLowerCase()).filter(x=>REFERRER_POLICIES.has(x));
 const applied = recognised.at(-1);
 return !applied ? 'no recognised referrer policy' : applied === 'unsafe-url' ? 'unsafe-url leaks full URLs' : null;
}
const CHECKS: Check[] = [
    { header: 'strict-transport-security', weight: 20, missing: 'high', note: 'HSTS forces HTTPS and prevents SSL-stripping.',
      validate: hstsWeak },
    { header: 'content-security-policy', weight: 25, missing: 'high', note: 'CSP mitigates XSS and data injection.',
      validate: cspWeak },
    { header: 'x-frame-options', weight: 10, missing: 'medium', note: 'Prevents clickjacking (or use CSP frame-ancestors).', validate: v=> /^(?:DENY|SAMEORIGIN)$/i.test(v.trim())?null:'expected DENY or SAMEORIGIN' },
    { header: 'x-content-type-options', weight: 10, missing: 'medium', note: 'Should be "nosniff" to block MIME sniffing.',
      validate: v => v.trim().toLowerCase()==='nosniff' ? null : 'value is not nosniff' },
    { header: 'referrer-policy', weight: 10, missing: 'low', note: 'Controls how much referrer data leaks to other sites.',
      validate: referrerWeak },
    { header: 'permissions-policy', weight: 10, missing: 'low', note: 'Restricts powerful browser features (camera, geolocation…).' },
    { header: 'cross-origin-opener-policy', weight: 5, missing: 'info', note: 'Isolates browsing context from cross-origin windows.' },
    { header: 'cross-origin-resource-policy', weight: 5, missing: 'info', note: 'Limits who can embed this resource.' },
    { header: 'cross-origin-embedder-policy', weight: 5, missing: 'info', note: 'Required for cross-origin isolation.' },
];

const DISCLOSURE = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-drupal-cache', 'x-varnish', 'via', 'x-runtime', 'x-served-by', 'x-cache'];

export function auditHeaders(headers: Headers, setCookies: string[], isHttps: boolean): HeadersAudit {
    const raw: Record<string, string> = {};
    headers.forEach((v, k) => { if (k !== 'set-cookie') raw[k] = v; });
    const findings: HeaderFinding[] = [];
    let score = 0;
    const total = CHECKS.reduce((s, c) => s + c.weight, 0);

    for (const c of CHECKS) {
        let value = headers.get(c.header) ?? undefined;
        if (c.header === 'x-frame-options' && !value && cspFrameAncestors(headers.get('content-security-policy') || '')) {
            findings.push({ header: c.header, present: true, value: '(via CSP frame-ancestors)', severity: 'info', note: 'Covered by CSP frame-ancestors.' });
            score += c.weight; continue;
        }
        if (c.header === 'strict-transport-security' && !isHttps) {
            findings.push({ header: c.header, present: false, severity: 'high', note: 'Site served over plain HTTP — HSTS cannot apply.' });
            continue;
        }
        if (!value) { findings.push({ header: c.header, present: false, severity: c.missing, note: c.note }); continue; }
        const problem = c.validate?.(value) || null;
        if (problem) { score += c.weight / 2; findings.push({ header: c.header, present: true, value, severity: 'low', note: `Weak: ${problem}.` }); }
        else { score += c.weight; findings.push({ header: c.header, present: true, value, severity: 'info', note: 'Present; basic hygiene check only, not proof of effective protection.' }); }
    }

    const disclosure = DISCLOSURE.filter(h => headers.get(h)).map(h => ({ header: h, value: headers.get(h)! }));
    const cookies = setCookies.map(c => {
        const [pair, ...attrs] = c.split(';').map(s => s.trim());
        const low = attrs.map(a => a.toLowerCase());
        return {
            name: pair.split('=')[0],
            secure: low.includes('secure'),
            httpOnly: low.includes('httponly'),
            sameSite: low.find(a => a.startsWith('samesite='))?.split('=')[1] || null,
        };
    });
    const pct = Math.round((score / total) * 100);
    const grade = pct >= 95 ? 'A+' : pct >= 80 ? 'A' : pct >= 65 ? 'B' : pct >= 50 ? 'C' : pct >= 35 ? 'D' : pct >= 20 ? 'E' : 'F';
    return { score: pct, grade, findings, disclosure, cookies, raw };
}
