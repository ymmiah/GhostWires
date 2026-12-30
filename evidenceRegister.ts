import { digestBytes } from './evidenceHash';

export const EVIDENCE_CATEGORIES = ['Configuration', 'Mail security', 'Public organisational presence', 'Security alert', 'File integrity', 'Remediation'] as const;
export const EVIDENCE_STATES = ['unreviewed', 'confirmed observation', 'not reproduced', 'inconclusive'] as const;
export type Category = typeof EVIDENCE_CATEGORIES[number];
export type Review = typeof EVIDENCE_STATES[number];
export interface EvidenceRecord {
    id: string;
    category: Category;
    source: string;
    observedAt: string;
    summary: string;
    state: Review;
    evidenceSha256: string | null;
}
export const MAX_RECORDS = 100;
const MAX_BUNDLE_BYTES = 256 * 1024;
const schema = 'ghostwires-evidence-register/v1';
const keys = ['id','category','source','observedAt','summary','state','evidenceSha256'].sort().join(',');
const err = (message: string): never => { throw new Error(message); };
function plain(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
}
function checkedText(value: unknown, max: number, label: string): string {
    if (typeof value !== 'string' || !value.trim() || value.length > max || /[\u0000-\u001f\u007f]/.test(value)) return err(label + ' must be nonempty, within the length limit and contain no control characters.');
    // Defence in depth only; arbitrary free text cannot be guaranteed free of sensitive data.
    if (/(?:password|passwd|secret|api[_ -]?key|access[_ -]?token|authorization|cookie)\s*[:=]|\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b|https?:\/\/[^\s]*\?/i.test(value)) return err(label + ' contains potentially sensitive information. Redact it first.');
    return value.trim();
}
export function validateEvidenceRecord(input: unknown): EvidenceRecord {
    if (!plain(input) || Object.keys(input).sort().join(',') !== keys) return err('Evidence record has missing or unsupported fields.');
    const id = checkedText(input.id, 64, 'Record ID');
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(id)) return err('Invalid record ID.');
    if (!EVIDENCE_CATEGORIES.includes(input.category as Category)) return err('Unknown evidence category.');
    if (!EVIDENCE_STATES.includes(input.state as Review)) return err('Unknown review state.');
    if (typeof input.observedAt !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(input.observedAt) || !Number.isFinite(Date.parse(input.observedAt)) || new Date(input.observedAt).toISOString() !== input.observedAt) return err('Observation time must be an exact UTC timestamp.');
    if (input.evidenceSha256 !== null && (typeof input.evidenceSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(input.evidenceSha256))) return err('Expected SHA-256 digest or null.');
    return { id, category: input.category as Category, source: checkedText(input.source, 160, 'Source'), observedAt: input.observedAt, summary: checkedText(input.summary, 600, 'Summary'), state: input.state as Review, evidenceSha256: input.evidenceSha256 as string | null };
}
function canonicalRecords(values: unknown): EvidenceRecord[] {
    if (!Array.isArray(values) || values.length > MAX_RECORDS) return err('Expected at most 100 evidence records.');
    const records = values.map(validateEvidenceRecord);
    if (new Set(records.map(r => r.id)).size !== records.length) return err('Duplicate record ID.');
    return records;
}
function bytes(s: string): ArrayBuffer {
    const b = new TextEncoder().encode(s);
    if (b.byteLength > MAX_BUNDLE_BYTES) return err('Evidence bundle exceeds 256 KiB.');
    return b.buffer;
}
export async function sealEvidenceRegister(values: unknown): Promise<string> {
    const records = canonicalRecords(values);
    const payload = { schema, records };
    const sha256 = await digestBytes(bytes(JSON.stringify(payload)), 'SHA-256');
    return JSON.stringify({ ...payload, sha256 }, null, 2);
}
export async function verifyEvidenceRegister(contents: string): Promise<EvidenceRecord[]> {
    bytes(contents);
    let parsed: unknown;
    try { parsed = JSON.parse(contents); } catch { return err('Invalid JSON bundle.'); }
    if (!plain(parsed) || Object.keys(parsed).sort().join(',') !== 'records,schema,sha256' || parsed.schema !== schema || typeof parsed.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(parsed.sha256)) return err('Not a supported GhostWires evidence bundle.');
    const records = canonicalRecords(parsed.records);
    const actual = await digestBytes(bytes(JSON.stringify({ schema, records })), 'SHA-256');
    if (actual !== parsed.sha256) return err('Evidence digest does not match. Import rejected.');
    // The bundle digest proves internal consistency only; it is not a signature.
    return records;
}
