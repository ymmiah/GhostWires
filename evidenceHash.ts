export type HashAlgorithm = 'SHA-256' | 'SHA-384' | 'SHA-512';
export async function digestBytes(data: ArrayBuffer, algorithm: HashAlgorithm): Promise<string> {
    if (!['SHA-256', 'SHA-384', 'SHA-512'].includes(algorithm)) throw new Error('Unsupported hash algorithm.');
    if (data.byteLength > 20 * 1024 * 1024) throw new Error('Input exceeds 20 MiB.');
    if (!globalThis.crypto?.subtle) throw new Error('Browser cryptography is unavailable. Use HTTPS or a local secure context.');
    const bytes = new Uint8Array(await globalThis.crypto.subtle.digest(algorithm, data));
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
export function compareDigest(digest: string, expected: string): 'match' | 'mismatch' | 'invalid' {
    const candidate = expected.trim().toLowerCase();
    if (!/^[0-9a-f]+$/.test(candidate) || candidate.length !== digest.length) return 'invalid';
    return candidate === digest ? 'match' : 'mismatch';
}
