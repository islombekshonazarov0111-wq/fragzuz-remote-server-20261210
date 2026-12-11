import { createHash, randomBytes, randomUUID, createHmac, scryptSync, timingSafeEqual } from 'node:crypto';
export function passwordHash(password) { const salt = randomBytes(16).toString('hex'); return salt + ':' + scryptSync(password, salt, 64).toString('hex'); }
export function passwordValid(password, encoded) { const [salt, key] = encoded.split(':'); if (!salt || !key)
    return false; const expected = Buffer.from(key, 'hex'), actual = scryptSync(password, salt, 64); return expected.length === actual.length && timingSafeEqual(expected, actual); }
export const hash = (s) => createHash('sha256').update(s).digest('hex');
export const secret = () => randomBytes(32).toString('base64url');
export { randomUUID as uuid };
export function iceServers() {
    const servers = [];
    const stun = (process.env.STUN_URLS || 'stun:stun.l.google.com:19302').split(',').filter(Boolean);
    if (stun.length)
        servers.push({ urls: stun });
    const urls = (process.env.TURN_URLS || '').split(',').filter(Boolean);
    if (urls.length && process.env.TURN_SECRET) {
        const username = `${Math.floor(Date.now() / 1000) + 3600}:${randomBytes(8).toString('hex')}`;
        servers.push({ urls, username, credential: createHmac('sha1', process.env.TURN_SECRET).update(username).digest('base64') });
    }
    return servers;
}
export const commands = new Set(['wake', 'lock', 'keepAwake', 'home', 'back', 'tap', 'swipe', 'pointer', 'text', 'key', 'insertText', 'volume', 'diagnostics', 'quality', 'source', 'microphone']);
