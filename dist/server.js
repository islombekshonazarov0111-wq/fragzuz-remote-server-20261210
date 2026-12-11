import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { createServer } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { z } from 'zod';
import { capabilitySchema, authorizeCommand } from './capabilities.js';
import { hash, secret, uuid, iceServers, commands, passwordValid, passwordHash } from './security.js';
export function createApp(db) {
    const app = express();
    app.set('trust proxy', 1);
    const origins = (process.env.WEB_ORIGIN || 'http://localhost:5173').split(',');
    if (origins.includes('https://fragzuz-remote-857045.web.app'))
        origins.push('https://fragzuzremote.web.app');
    app.use(helmet(), cors({ origin: origins }), express.json({ limit: '64kb' }));
    app.use(rateLimit({ windowMs: 60000, limit: 180 }));
    const loginLimit = rateLimit({ windowMs: 15 * 60000, limit: 10 });
    const server = createServer(app), wss = new WebSocketServer({ noServer: true, maxPayload: 128 * 1024 });
    const tickets = new Map();
    const phones = new Map(), viewers = new Map();
    const pending = new Map();
    const principals = new WeakMap();
    const send = (ws, data) => { if (ws?.readyState === WebSocket.OPEN)
        ws.send(JSON.stringify(data)); };
    const broadcast = (owner, data) => viewers.get(owner)?.forEach(ws => send(ws, data));
    const controller = (s, data) => viewers.get(s.owner_id)?.forEach(ws => { if (principals.get(ws)?.auth === s.auth_hash)
        send(ws, data); });
    async function audit(owner, device, event, detail = {}) { await db.query('INSERT INTO audit(id,owner_id,device_id,event,detail) VALUES($1,$2,$3,$4,$5)', [uuid(), owner, device, event, JSON.stringify(detail)]); }
    async function auth(req, res, next) {
        const token = req.headers.authorization?.replace(/^Bearer /, '');
        if (!token)
            return res.status(401).json({ error: 'Kirish talab qilinadi' });
        const result = await db.query('SELECT k.owner_id,k.id,s.hash,o.role FROM auth_sessions s JOIN access_keys k ON k.id=s.key_id JOIN owners o ON o.id=k.owner_id WHERE s.hash=$1 AND s.expires_at>now() AND k.expires_at>now() AND k.revoked=false', [hash(token)]);
        if (!result.rows[0])
            return res.status(401).json({ error: 'Kirish muddati tugagan' });
        req.principal = { kind: 'owner', id: result.rows[0].owner_id, auth: hash(token), key: result.rows[0].id, role: result.rows[0].role };
        next();
    }
    const endpoint = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
    app.get('/health', endpoint(async (_, res) => { await db.query('SELECT 1'); res.json({ ok: true, version: '1.0.0' }); }));
    app.post('/api/login', loginLimit, endpoint(async (req, res) => {
        const { key } = z.object({ key: z.string().min(32).max(256) }).parse(req.body);
        const r = await db.query('SELECT id FROM access_keys WHERE hash=$1 AND revoked=false AND expires_at>now()', [hash(key)]);
        if (!r.rows[0])
            return res.status(401).json({ error: 'Kalit noto‘g‘ri yoki bekor qilingan' });
        const token = secret();
        await db.query("INSERT INTO auth_sessions(hash,key_id,expires_at) VALUES($1,$2,now()+interval '8 hours')", [hash(token), r.rows[0].id]);
        res.json({ token });
    }));
    const dummyPassword = passwordHash(secret());
    const accountInput = z.object({ username: z.string().trim().regex(/^[a-zA-Z0-9_.-]{3,40}$/).transform(v => v.toLowerCase()), password: z.string().min(10).max(256) });
    app.post('/api/register', rateLimit({ windowMs: 60 * 60000, limit: 5 }), endpoint(async (req, res) => {
        const b = accountInput.parse(req.body);
        if ((await db.query('SELECT username FROM admin_accounts WHERE lower(username)=$1', [b.username])).rows.length)
            return res.status(409).json({ error: 'Bu login band' });
        const owner = uuid(), key = uuid(), token = secret();
        try {
            await db.query(`WITH owner AS (INSERT INTO owners(id,role) VALUES($1,'user') RETURNING id),
   credential AS (INSERT INTO access_keys(id,owner_id,hash,label,expires_at) SELECT $2,id,$3,'Akkaunt kirishi',now()+interval '10 years' FROM owner RETURNING id,owner_id),
   account AS (INSERT INTO user_accounts(username,owner_id,password_hash,key_id) SELECT $4,owner_id,$5,id FROM credential RETURNING key_id)
   INSERT INTO auth_sessions(hash,key_id,expires_at) SELECT $6,key_id,now()+interval '8 hours' FROM account`, [owner, key, hash(secret()), b.username, passwordHash(b.password), hash(token)]);
        }
        catch (e) {
            if (e.code === '23505')
                return res.status(409).json({ error: 'Bu login band' });
            throw e;
        }
        await audit(owner, null, 'user.registered');
        res.status(201).json({ token });
    }));
    app.post('/api/account/login', loginLimit, endpoint(async (req, res) => {
        const b = accountInput.parse(req.body);
        const a = (await db.query("SELECT a.password_hash,a.key_id FROM user_accounts a JOIN owners o ON o.id=a.owner_id JOIN access_keys k ON k.id=a.key_id WHERE a.username=$1 AND o.role='user' AND k.revoked=false AND k.expires_at>now()", [b.username])).rows[0];
        const valid = passwordValid(b.password, a?.password_hash || dummyPassword);
        if (!a || !valid)
            return res.status(401).json({ error: 'Login yoki parol noto‘g‘ri' });
        const token = secret();
        await db.query("INSERT INTO auth_sessions(hash,key_id,expires_at) VALUES($1,$2,now()+interval '8 hours')", [hash(token), a.key_id]);
        res.json({ token });
    }));
    app.post('/api/admin/login', loginLimit, endpoint(async (req, res) => {
        const { username, password } = z.object({ username: z.string().min(1).max(100), password: z.string().min(1).max(256) }).parse(req.body);
        const a = (await db.query("SELECT a.password_hash,a.key_id FROM admin_accounts a JOIN owners o ON o.id=a.owner_id JOIN access_keys k ON k.id=a.key_id WHERE a.username=$1 AND o.role='admin' AND k.revoked=false AND k.expires_at>now()", [username])).rows[0];
        const valid = passwordValid(password, a?.password_hash || dummyPassword);
        if (!a || !valid)
            return res.status(401).json({ error: 'Admin login yoki parol noto‘g‘ri' });
        const token = secret();
        await db.query("INSERT INTO auth_sessions(hash,key_id,expires_at) VALUES($1,$2,now()+interval '2 hours')", [hash(token), a.key_id]);
        res.json({ token });
    }));
    app.post('/api/logout', endpoint(auth), endpoint(async (req, res) => { await db.query('DELETE FROM auth_sessions WHERE hash=$1', [req.principal.auth]); await endByAuth(req.principal.auth); res.json({ ok: true }); }));
    app.post('/api/pair', rateLimit({ windowMs: 15 * 60000, limit: 10 }), endpoint(async (req, res) => {
        const b = z.object({ code: z.string().min(20).max(128), name: z.string().min(1).max(80), model: z.string().max(100), android: z.string().max(100), platform: z.enum(['android', 'windows']).default('android') }).parse(req.body);
        const r = await db.query('DELETE FROM pairings WHERE hash=$1 AND expires_at>now() RETURNING owner_id', [hash(b.code)]);
        if (!r.rows[0])
            return res.status(403).json({ error: 'Ulash kodi yaroqsiz' });
        const id = uuid(), token = secret(), owner = r.rows[0].owner_id;
        await db.query('INSERT INTO devices(id,owner_id,token_hash,name,model,android,platform) VALUES($1,$2,$3,$4,$5,$6,$7)', [id, owner, hash(token), b.name, b.model, b.android, b.platform]);
        await audit(owner, id, 'device.paired');
        res.json({ id, token });
    }));
    app.post('/api/device/ticket', rateLimit({ windowMs: 60000, limit: 120 }), endpoint(async (req, res) => {
        const { token } = z.object({ token: z.string().min(32).max(256) }).parse(req.body);
        const r = await db.query('SELECT id FROM devices WHERE token_hash=$1 AND revoked=false', [hash(token)]);
        if (!r.rows[0])
            return res.status(401).json({ error: 'Qurilma bekor qilingan' });
        const ticket = secret();
        tickets.set(ticket, { principal: { kind: 'device', id: r.rows[0].id }, expires: Date.now() + 30000 });
        res.json({ ticket });
    }));
    app.use('/api', endpoint(auth));
    app.get('/api/me', (req, res) => res.json({ id: req.principal.id, role: req.principal.role }));
    app.use('/api/admin', (req, res, next) => req.principal.role === 'admin' ? next() : res.sendStatus(403));
    app.get('/api/admin/account', endpoint(async (req, res) => {
        const account = (await db.query('SELECT username FROM admin_accounts WHERE owner_id=$1', [req.principal.id])).rows[0];
        if (!account)
            return res.sendStatus(404);
        res.json(account);
    }));
    app.patch('/api/admin/account', rateLimit({ windowMs: 15 * 60000, limit: 5 }), endpoint(async (req, res) => {
        const b = z.object({ currentPassword: z.string().min(1).max(256), username: z.string().regex(/^[a-zA-Z0-9_.-]{3,80}$/), newPassword: z.string().min(10).max(256).optional() }).parse(req.body);
        const account = (await db.query('SELECT * FROM admin_accounts WHERE owner_id=$1', [req.principal.id])).rows[0];
        if (!account || !passwordValid(b.currentPassword, account.password_hash))
            return res.status(403).json({ error: 'Joriy parol noto‘g‘ri' });
        try {
            const r = await db.query('UPDATE admin_accounts SET username=$1,password_hash=$2 WHERE owner_id=$3 AND password_hash=$4 RETURNING username', [b.username, b.newPassword ? passwordHash(b.newPassword) : account.password_hash, req.principal.id, account.password_hash]);
            if (!r.rows.length)
                return res.status(409).json({ error: 'Hisob o‘zgargan, qayta kiring' });
        }
        catch (e) {
            if (e.code === '23505')
                return res.status(409).json({ error: 'Bu login band' });
            throw e;
        }
        await db.query('UPDATE access_keys SET revoked=true WHERE owner_id=$1 AND id<>$2', [req.principal.id, account.key_id]);
        const tokens = await db.query('DELETE FROM auth_sessions WHERE key_id IN (SELECT id FROM access_keys WHERE owner_id=$1) RETURNING hash', [req.principal.id]);
        for (const t of tokens.rows)
            await endByAuth(t.hash);
        for (const ws of wss.clients) {
            const p = principals.get(ws);
            if (p?.kind === 'owner' && p.id === req.principal.id)
                ws.close(4003, 'credentials changed');
        }
        await audit(req.principal.id, null, 'admin.credentials.changed');
        res.json({ ok: true, reauthenticate: true });
    }));
    app.get('/api/admin/users', endpoint(async (_req, res) => res.json((await db.query("SELECT o.id,a.username,o.created_at,count(d.id)::int AS devices FROM owners o LEFT JOIN user_accounts a ON a.owner_id=o.id LEFT JOIN devices d ON d.owner_id=o.id AND d.revoked=false WHERE o.role='user' GROUP BY o.id,a.username ORDER BY o.created_at DESC")).rows)));
    app.post('/api/admin/users', endpoint(async (req, res) => {
        const { days } = z.object({ days: z.number().int().min(1).max(365) }).parse(req.body);
        const id = uuid(), key = secret();
        await db.query('INSERT INTO owners(id) VALUES($1)', [id]);
        await db.query('INSERT INTO access_keys(id,owner_id,hash,label,expires_at) VALUES($1,$2,$3,$4,$5)', [uuid(), id, hash(key), 'User access', new Date(Date.now() + days * 86400000)]);
        await audit(req.principal.id, null, 'user.created', { userId: id });
        res.json({ id, key });
    }));
    app.post('/api/ticket', endpoint(async (req, res) => { const ticket = secret(); tickets.set(ticket, { principal: req.principal, expires: Date.now() + 30000 }); res.json({ ticket }); }));
    app.get('/api/devices', endpoint(async (req, res) => {
        const r = await db.query("SELECT id,name,model,android,platform,last_seen,status FROM devices WHERE (owner_id=$1 OR $2='admin') AND revoked=false ORDER BY name", [req.principal.id, req.principal.role]);
        res.json(r.rows.map(d => ({ ...d, online: phones.get(d.id)?.readyState === WebSocket.OPEN })));
    }));
    app.post('/api/pairings', endpoint(async (req, res) => { const code = secret(); await db.query("INSERT INTO pairings(hash,owner_id,expires_at) VALUES($1,$2,now()+interval '5 minutes')", [hash(code), req.principal.id]); res.json({ code, expiresIn: 300 }); }));
    app.get('/api/ice', (_, res) => res.json({ iceServers: iceServers() }));
    app.get('/api/audit', endpoint(async (req, res) => res.json((await db.query("SELECT event,device_id,detail,created_at FROM audit WHERE (owner_id=$1 OR $2='admin') ORDER BY created_at DESC LIMIT 100", [req.principal.id, req.principal.role])).rows)));
    app.get('/api/keys', endpoint(async (req, res) => res.json((await db.query('SELECT id,label,expires_at,revoked FROM access_keys WHERE owner_id=$1', [req.principal.id])).rows)));
    app.post('/api/keys', endpoint(async (req, res) => { const b = z.object({ label: z.string().min(1).max(80), days: z.number().int().min(1).max(365) }).parse(req.body); const key = secret(); await db.query('INSERT INTO access_keys(id,owner_id,hash,label,expires_at) VALUES($1,$2,$3,$4,$5)', [uuid(), req.principal.id, hash(key), b.label, new Date(Date.now() + b.days * 86400000)]); res.json({ key }); }));
    app.delete('/api/keys/:id', endpoint(async (req, res) => {
        const r = await db.query('UPDATE access_keys SET revoked=true WHERE id=$1 AND owner_id=$2 RETURNING id', [z.uuid().parse(req.params.id), req.principal.id]);
        if (!r.rows.length)
            return res.sendStatus(404);
        const sessions = await db.query('SELECT hash FROM auth_sessions WHERE key_id=$1', [req.params.id]);
        for (const s of sessions.rows)
            await endByAuth(s.hash);
        res.json({ ok: true });
    }));
    app.patch('/api/devices/:id', endpoint(async (req, res) => { const b = z.object({ name: z.string().min(1).max(80) }).parse(req.body); const r = await db.query("UPDATE devices SET name=$1 WHERE id=$2 AND (owner_id=$3 OR $4='admin') RETURNING id", [b.name, z.uuid().parse(req.params.id), req.principal.id, req.principal.role]); if (!r.rows.length)
        return res.sendStatus(404); res.json({ ok: true }); }));
    app.delete('/api/devices/:id', endpoint(async (req, res) => {
        const id = z.uuid().parse(req.params.id);
        const r = await db.query("UPDATE devices SET revoked=true WHERE id=$1 AND (owner_id=$2 OR $3='admin') RETURNING id", [id, req.principal.id, req.principal.role]);
        if (!r.rows.length)
            return res.sendStatus(404);
        for (const s of (await db.query("SELECT * FROM remote_sessions WHERE device_id=$1 AND state IN ('active','pending')", [id])).rows)
            await end(s);
        phones.get(id)?.close(4003, 'revoked');
        await audit(req.principal.id, id, 'device.revoked');
        res.json({ ok: true });
    }));
    app.post('/api/sessions', endpoint(async (req, res) => {
        const { deviceId } = z.object({ deviceId: z.uuid() }).parse(req.body);
        const d = (await db.query("SELECT id FROM devices WHERE id=$1 AND (owner_id=$2 OR $3='admin') AND revoked=false", [deviceId, req.principal.id, req.principal.role])).rows[0];
        if (!d)
            return res.sendStatus(404);
        if (phones.get(deviceId)?.readyState !== WebSocket.OPEN)
            return res.status(409).json({ error: 'Telefon offline' });
        const id = uuid();
        try {
            await db.query("INSERT INTO remote_sessions(id,device_id,owner_id,auth_hash,state,expires_at) VALUES($1,$2,$3,$4,'pending',now()+interval '3 minutes')", [id, deviceId, req.principal.id, req.principal.auth]);
        }
        catch (e) {
            if (e.code === '23505')
                return res.status(409).json({ error: 'Bu qurilmada seans mavjud' });
            throw e;
        }
        send(phones.get(deviceId), { type: 'consent', sessionId: id, expiresIn: 180 });
        await audit(req.principal.id, deviceId, 'session.request');
        res.json({ id, state: 'pending' });
    }));
    app.delete('/api/sessions/:id', endpoint(async (req, res) => { const s = (await db.query("SELECT * FROM remote_sessions WHERE id=$1 AND (owner_id=$2 OR $3='admin')", [z.uuid().parse(req.params.id), req.principal.id, req.principal.role])).rows[0]; if (!s)
        return res.sendStatus(404); await end(s); res.json({ ok: true }); }));
    async function end(s) { await db.query("UPDATE remote_sessions SET state='ended' WHERE id=$1", [s.id]); send(phones.get(s.device_id), { type: 'ended', sessionId: s.id }); controller(s, { type: 'ended', sessionId: s.id }); for (const [id, p] of pending)
        if (p.sid === s.id) {
            clearTimeout(p.timer);
            pending.delete(id);
        } await audit(s.owner_id, s.device_id, 'session.ended'); }
    async function endByAuth(authHash) { for (const s of (await db.query("SELECT * FROM remote_sessions WHERE auth_hash=$1 AND state IN ('active','pending')", [authHash])).rows)
        await end(s); }
    async function valid(p) { return p.kind === 'device' ? (await db.query('SELECT id FROM devices WHERE id=$1 AND revoked=false', [p.id])).rows.length > 0 : (await db.query('SELECT s.hash FROM auth_sessions s JOIN access_keys k ON k.id=s.key_id WHERE s.hash=$1 AND s.expires_at>now() AND k.expires_at>now() AND k.revoked=false', [p.auth])).rows.length > 0; }
    server.on('upgrade', (req, socket, head) => {
        const url = new URL(req.url || '/', 'http://localhost');
        const key = url.searchParams.get('ticket') || '', t = tickets.get(key);
        tickets.delete(key);
        if (url.pathname !== '/ws' || !t || t.expires < Date.now() || (req.headers.origin && !origins.includes(req.headers.origin))) {
            socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n');
            return;
        }
        valid(t.principal).then(ok => { if (!ok) {
            socket.destroy();
            return;
        } wss.handleUpgrade(req, socket, head, ws => wss.emit('connection', ws, req, t.principal)); }).catch(() => socket.destroy());
    });
    wss.on('connection', (ws, _, p) => {
        principals.set(ws, p);
        let alive = true, count = 0;
        const tick = setInterval(() => { if (!alive) {
            ws.terminate();
            return;
        } alive = false; count = 0; ws.ping(); }, 20000);
        ws.on('pong', () => alive = true);
        if (p.kind === 'device') {
            phones.get(p.id)?.close(4001, 'replaced');
            phones.set(p.id, ws);
        }
        else {
            if (!viewers.has(p.id))
                viewers.set(p.id, new Set());
            viewers.get(p.id).add(ws);
        }
        ws.on('message', async (raw) => {
            try {
                if (++count > 250)
                    throw new Error('Rate limit');
                if (!await valid(p)) {
                    ws.close(4003);
                    return;
                }
                const m = z.object({ type: z.string(), sessionId: z.uuid().optional() }).passthrough().parse(JSON.parse(raw.toString()));
                if (m.type === 'heartbeat' && p.kind === 'device') {
                    const status = z.object({ battery: z.number().min(0).max(100), hasBattery: z.boolean().optional(), interactive: z.boolean(), locked: z.boolean(), network: z.string().max(80), keepAwake: z.boolean(), accessibility: z.boolean(), keyboard: z.boolean().optional(), deviceVolume: z.boolean().optional(), pointer: z.boolean().optional(), shortcuts: z.boolean().optional(), mediaVolume: z.number().int().min(0).max(1000).optional(), mediaVolumeMax: z.number().int().min(1).max(1000).optional(), autoReconnect: z.boolean(), source: z.enum(['none', 'screen', 'front', 'back']).optional(), microphone: z.boolean().optional(), capabilities: capabilitySchema.optional() }).parse(m.status);
                    await db.query('UPDATE devices SET last_seen=now(),status=$1 WHERE id=$2', [JSON.stringify(status), p.id]);
                    send(ws, { type: 'heartbeat' });
                    return;
                }
                if (!m.sessionId)
                    throw new Error('Session required');
                const s = (await db.query('SELECT * FROM remote_sessions WHERE id=$1', [m.sessionId])).rows[0];
                if (!s || (p.kind === 'device' ? s.device_id !== p.id : s.owner_id !== p.id || s.auth_hash !== p.auth))
                    throw new Error('Session denied');
                if (new Date(s.expires_at).getTime() < Date.now()) {
                    await end(s);
                    return;
                }
                if (m.type === 'ended') {
                    await end(s);
                    return;
                }
                if (m.type === 'consent' && p.kind === 'device' && s.state === 'pending') {
                    if (m.accepted === true && !m.capabilities) {
                        await end(s);
                        controller(s, { type: 'error', code: 'CLIENT_UPGRADE_REQUIRED', deviceId: s.device_id, error: 'Telefonda eski APK ishlayapti. Android 1.1.0 APK’ni yangilang, keyin yangi seans so‘rang.' });
                        await audit(s.owner_id, p.id, 'session.client_upgrade_required');
                        return;
                    }
                    if (m.accepted !== true) {
                        await end(s);
                        return;
                    }
                    const capabilities = capabilitySchema.parse(m.capabilities || {});
                    await db.query("UPDATE remote_sessions SET state='active',capabilities=$2,expires_at=now()+interval '1 hour' WHERE id=$1", [s.id, JSON.stringify(capabilities)]);
                    controller(s, { type: 'active', sessionId: s.id, deviceId: s.device_id, capabilities });
                    send(ws, { type: 'active', sessionId: s.id, capabilities, iceServers: iceServers() });
                    await audit(s.owner_id, p.id, 'session.approved', { capabilities });
                    return;
                }
                if (s.state !== 'active')
                    throw new Error('Phone approval required');
                if (['offer', 'answer', 'ice'].includes(m.type)) {
                    const payload = m.type === 'ice' ? { candidate: z.string().max(16000).parse(m.candidate), sdpMid: z.string().nullable().parse(m.sdpMid), sdpMLineIndex: z.number().int().min(0).max(100).parse(m.sdpMLineIndex) } : { sdp: z.string().max(100000).parse(m.sdp) };
                    const msg = { type: m.type, sessionId: s.id, ...payload };
                    if (p.kind === 'device')
                        controller(s, msg);
                    else
                        send(phones.get(s.device_id), msg);
                    return;
                }
                if (m.type === 'command' && p.kind === 'owner') {
                    if (!commands.has(m.command))
                        throw new Error('Command forbidden');
                    authorizeCommand(m.command, m.args, s.capabilities);
                    const id = z.uuid().parse(m.id);
                    if (pending.size > 1000 || pending.has(id))
                        throw new Error('Too many commands');
                    const timer = setTimeout(() => { pending.delete(id); controller(s, { type: 'result', sessionId: s.id, id, ok: false, error: 'Qurilma javob bermadi' }); }, 12000);
                    pending.set(id, { sid: s.id, command: m.command, timer });
                    send(phones.get(s.device_id), { type: 'command', sessionId: s.id, id, command: m.command, args: m.args || {} });
                    await audit(s.owner_id, s.device_id, 'command.' + m.command);
                    return;
                }
                if (m.type === 'result' && p.kind === 'device') {
                    const item = pending.get(m.id);
                    if (!item || item.sid !== s.id)
                        throw new Error('Unknown command');
                    clearTimeout(item.timer);
                    pending.delete(m.id);
                    const error = typeof m.error === 'string' ? m.error.slice(0, 1000) : undefined;
                    controller(s, { type: 'result', sessionId: s.id, id: m.id, ok: m.ok === true, data: m.data, error });
                    await audit(s.owner_id, s.device_id, 'command.result', { command: item.command, ok: m.ok === true, ...(error ? { error } : {}) });
                    return;
                }
                throw new Error('Message forbidden');
            }
            catch (e) {
                send(ws, { type: 'error', error: e instanceof z.ZodError ? 'Invalid message' : e.message });
            }
        });
        ws.on('error', () => { });
        ws.on('close', () => {
            clearInterval(tick);
            if (p.kind === 'device') {
                if (phones.get(p.id) !== ws)
                    return;
                phones.delete(p.id);
            }
            else
                viewers.get(p.id)?.delete(ws);
            void (async () => { const rows = await db.query(`SELECT * FROM remote_sessions WHERE ${p.kind === 'device' ? 'device_id' : 'auth_hash'}=$1 AND state IN ('active','pending')`, [p.kind === 'device' ? p.id : p.auth]); for (const s of rows.rows)
                await end(s); })().catch(() => { });
        });
    });
    const cleanup = setInterval(() => { void (async () => { for (const [k, v] of tickets)
        if (v.expires < Date.now())
            tickets.delete(k); for (const ws of wss.clients) {
        const p = principals.get(ws);
        if (p && !await valid(p))
            ws.close(4003, 'expired');
    } for (const s of (await db.query("SELECT * FROM remote_sessions WHERE state IN ('active','pending') AND expires_at<now()")).rows)
        await end(s); await db.query('DELETE FROM pairings WHERE expires_at<now()'); for (const [owner, set] of viewers)
        if (!set.size)
            viewers.delete(owner); })().catch(() => { }); }, 10000);
    app.use((err, _req, res, _next) => { if (err instanceof z.ZodError)
        return res.status(400).json({ error: 'Noto‘g‘ri ma’lumot' }); console.error('Request error', err.code || err.name); res.status(500).json({ error: 'Server xatosi' }); });
    return { app, server, close: () => { clearInterval(cleanup); for (const v of pending.values())
            clearTimeout(v.timer); wss.clients.forEach(ws => ws.terminate()); wss.close(); server.close(); } };
}
