import { db } from './db.js';
import { schema } from './schema.js';
import { uuid, secret, hash, passwordHash } from './security.js';
const username = process.env.FRAGZUZ_ADMIN_USERNAME, password = process.env.FRAGZUZ_ADMIN_PASSWORD;
if (!username || !/^[a-zA-Z0-9_.-]{3,80}$/.test(username) || !password || password.length < 10 || password.length > 256)
    throw new Error('Set FRAGZUZ_ADMIN_USERNAME (3-80 allowed characters) and FRAGZUZ_ADMIN_PASSWORD (10-256 characters) via environment, not arguments');
await db.query(schema);
const exists = (await db.query('SELECT owner_id,key_id FROM admin_accounts WHERE username=$1', [username])).rows[0];
const owner = exists?.owner_id || uuid(), key = exists?.key_id || uuid();
await db.query("INSERT INTO owners(id,role) VALUES($1,'admin') ON CONFLICT(id) DO UPDATE SET role='admin'", [owner]);
await db.query("INSERT INTO access_keys(id,owner_id,hash,label,expires_at) VALUES($1,$2,$3,'Admin internal',now()+interval '10 years') ON CONFLICT(id) DO UPDATE SET revoked=false,expires_at=now()+interval '10 years'", [key, owner, hash(secret())]);
await db.query('INSERT INTO admin_accounts(username,owner_id,password_hash,key_id) VALUES($1,$2,$3,$4) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash', [username, owner, passwordHash(password), key]);
await db.query('DELETE FROM auth_sessions WHERE key_id=$1', [key]);
console.log('Admin account configured. No public or passwordless admin access.');
await db.end();
