import { uuid, secret, hash } from './security.js';
// Initial credentials are supplied through deployment secrets, never source defaults.
// Existing accounts are deliberately left intact after a change in the dashboard.
export async function bootstrapAdmin(db, username, passwordHash) {
    if (!username && !passwordHash)
        return;
    if (!username || !passwordHash || !/^[a-zA-Z0-9_.-]{3,80}$/.test(username) || !/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(passwordHash))
        throw new Error('Invalid initial admin secret configuration');
    if ((await db.query('SELECT username FROM admin_accounts LIMIT 1')).rows.length)
        return;
    await db.query(`WITH o AS (INSERT INTO owners(id,role) VALUES($1,'admin') RETURNING id),
 k AS (INSERT INTO access_keys(id,owner_id,hash,label,expires_at) SELECT $2,id,$3,'Admin internal',now()+interval '10 years' FROM o RETURNING id,owner_id)
 INSERT INTO admin_accounts(username,owner_id,password_hash,key_id) SELECT $4,owner_id,$5,id FROM k`, [uuid(), uuid(), hash(secret()), username, passwordHash]);
}
