import { db } from './db.js';
import { schema } from './schema.js';
import { hash, secret, uuid } from './security.js';
await db.query(schema);
const revoke = process.argv.indexOf('--revoke');
if (revoke >= 0) {
    await db.query('UPDATE access_keys SET revoked=true WHERE id=$1', [process.argv[revoke + 1]]);
    console.log('Key revoked');
}
else {
    const owner = process.argv[2] || uuid(), key = secret(), id = uuid();
    await db.query('INSERT INTO owners(id) VALUES($1) ON CONFLICT DO NOTHING', [owner]);
    await db.query("INSERT INTO access_keys(id,owner_id,hash,label,expires_at) VALUES($1,$2,$3,$4,now()+interval '90 days')", [id, owner, hash(key), 'Owner']);
    console.log(JSON.stringify({ ownerId: owner, keyId: id, key, expiresInDays: 90 }));
}
await db.end();
