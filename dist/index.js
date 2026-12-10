import { db } from './db.js';
import { schema } from './schema.js';
import { createApp } from './server.js';
import { bootstrapAdmin } from './bootstrap.js';
if (!process.env.DATABASE_URL)
    throw new Error('DATABASE_URL required');
await db.query(schema);
await bootstrapAdmin(db, process.env.FRAGZUZ_INITIAL_ADMIN_USERNAME, process.env.FRAGZUZ_INITIAL_ADMIN_PASSWORD_HASH);
const { server } = createApp(db);
server.listen(Number(process.env.PORT || 8080), '0.0.0.0', () => console.log('FRAGZUZ backend ready'));
