import { db } from './db.js';
import { schema } from './schema.js';
await db.query(schema);
await db.end();
console.log('Migrations OK');
