import { readdirSync, readFileSync } from 'node:fs';
import pg from 'pg';

pg.types.setTypeParser(20, (v) => Number(v)); // bigint columns here are ids and nonces

export type Db = pg.Pool;

export function connect(url: string): Db {
  const local = /localhost|127\.0\.0\.1|\.railway\.internal/.test(url);
  return new pg.Pool({ connectionString: url, max: 5, ssl: local ? undefined : { rejectUnauthorized: false } });
}

export async function migrate(db: Db): Promise<void> {
  const dir = new URL('../../migrations/', import.meta.url);
  await db.query('create table if not exists migrations (name text primary key, applied_at timestamptz not null default now())');
  const done = new Set((await db.query('select name from migrations')).rows.map((r) => r.name));
  for (const name of readdirSync(dir).filter((f) => f.endsWith('.sql')).sort()) {
    if (done.has(name)) continue;
    const client = await db.connect();
    try {
      await client.query('begin');
      await client.query(readFileSync(new URL(name, dir), 'utf8'));
      await client.query('insert into migrations (name) values ($1) on conflict do nothing', [name]);
      await client.query('commit');
      console.log(`migrated ${name}`);
    } catch (e) {
      await client.query('rollback');
      throw e;
    } finally {
      client.release();
    }
  }
}
