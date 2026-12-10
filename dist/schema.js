export const schema = `
CREATE TABLE IF NOT EXISTS owners(id UUID PRIMARY KEY, role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')), created_at TIMESTAMPTZ NOT NULL DEFAULT now());
ALTER TABLE owners ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';
CREATE TABLE IF NOT EXISTS access_keys(id UUID PRIMARY KEY, owner_id UUID NOT NULL REFERENCES owners(id), hash TEXT UNIQUE NOT NULL, label TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, revoked BOOLEAN NOT NULL DEFAULT false);
CREATE TABLE IF NOT EXISTS admin_accounts(username TEXT PRIMARY KEY, owner_id UUID NOT NULL UNIQUE REFERENCES owners(id), password_hash TEXT NOT NULL, key_id UUID NOT NULL REFERENCES access_keys(id));
CREATE TABLE IF NOT EXISTS user_accounts(username TEXT PRIMARY KEY, owner_id UUID NOT NULL UNIQUE REFERENCES owners(id), password_hash TEXT NOT NULL, key_id UUID NOT NULL REFERENCES access_keys(id));
CREATE TABLE IF NOT EXISTS auth_sessions(hash TEXT PRIMARY KEY, key_id UUID NOT NULL REFERENCES access_keys(id), expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS pairings(hash TEXT PRIMARY KEY, owner_id UUID NOT NULL REFERENCES owners(id), expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id UUID PRIMARY KEY, owner_id UUID NOT NULL REFERENCES owners(id), token_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL, model TEXT NOT NULL, android TEXT NOT NULL, revoked BOOLEAN NOT NULL DEFAULT false, last_seen TIMESTAMPTZ, status JSONB NOT NULL DEFAULT '{}');
ALTER TABLE devices ADD COLUMN IF NOT EXISTS platform TEXT NOT NULL DEFAULT 'android';
CREATE TABLE IF NOT EXISTS remote_sessions(id UUID PRIMARY KEY, device_id UUID NOT NULL REFERENCES devices(id), owner_id UUID NOT NULL REFERENCES owners(id), auth_hash TEXT NOT NULL, state TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL);
ALTER TABLE remote_sessions ADD COLUMN IF NOT EXISTS capabilities JSONB NOT NULL DEFAULT '{}';
CREATE UNIQUE INDEX IF NOT EXISTS one_device_session ON remote_sessions(device_id) WHERE state IN ('pending','active');
CREATE TABLE IF NOT EXISTS audit(id UUID PRIMARY KEY, owner_id UUID, device_id UUID, event TEXT NOT NULL, detail JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS devices_owner ON devices(owner_id);
CREATE INDEX IF NOT EXISTS audit_owner ON audit(owner_id,created_at);
`;
