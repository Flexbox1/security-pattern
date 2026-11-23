CREATE TABLE IF NOT EXISTS records (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    owner      TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS records_tenant_idx ON records (tenant_id);

INSERT INTO records (id, tenant_id, owner) VALUES
  ('a0a0a0a0-0000-4000-8000-0000000000a1', 'tenant-a', 'user-a'),
  ('a0a0a0a0-0000-4000-8000-0000000000a2', 'tenant-a', 'user-a'),
  ('b0b0b0b0-0000-4000-8000-0000000000b1', 'tenant-b', 'user-b'),
  ('b0b0b0b0-0000-4000-8000-0000000000b2', 'tenant-b', 'user-b')
ON CONFLICT DO NOTHING;

-- PDP работает только на чтение метаданных владения
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pdp') THEN
    CREATE ROLE pdp LOGIN PASSWORD 'pdp';
  END IF;
END $$;
GRANT CONNECT ON DATABASE security TO pdp;
GRANT SELECT ON records TO pdp;