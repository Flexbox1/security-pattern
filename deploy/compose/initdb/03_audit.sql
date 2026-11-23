CREATE TABLE IF NOT EXISTS audit_events (
    seq            BIGSERIAL PRIMARY KEY,
    event_id       UUID UNIQUE NOT NULL,
    ts             DOUBLE PRECISION NOT NULL,
    received_at    TIMESTAMPTZ DEFAULT now(),
    request_id     TEXT,
    service        TEXT NOT NULL,
    tenant_id      TEXT,
    subject        TEXT,
    event_type     TEXT NOT NULL,
    object_type    TEXT,
    object_id      TEXT,
    reason_code    TEXT,
    policy_version TEXT,
    extra          JSONB,
    prev_hash      TEXT NOT NULL,
    hash           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_tenant_type_idx ON audit_events (tenant_id, event_type);

-- роль сервиса аудита: только INSERT и SELECT, без UPDATE/DELETE
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit') THEN
    CREATE ROLE audit LOGIN PASSWORD 'audit';
  END IF;
END $$;
GRANT CONNECT ON DATABASE security TO audit;
GRANT SELECT, INSERT ON audit_events TO audit;
GRANT USAGE ON SEQUENCE audit_events_seq_seq TO audit;