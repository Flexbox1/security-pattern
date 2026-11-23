CREATE TABLE IF NOT EXISTS tenant_keys (
    tenant_id   TEXT NOT NULL,
    key_version INT  NOT NULL,
    wrapped_dek TEXT NOT NULL,            -- DEK, завёрнутый KEK (Vault Transit)
    created_at  TIMESTAMPTZ DEFAULT now(),
    PRIMARY KEY (tenant_id, key_version)
);

CREATE TABLE IF NOT EXISTS envelopes (
    ref         TEXT PRIMARY KEY,
    object_id   TEXT NOT NULL,
    tenant_id   TEXT NOT NULL,            -- метка владельца
    alg         TEXT NOT NULL,
    key_version INT  NOT NULL,
    nonce       BYTEA NOT NULL,
    tag         BYTEA NOT NULL,
    ciphertext  BYTEA NOT NULL,           -- открытого текста в БД нет
    created_at  TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS envelopes_tenant_idx ON envelopes (tenant_id);