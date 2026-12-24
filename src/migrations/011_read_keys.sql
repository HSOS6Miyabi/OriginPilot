CREATE TABLE op_read_keys (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL,
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
    token_digest BYTEA NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
    reports BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX op_read_keys_owner ON op_read_keys(username,created_at DESC);
