-- PostgreSQL 14+ schema for the private two-person E2EE messenger (PRD v1.1, section 8)
-- The database stores ONLY metadata and ciphertext. Never plaintext messages, files or private keys.

CREATE TYPE account_role   AS ENUM ('owner', 'partner');
CREATE TYPE account_status AS ENUM ('pending', 'approved', 'removed');
CREATE TYPE device_state   AS ENUM ('pending', 'trusted', 'revoked');

-- ---------- accounts ----------
CREATE TABLE accounts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  display_name  varchar(32) NOT NULL CHECK (char_length(display_name) >= 3),
  role          account_role   NOT NULL,
  status        account_status NOT NULL DEFAULT 'pending',
  created_at    timestamptz NOT NULL DEFAULT now(),
  approved_at   timestamptz,
  removed_at    timestamptz,
  last_seen_at  timestamptz,
  show_last_seen boolean NOT NULL DEFAULT true
);
-- Unique names (case-insensitive) among active accounts
CREATE UNIQUE INDEX accounts_name_uq ON accounts (lower(display_name)) WHERE status <> 'removed';
-- TWO-ACCOUNT RULE: at most one non-removed owner and one non-removed partner, so never more than two.
CREATE UNIQUE INDEX accounts_one_per_role ON accounts (role) WHERE status <> 'removed';

-- ---------- passkeys (WebAuthn): public keys only, no passwords ----------
CREATE TABLE credentials (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id     uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  credential_id  bytea NOT NULL UNIQUE,
  public_key     bytea NOT NULL,
  sign_count     bigint NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_used_at   timestamptz
);

-- ---------- invitations: only the hash of the token is stored ----------
CREATE TABLE invitations (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash   bytea NOT NULL UNIQUE,
  created_by   uuid NOT NULL REFERENCES accounts(id),
  expires_at   timestamptz NOT NULL,
  redeemed_by  uuid REFERENCES accounts(id),
  redeemed_at  timestamptz,
  approved_at  timestamptz,
  consumed_at  timestamptz,
  revoked_at   timestamptz
);

-- ---------- devices and signed device lists ----------
CREATE TABLE devices (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id            uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  public_identity_key   bytea NOT NULL,
  public_device_key     bytea NOT NULL,
  state                 device_state NOT NULL DEFAULT 'pending',
  enrollment_method     text NOT NULL CHECK (enrollment_method IN ('first_device_verified','paired','passphrase')),
  approved_by_device_id uuid REFERENCES devices(id),
  created_at            timestamptz NOT NULL DEFAULT now(),
  revoked_at            timestamptz
);
CREATE INDEX devices_account_idx ON devices (account_id, state);

CREATE TABLE device_lists (            -- append-only
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  version     integer NOT NULL,
  signed_list bytea NOT NULL,
  signature   bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (account_id, version)
);

CREATE TABLE prekeys (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id  uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  key_type   text NOT NULL CHECK (key_type IN ('signed','one_time')),
  public_key bytea NOT NULL,
  signature  bytea,
  used_at    timestamptz
);
CREATE INDEX prekeys_free_idx ON prekeys (device_id) WHERE used_at IS NULL;

-- ---------- conversation ----------
CREATE TABLE conversations (
  id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  disappear_after_seconds  integer NOT NULL DEFAULT 0 CHECK (disappear_after_seconds IN (0, 3600, 86400, 604800)),
  created_at               timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE conversation_members (
  conversation_id    uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  account_id         uuid NOT NULL REFERENCES accounts(id),
  status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')),
  last_delivered_seq bigint NOT NULL DEFAULT 0,
  last_read_seq      bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (conversation_id, account_id)
);

-- ---------- ciphertext only ----------
CREATE TABLE message_envelopes (       -- one row per recipient device (fan-out)
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id     uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_device_id    uuid NOT NULL REFERENCES devices(id),
  recipient_device_id uuid NOT NULL REFERENCES devices(id),
  ciphertext          bytea NOT NULL,
  protocol_version    smallint NOT NULL,
  server_seq          bigint GENERATED ALWAYS AS IDENTITY,   -- ordering within a recipient device
  server_received_at  timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz,
  idempotency_key     text NOT NULL,
  UNIQUE (sender_device_id, recipient_device_id, idempotency_key)
);
CREATE INDEX env_inbox_idx ON message_envelopes (recipient_device_id, server_seq);
CREATE INDEX env_expiry_idx ON message_envelopes (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE attachments (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id    uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  uploader_device_id uuid NOT NULL REFERENCES devices(id),
  storage_key        text NOT NULL UNIQUE,
  encrypted_manifest bytea NOT NULL,
  ciphertext_bytes   bigint NOT NULL CHECK (ciphertext_bytes > 0 AND ciphertext_bytes <= 104857600),
  created_at         timestamptz NOT NULL DEFAULT now(),
  retention_until    timestamptz
);

CREATE TABLE backup_versions (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id              uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id               uuid NOT NULL REFERENCES devices(id),
  encrypted_blob_location text NOT NULL,
  kind                    text NOT NULL DEFAULT 'manual' CHECK (kind IN ('manual','vault')),
  ciphertext_blob         bytea,
  version                 integer NOT NULL,
  ciphertext_digest       bytea NOT NULL,
  created_at              timestamptz NOT NULL DEFAULT now(),
  UNIQUE (account_id, version)
);

CREATE TABLE account_vaults (
  account_id      uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  kdf_salt        bytea NOT NULL,
  auth_salt       bytea NOT NULL,
  auth_hash       bytea NOT NULL,
  encrypted_vault bytea NOT NULL,
  updated_at      timestamptz NOT NULL DEFAULT now()
);

-- ---------- server-side sessions: only the hash of the cookie value is stored ----------
CREATE TABLE sessions (
  id_hash             bytea PRIMARY KEY,
  account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  csrf_secret_hash    bytea NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at        timestamptz NOT NULL DEFAULT now(),
  idle_expires_at     timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  rotated_from        bytea,
  user_agent_hash     bytea,
  ip_prefix           cidr,
  revoked_at          timestamptz,
  revoke_reason       text,
  locked_at           timestamptz
);
CREATE INDEX sessions_account_idx ON sessions (account_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX sessions_one_per_device ON sessions (device_id) WHERE revoked_at IS NULL;

-- ---------- audit log: no secrets, append-only ----------
CREATE TABLE security_audit_events (
  id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_account_id uuid REFERENCES accounts(id),
  event_type       text NOT NULL,
  outcome          text NOT NULL,
  meta             jsonb NOT NULL DEFAULT '{}',
  created_at       timestamptz NOT NULL DEFAULT now()
);

-- ---------- call metadata only: no SDP, ICE candidates, media, or IPs ----------
CREATE TABLE call_sessions (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id   uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  caller_account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  caller_device_id  uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  callee_device_id  uuid REFERENCES devices(id) ON DELETE SET NULL,
  call_kind         text NOT NULL CHECK (call_kind IN ('audio','video')),
  outcome           text NOT NULL DEFAULT 'ringing' CHECK (outcome IN ('ringing','active','ended','declined','missed','failed')),
  started_at        timestamptz NOT NULL DEFAULT now(),
  answered_at       timestamptz,
  ended_at          timestamptz
);
CREATE INDEX call_sessions_conv_idx ON call_sessions (conversation_id, started_at DESC);

-- ---------- ephemeral 24-hour last seen visit logs (auto-purged after 24h) ----------
CREATE TABLE last_seen_logs (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  online_at   timestamptz NOT NULL DEFAULT now(),
  offline_at  timestamptz
);
CREATE INDEX last_seen_logs_acc_idx ON last_seen_logs (account_id, online_at DESC);

-- ---------- least-privilege application role (run once as a superuser; set a strong password via your secret manager) ----------
-- CREATE ROLE messenger_app LOGIN PASSWORD '<from-secret-manager>';
-- GRANT USAGE ON SCHEMA public TO messenger_app;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO messenger_app;
-- REVOKE UPDATE, DELETE ON security_audit_events, device_lists FROM messenger_app;   -- append-only
-- GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO messenger_app;
