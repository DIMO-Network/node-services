CREATE TABLE IF NOT EXISTS links (
  token_id       bigint PRIMARY KEY,
  vehicle_did    text NOT NULL UNIQUE,
  node_id        text NOT NULL,              -- the node whose connect code was shown; NOT which node the vehicle uses
  address        text NOT NULL DEFAULT '',   -- last dimo_storage read from the directory; the directory is the truth
  address_at     timestamptz NOT NULL DEFAULT now(), -- when address last changed; nothing older is sent
  version        bigint NOT NULL DEFAULT 0,  -- counts writes of address, so a slow read never undoes a newer one
  controller_did text NOT NULL,
  owner_address  text NOT NULL,              -- lower case
  state          text NOT NULL CHECK (state IN ('linked','stopped')),
  reason         text NOT NULL DEFAULT '',   -- owner-changed | no-grant | node-gone | vehicle-deleted
  linked_at      timestamptz NOT NULL DEFAULT now(), -- when this choice of node was made; nothing older is sent
  refused_since  timestamptz,                -- since when the node finds no grant; null while it takes events
  last_sent_at   timestamptz,
  owner_checked  timestamptz NOT NULL,       -- orders the next owner pass
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
-- Of a link that was stopped because its owner changed: when, the newest vehicle that identity-api knew then, since when it
-- has named the old owner again in every check, when it last did, and whether a check has begun and not ended.
ALTER TABLE links ADD COLUMN IF NOT EXISTS sold_at timestamptz;
ALTER TABLE links ADD COLUMN IF NOT EXISTS sold_newest bigint NOT NULL DEFAULT 0;
ALTER TABLE links ADD COLUMN IF NOT EXISTS back_since timestamptz;
ALTER TABLE links ADD COLUMN IF NOT EXISTS back_last timestamptz;
ALTER TABLE links ADD COLUMN IF NOT EXISTS back_open bool NOT NULL DEFAULT false;
-- Whom identity-api named at the last check: an address, 'none', or nothing before the first.
ALTER TABLE links ADD COLUMN IF NOT EXISTS seen_owner text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS links_node_idx ON links (node_id) WHERE state = 'linked';
CREATE INDEX IF NOT EXISTS links_controller_idx ON links (controller_did);
CREATE INDEX IF NOT EXISTS links_owner_idx ON links (owner_address);
CREATE TABLE IF NOT EXISTS checks (
  id            bool PRIMARY KEY DEFAULT true CHECK (id),
  feed_seq      bigint NOT NULL,
  address_ok_at timestamptz NOT NULL,
  owners_ok_at  timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS proofs ( -- DPoP proofs already used, so that no pod takes one twice
  jkt     text NOT NULL,
  jti     text NOT NULL,
  expires timestamptz NOT NULL,
  PRIMARY KEY (jkt, jti)
);
CREATE INDEX IF NOT EXISTS proofs_expires_idx ON proofs (expires);
