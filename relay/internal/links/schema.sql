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
  linked_at      timestamptz NOT NULL DEFAULT now(), -- when this choice of node was made, or there was a grant for it again; nothing older is sent
  connected_at   timestamptz NOT NULL DEFAULT now(), -- when the vehicle was last connected, also to where it was: there was a grant then
  grant_ok_at    timestamptz NOT NULL DEFAULT now(), -- when there was last seen to be a grant
  refused_since  timestamptz,                -- since when there is no grant, or none was seen for too long; only while it is null is anything sent
  no_since       timestamptz,                -- since when the org host says that there is none; after a day of that the link is stopped
  last_sent_at   timestamptz,
  owner_checked  timestamptz NOT NULL,       -- orders the next owner pass
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS links_node_idx ON links (node_id) WHERE state = 'linked';
CREATE INDEX IF NOT EXISTS links_controller_idx ON links (controller_did);
CREATE INDEX IF NOT EXISTS links_owner_idx ON links (owner_address);
CREATE TABLE IF NOT EXISTS checks (
  id            bool PRIMARY KEY DEFAULT true CHECK (id),
  feed_seq      bigint NOT NULL,
  address_ok_at timestamptz NOT NULL,
  owners_ok_at  timestamptz NOT NULL,
  grants_ok_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS proofs ( -- DPoP proofs already used, so that no pod takes one twice
  jkt     text NOT NULL,
  jti     text NOT NULL,
  expires timestamptz NOT NULL,
  PRIMARY KEY (jkt, jti)
);
CREATE INDEX IF NOT EXISTS proofs_expires_idx ON proofs (expires);
CREATE TABLE IF NOT EXISTS node_list ( -- node-control's last answer, for a pod that starts while it is down
  id    bool PRIMARY KEY DEFAULT true CHECK (id),
  nodes jsonb NOT NULL,      -- [{"id","hostname"}]. No connect codes: they are secrets, and sending needs none
  at    timestamptz NOT NULL -- when node-control gave it, so it moves with every answer
);
