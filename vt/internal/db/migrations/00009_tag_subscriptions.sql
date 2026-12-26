-- +goose Up
-- +goose StatementBegin

-- A webhook can take a tag as its subject in place of vehicles one by one: a
-- named group of vehicles that an org keeps, and gave the webhook's owner one
-- delegation over. tag and delegation are their record URIs. Which vehicles
-- are in the tag is the org host's to say, and is not kept here.
CREATE TABLE tag_subscriptions (
    trigger_id uuid NOT NULL,
    tag text NOT NULL,
    delegation text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT tag_subscriptions_pkey PRIMARY KEY (trigger_id, tag),
    CONSTRAINT tag_subscriptions_trigger_id_fkey FOREIGN KEY (trigger_id) REFERENCES triggers(id) ON DELETE CASCADE
);

-- Every tag subscription is read at each refresh of the members, tag by tag:
-- this index holds all that the read takes. The primary key serves the join
-- with the webhook.
CREATE INDEX idx_tag_subscriptions_tag ON tag_subscriptions USING btree (tag, delegation, trigger_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP TABLE tag_subscriptions;

-- +goose StatementEnd
