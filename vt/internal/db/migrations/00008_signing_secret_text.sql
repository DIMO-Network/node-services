-- +goose Up
-- +goose StatementBegin

-- A signing secret has 64 characters, and 184 when it is stored encrypted.
ALTER TABLE triggers ALTER COLUMN signing_secret TYPE text;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Refuses while encrypted secrets are there: the old column can't hold one, and
-- what is cut can't be decrypted.
DO $$
DECLARE
    encrypted bigint;
BEGIN
    LOCK TABLE triggers IN ACCESS EXCLUSIVE MODE;
    SELECT count(*) INTO encrypted FROM triggers WHERE length(signing_secret) > 64;
    IF encrypted > 0 THEN
        RAISE EXCEPTION '% webhooks have an encrypted signing secret, which the column of the older version cannot hold', encrypted
            USING HINT = 'Nothing was changed. Stay on this version, or set signing_secret to NULL where it is longer than 64: those webhooks are unsigned until their owners rotate the secret.';
    END IF;
END $$;

ALTER TABLE triggers ALTER COLUMN signing_secret TYPE varchar(64);

-- +goose StatementEnd
