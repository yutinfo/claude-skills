CREATE TABLE accounts (
    id            bigserial PRIMARY KEY,
    owner_id      bigint  NOT NULL,
    balance_cents bigint  NOT NULL CHECK (balance_cents >= 0),
    currency      char(3) NOT NULL
);

CREATE INDEX accounts_owner_id_idx ON accounts (owner_id);

CREATE TABLE transfers (
    id              bigserial PRIMARY KEY,
    from_account_id bigint,
    to_account_id   bigint,
    amount_cents    bigint NOT NULL,
    created_at      timestamptz DEFAULT now()
);
