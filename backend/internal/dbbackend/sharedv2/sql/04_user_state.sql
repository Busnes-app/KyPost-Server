-- Spec §2.3: kypost_user_state, 14 logical tables (the 31 root-only clones are
-- not recreated). scope_id is user.ID (scope_kind 'user') or an extra
-- mailbox's ID (scope_kind 'mailbox').

CREATE TABLE IF NOT EXISTS kypost_user_state.scopes (
    org_id                TEXT   NOT NULL,
    scope_id              TEXT   NOT NULL,
    scope_kind            TEXT   NOT NULL CHECK (scope_kind IN ('user', 'mailbox')),
    status                TEXT   NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'active', 'purged')),
    purged_at             BIGINT NOT NULL DEFAULT 0,
    mail_source           TEXT   NOT NULL DEFAULT '',
    subscriber_id         TEXT,
    native_delivery_mode  TEXT   NOT NULL DEFAULT '',
    push_auth_scope       TEXT   NOT NULL DEFAULT '',
    checkpoint            TEXT   NOT NULL DEFAULT '',
    pull_seq              BIGINT NOT NULL DEFAULT 0,
    next_decision_id      BIGINT NOT NULL DEFAULT 1,
    next_correction_rowid BIGINT NOT NULL DEFAULT 1,
    created_at            BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id),
    UNIQUE (scope_id)
) WITH (fillfactor = 50);
CREATE UNIQUE INDEX IF NOT EXISTS scopes_subscriber_id
    ON kypost_user_state.scopes (subscriber_id)
    WHERE subscriber_id IS NOT NULL AND subscriber_id <> '' AND status = 'active';

CREATE TABLE IF NOT EXISTS kypost_user_state.scope_meta (
    org_id   TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    key      TEXT NOT NULL,
    value    TEXT NOT NULL,
    PRIMARY KEY (org_id, scope_id, key),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);

-- Weekly RANGE(at_unix) partitions are created and dropped by
-- sys_rotate_decision_partitions (07_sysfn.sql #11); a row no week covers
-- lands in decisions_default, whose inserted_at index bounds the 24-hour
-- sweep of late or malformed timestamps (#12).
CREATE TABLE IF NOT EXISTS kypost_user_state.decisions (
    org_id      TEXT   NOT NULL,
    scope_id    TEXT   NOT NULL,
    at_unix     BIGINT NOT NULL,
    id          BIGINT NOT NULL,
    inserted_at BIGINT NOT NULL DEFAULT (pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()))::BIGINT),
    message_id  TEXT   NOT NULL DEFAULT '',
    sender      TEXT   NOT NULL DEFAULT '',
    sent_to     TEXT   NOT NULL DEFAULT '',
    subject     TEXT   NOT NULL DEFAULT '',
    label       TEXT   NOT NULL DEFAULT '',
    status      TEXT   NOT NULL DEFAULT '',
    detail      TEXT   NOT NULL DEFAULT '',
    at_utc      TEXT   NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, scope_id, at_unix, id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
) PARTITION BY RANGE (at_unix);
CREATE INDEX IF NOT EXISTS decisions_message ON kypost_user_state.decisions (org_id, scope_id, message_id);
CREATE INDEX IF NOT EXISTS decisions_at_unix ON kypost_user_state.decisions (at_unix);
CREATE TABLE IF NOT EXISTS kypost_user_state.decisions_default
    PARTITION OF kypost_user_state.decisions DEFAULT;
CREATE INDEX IF NOT EXISTS decisions_default_inserted_at ON kypost_user_state.decisions_default (inserted_at);

-- 16-way HASH(scope_id): RANGE(seen_at) would break cross-week dedup under
-- PostgreSQL's partition-key-in-every-unique-constraint rule.
CREATE TABLE IF NOT EXISTS kypost_user_state.processed (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    message_id TEXT   NOT NULL,
    seen_at    BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
) PARTITION BY HASH (scope_id);
CREATE INDEX IF NOT EXISTS processed_seen_at ON kypost_user_state.processed (seen_at);
DO $parts$
BEGIN
    FOR i IN 0..15 LOOP
        EXECUTE pg_catalog.format(
            'CREATE TABLE IF NOT EXISTS kypost_user_state.%I PARTITION OF kypost_user_state.processed
                 FOR VALUES WITH (MODULUS 16, REMAINDER %s)',
            pg_catalog.format('processed_p%s', pg_catalog.lpad(i::TEXT, 2, '0')), i);
    END LOOP;
END
$parts$;

CREATE TABLE IF NOT EXISTS kypost_user_state.notifications (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    endpoint   TEXT   NOT NULL,
    auth       TEXT   NOT NULL DEFAULT '',
    p256dh     TEXT   NOT NULL DEFAULT '',
    user_agent TEXT   NOT NULL DEFAULT '',
    updated_at TEXT   NOT NULL DEFAULT '',
    seq        BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, endpoint),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
-- The sign-in the subscription was made in: a logout for it removes the subscription.
ALTER TABLE kypost_user_state.notifications ADD COLUMN IF NOT EXISTS sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE kypost_user_state.notifications ADD COLUMN IF NOT EXISTS sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE kypost_user_state.notifications ADD COLUMN IF NOT EXISTS sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE kypost_user_state.notifications ADD COLUMN IF NOT EXISTS sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE kypost_user_state.notifications ADD COLUMN IF NOT EXISTS sso_issued_at BIGINT NOT NULL DEFAULT 0;
-- The web session that stored it last: signing out of that session removes it.
ALTER TABLE kypost_user_state.notifications ADD COLUMN IF NOT EXISTS session_mark TEXT NOT NULL DEFAULT '';
-- Part B (spec §3.2 item 3): a new-mail notification recorded in the same
-- transaction as its message's decision, until every destination is reached,
-- gone, or the notification is too old to be useful. It stores no content: a
-- resend reads sender and subject from the message, after checking it is still
-- unread in INBOX. claim is the current sender's token, required by every
-- write; lease_until (database clock, epoch seconds) is when another worker may
-- claim it. open_web (WebPushKey) and open_native (device IDs) are the
-- destinations still to reach; NULL is every current one (not tried yet).
CREATE TABLE IF NOT EXISTS kypost_user_state.pending_notifications (
    org_id      TEXT    NOT NULL,
    scope_id    TEXT    NOT NULL,
    message_id  TEXT    NOT NULL,
    label       TEXT    NOT NULL DEFAULT '',
    keywords    TEXT    NOT NULL DEFAULT '[]',
    created_at  BIGINT  NOT NULL DEFAULT pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT,
    lease_until BIGINT  NOT NULL,
    claim       TEXT    NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 1,
    open_web    TEXT[],
    open_native TEXT[],
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_user_state.native_devices (
    org_id                       TEXT   NOT NULL,
    scope_id                     TEXT   NOT NULL,
    device_id                    TEXT   NOT NULL UNIQUE,
    platform                     TEXT   NOT NULL DEFAULT '',
    push_token                   TEXT   NOT NULL DEFAULT '',
    device_name                  TEXT   NOT NULL DEFAULT '',
    app_version                  TEXT   NOT NULL DEFAULT '',
    user_agent                   TEXT   NOT NULL DEFAULT '',
    registered_at                TEXT   NOT NULL DEFAULT '',
    updated_at                   TEXT   NOT NULL DEFAULT '',
    user_id                      TEXT   NOT NULL DEFAULT '',
    mfa_approver                 BIGINT NOT NULL DEFAULT 0,
    transport                    TEXT   NOT NULL DEFAULT '',
    secret_hash                  TEXT   NOT NULL DEFAULT '',
    seq                          BIGINT NOT NULL,
    enrollment_public_key        TEXT   NOT NULL DEFAULT '',
    enrollment_key_at            TEXT   NOT NULL DEFAULT '',
    enrollment_envelope_versions TEXT   NOT NULL DEFAULT '[]',
    encryption_enrolled          BIGINT NOT NULL DEFAULT 0,
    enrolled_version             BIGINT NOT NULL DEFAULT 0,
    enrolled_generation          BIGINT NOT NULL DEFAULT 0,
    enrolled_fingerprint         TEXT   NOT NULL DEFAULT '',
    p256dh                       TEXT   NOT NULL DEFAULT '',
    auth                         TEXT   NOT NULL DEFAULT '',
    openpgp                      TEXT   NOT NULL DEFAULT '["v4"]',
    sso_issuer                   TEXT   NOT NULL DEFAULT '',
    sso_client_id                TEXT   NOT NULL DEFAULT '',
    sso_subject                  TEXT   NOT NULL DEFAULT '',
    sso_sid                      TEXT   NOT NULL DEFAULT '',
    sso_issued_at                BIGINT NOT NULL DEFAULT 0,
    expires_at                   BIGINT NOT NULL DEFAULT 0,
    book_org                     TEXT   NOT NULL DEFAULT '',
    hard_expires_at              BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, scope_id, device_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
-- Added after the first databases were provisioned; 0 counts as an ordinary paired phone.
ALTER TABLE kypost_user_state.native_devices ADD COLUMN IF NOT EXISTS native_signin BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS native_devices_push ON kypost_user_state.native_devices (org_id, scope_id, push_token, platform);
CREATE TABLE IF NOT EXISTS kypost_user_state.pull_notifications (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    seq        BIGINT NOT NULL,
    title      TEXT   NOT NULL DEFAULT '',
    body       TEXT   NOT NULL DEFAULT '',
    data       TEXT   NOT NULL DEFAULT '',
    created_at TEXT   NOT NULL DEFAULT '',
    device_ids TEXT   NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, scope_id, seq),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
-- The message an entry is about, by its opaque reference: sys_forget_messages (#24) finds
-- the entries of every reader of a mailbox by it. Empty for one about no message. No release
-- before the one that added it served this layout, so there are no older rows to fill in.
ALTER TABLE kypost_user_state.pull_notifications ADD COLUMN IF NOT EXISTS message_ref TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS pull_notifications_message ON kypost_user_state.pull_notifications (org_id, message_ref) WHERE message_ref <> '';
CREATE TABLE IF NOT EXISTS kypost_user_state.deferrals (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    message_id TEXT   NOT NULL,
    attempts   BIGINT NOT NULL DEFAULT 0,
    first_at   BIGINT NOT NULL,
    last_at    BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
-- Whether the failure was reported to the user: the decision that says so goes after 24 hours
-- (07_sysfn.sql #12), while the message may be tried again for longer. The release before the
-- column writes only the decision, so every run marks what it reported.
ALTER TABLE kypost_user_state.deferrals ADD COLUMN IF NOT EXISTS reported BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE kypost_user_state.deferrals AS f SET reported = TRUE
WHERE NOT f.reported AND EXISTS (
    SELECT 1 FROM kypost_user_state.decisions AS d
    WHERE d.org_id = f.org_id AND d.scope_id = f.scope_id AND d.message_id = f.message_id AND d.status = 'failed');
CREATE INDEX IF NOT EXISTS deferrals_first_at ON kypost_user_state.deferrals (org_id, scope_id, first_at);
CREATE TABLE IF NOT EXISTS kypost_user_state.sorter_predictions (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    message_id TEXT   NOT NULL,
    check_hash TEXT   NOT NULL,
    model      TEXT   NOT NULL,
    vec        BYTEA  NOT NULL,
    predicted  TEXT   NOT NULL,
    at_unix    BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS sorter_predictions_at ON kypost_user_state.sorter_predictions (org_id, scope_id, at_unix);
CREATE TABLE IF NOT EXISTS kypost_user_state.sorter_corrections (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    message_id TEXT   NOT NULL,
    label      TEXT   NOT NULL,
    model      TEXT   NOT NULL,
    vec        BYTEA  NOT NULL,
    at_unix    BIGINT NOT NULL,
    rowid      BIGINT NOT NULL, -- allocated from scopes.next_correction_rowid
    PRIMARY KEY (org_id, scope_id, message_id),
    UNIQUE (org_id, scope_id, rowid),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS sorter_corrections_label ON kypost_user_state.sorter_corrections (org_id, scope_id, label, at_unix);
CREATE TABLE IF NOT EXISTS kypost_user_state.snoozes (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    message_id TEXT   NOT NULL,
    wake_at    BIGINT NOT NULL,
    inbox_id   TEXT   NOT NULL DEFAULT '',
    woken_at   BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS snoozes_due ON kypost_user_state.snoozes (wake_at, org_id, scope_id) WHERE woken_at = 0;
CREATE TABLE IF NOT EXISTS kypost_user_state.ooo_messages (
    org_id      TEXT   NOT NULL,
    scope_id    TEXT   NOT NULL,
    message_key TEXT   NOT NULL,
    at          BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, message_key),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_user_state.ooo_senders (
    org_id   TEXT   NOT NULL,
    scope_id TEXT   NOT NULL,
    sender   TEXT   NOT NULL,
    period   TEXT   NOT NULL,
    at       BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, sender),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);

-- The certificates of an account's hidden addresses, one row per address, version and secret
-- they were calculated from. Rows are only added; published says which one senders get now, at
-- most one per address. The owner's apps read old mail by the others. The private halves are
-- calculated from the account's ring and never get here.
CREATE TABLE IF NOT EXISTS kypost_user_state.address_keys (
    org_id     TEXT    NOT NULL,
    scope_id   TEXT    NOT NULL,
    seq        BIGINT  NOT NULL,
    address    TEXT    NOT NULL,
    version    TEXT    NOT NULL,
    secret_fp  TEXT    NOT NULL,
    v4_fp      TEXT    NOT NULL,
    v4_subkey  TEXT    NOT NULL,
    v6_fp      TEXT    NOT NULL,
    v6_subkey  TEXT    NOT NULL,
    v4_cert    BYTEA   NOT NULL,
    v6_cert    BYTEA   NOT NULL,
    published  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT  NOT NULL DEFAULT pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT,
    PRIMARY KEY (org_id, scope_id, seq),
    UNIQUE (org_id, scope_id, address, version, secret_fp),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX IF NOT EXISTS address_keys_published ON kypost_user_state.address_keys (org_id, scope_id, address) WHERE published;

-- An account's own masked and disposable addresses. The sealed settings held them before; the
-- account's scope_meta row 'masked_addresses_moved' says that these rows count now. A row stays
-- when its address is deleted. note is sealed under the organization's key. changed_at is 0 for
-- a row as it was moved, else when it was made or last changed (docs/OPERATIONS.md counts them).
CREATE TABLE IF NOT EXISTS kypost_user_state.masked_addresses (
    org_id     TEXT   NOT NULL,
    scope_id   TEXT   NOT NULL,
    address    TEXT   NOT NULL,
    note       BYTEA  NOT NULL DEFAULT ''::BYTEA,
    state      TEXT   NOT NULL CHECK (state IN ('active', 'paused', 'deleted')),
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL DEFAULT 0,
    changed_at BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, scope_id, address),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);
