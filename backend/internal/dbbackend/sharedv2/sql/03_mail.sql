-- Spec §2.2: kypost_mail, 21 logical tables. Every tenant table leads with
-- (org_id, mailbox_id); every child FK is ON DELETE RESTRICT, so a parent row
-- leaves only through the explicit deletes of sys_purge_mailbox.

-- 1. Parent mailbox row.
CREATE TABLE IF NOT EXISTS kypost_mail.mailboxes (
    org_id                TEXT     NOT NULL,
    mailbox_id            TEXT     NOT NULL,
    issuer                TEXT     NOT NULL,
    subject               TEXT     NOT NULL,
    status                TEXT     NOT NULL DEFAULT 'pending'
                                   CHECK (status IN ('pending', 'active', 'purged')),
    purged_at             BIGINT   NOT NULL DEFAULT 0,
    message_bytes_limit   BIGINT   NOT NULL,
    payload_bytes_limit   BIGINT   NOT NULL,
    records_limit         BIGINT   NOT NULL,
    namespace_token       TEXT     NOT NULL,
    ref_gen_token         TEXT     NOT NULL,
    active_thread_key_ver SMALLINT NOT NULL DEFAULT 1,
    records               BIGINT   NOT NULL DEFAULT 0,
    payload_bytes         BIGINT   NOT NULL DEFAULT 0,
    next_message_id       BIGINT   NOT NULL DEFAULT 1,
    next_change_rev       BIGINT   NOT NULL DEFAULT 1,
    stamp                 BIGINT   NOT NULL DEFAULT 1,
    created_at            BIGINT   NOT NULL,
    PRIMARY KEY (org_id, mailbox_id),
    UNIQUE (mailbox_id)
) WITH (fillfactor = 50);
-- No INCLUDE of the counters: an included column is an indexed column, and
-- would make every usage-counter update non-HOT. The PR 1 build included
-- them, so a database it provisioned rebuilds the index once.
DO $idx$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_index AS i
               WHERE i.indexrelid = pg_catalog.to_regclass('kypost_mail.mailboxes_org_active')
                 AND i.indnatts <> i.indnkeyatts) THEN
        DROP INDEX kypost_mail.mailboxes_org_active;
    END IF;
END
$idx$;
CREATE INDEX IF NOT EXISTS mailboxes_org_active
    ON kypost_mail.mailboxes (org_id) WHERE status = 'active';
-- The highest token version every live row has reached (spec §4.3): the
-- backfill sets it, sys_thread_backfill_mailboxes (#19) lists the rest. A
-- mailboxes row has no wake trigger, so neither column wakes mailbox_dirty.
ALTER TABLE kypost_mail.mailboxes ADD COLUMN IF NOT EXISTS thread_ver_done SMALLINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS mailboxes_thread_backfill
    ON kypost_mail.mailboxes (org_id, mailbox_id) WHERE thread_ver_done < active_thread_key_ver;

-- 2. Poller quiet-skip wake queue (its triggers land with the PR 2 store).
CREATE SEQUENCE IF NOT EXISTS kypost_mail.mailbox_dirty_seq;
CREATE TABLE IF NOT EXISTS kypost_mail.mailbox_dirty (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    dirty_seq  BIGINT NOT NULL DEFAULT pg_catalog.nextval('kypost_mail.mailbox_dirty_seq'::pg_catalog.regclass),
    PRIMARY KEY (org_id, mailbox_id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);
-- Part B (spec §3.2): the poller settles a mailbox at the dirty_seq it read
-- before a clean pass; a mailbox is due while dirty_seq > settled_seq, so a
-- late commit or a write during the pass is never skipped, and no global
-- watermark exists. The partial index holds only unsettled mailboxes, so an
-- idle cell's wake query reads an empty index.
ALTER TABLE kypost_mail.mailbox_dirty ADD COLUMN IF NOT EXISTS settled_seq BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS mailbox_dirty_unsettled
    ON kypost_mail.mailbox_dirty (dirty_seq, org_id, mailbox_id) WHERE dirty_seq > settled_seq;

-- 3-4. Folders and labels.
CREATE TABLE IF NOT EXISTS kypost_mail.folders (
    org_id     TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    name       TEXT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, name),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.labels (
    org_id     TEXT          NOT NULL,
    mailbox_id TEXT          NOT NULL,
    name       public.citext NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, name),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);

-- 5. Skinny messages, 32-way HASH(mailbox_id).
--    body_state: 0 = expunged tombstone, 1 = inline in message_bodies, 2 = S3 in bodies.
CREATE TABLE IF NOT EXISTS kypost_mail.messages (
    org_id         TEXT     NOT NULL,
    mailbox_id     TEXT     NOT NULL,
    id             BIGINT   NOT NULL,
    folder         TEXT     NOT NULL,
    body_state     SMALLINT NOT NULL CHECK (body_state IN (0, 1, 2)),
    size_bytes     BIGINT   NOT NULL DEFAULT 0,
    is_pgp         BOOLEAN  NOT NULL DEFAULT FALSE,
    digest         TEXT     NOT NULL,
    sender         TEXT     NOT NULL,
    subject        TEXT     NOT NULL,
    sent_to        TEXT     NOT NULL,
    cc             TEXT     NOT NULL,
    bcc            TEXT     NOT NULL,
    at_utc         TEXT     NOT NULL,
    seen           BOOLEAN  NOT NULL DEFAULT FALSE,
    starred        BOOLEAN  NOT NULL DEFAULT FALSE,
    draft          BOOLEAN  NOT NULL DEFAULT FALSE,
    labels         TEXT     NOT NULL DEFAULT '[]',
    copy_id        TEXT     NOT NULL DEFAULT '',
    thread_key_ver SMALLINT NOT NULL DEFAULT 0,
    thread_own     BYTEA,
    thread_refs    BYTEA[],
    PRIMARY KEY (org_id, mailbox_id, id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, mailbox_id, folder) REFERENCES kypost_mail.folders (org_id, mailbox_id, name) ON DELETE RESTRICT
) PARTITION BY HASH (mailbox_id);
CREATE INDEX IF NOT EXISTS messages_folder_live
    ON kypost_mail.messages (org_id, mailbox_id, folder, id DESC) WHERE body_state > 0;
CREATE INDEX IF NOT EXISTS messages_folder_digest
    ON kypost_mail.messages (org_id, mailbox_id, folder, digest) WHERE body_state > 0;
CREATE INDEX IF NOT EXISTS messages_thread_backfill
    ON kypost_mail.messages (org_id, mailbox_id, id) WHERE body_state > 0 AND thread_key_ver = 0;
-- When the message was expunged (body_state 0): sys_retire_mailbox_rows
-- removes the row once BodyRetention has passed.
ALTER TABLE kypost_mail.messages ADD COLUMN IF NOT EXISTS expunged_at BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS messages_expunged
    ON kypost_mail.messages (org_id, mailbox_id, expunged_at) WHERE body_state = 0;

-- 6. Cold inline bodies, 32-way HASH(mailbox_id), LZ4 TOAST.
CREATE TABLE IF NOT EXISTS kypost_mail.message_bodies (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    raw        BYTEA  COMPRESSION lz4 NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id)
        REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
) PARTITION BY HASH (mailbox_id);

-- 7. Sync change log, 32-way HASH(mailbox_id).
CREATE TABLE IF NOT EXISTS kypost_mail.changes (
    org_id     TEXT    NOT NULL,
    mailbox_id TEXT    NOT NULL,
    revision   BIGINT  NOT NULL,
    message_id BIGINT  NOT NULL,
    folder     TEXT    NOT NULL,
    removed    BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (org_id, mailbox_id, revision),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
) PARTITION BY HASH (mailbox_id);
CREATE INDEX IF NOT EXISTS changes_message_rev
    ON kypost_mail.changes (org_id, mailbox_id, message_id, revision);

-- A new database gets 32 parts of each. One set up with 16 keeps them: provisioning never moves
-- rows. Anything but one complete set, the same for all three tables, is refused, because the
-- mail of a missing part could be neither read nor stored. New means no parts, no mailbox and
-- no release table, which an earlier provisioning or a restore that stopped halfway leaves
-- behind. processed (04_user_state.sql) has 16.
DO $parts$
DECLARE
    v_tables CONSTANT TEXT[] := ARRAY['messages', 'message_bodies', 'changes'];
    v_found TEXT[];
    v_counts TEXT;
    v_n INT;
BEGIN
    SELECT pg_catalog.array_agg(l.line ORDER BY l.line) INTO v_found FROM (
        SELECT pg_catalog.concat_ws(' ', p.relname, n.nspname, c.relname, pg_catalog.pg_get_expr(c.relpartbound, c.oid)) AS line
        FROM pg_catalog.pg_inherits AS i
        JOIN pg_catalog.pg_class AS p ON p.oid = i.inhparent
        JOIN pg_catalog.pg_class AS c ON c.oid = i.inhrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE p.relnamespace = 'kypost_mail'::pg_catalog.regnamespace AND p.relname = ANY (v_tables)
          AND p.relkind = 'p' AND NOT i.inhdetachpending) AS l;
    FOREACH v_n IN ARRAY ARRAY[16, 32] LOOP
        IF v_found = (SELECT pg_catalog.array_agg(l.line ORDER BY l.line) FROM (
            SELECT pg_catalog.format('%1$s kypost_mail %1$s_p%2$s FOR VALUES WITH (modulus %3$s, remainder %4$s)',
                       t, pg_catalog.lpad(r::TEXT, 2, '0'), v_n, r) AS line
            FROM pg_catalog.unnest(v_tables) AS t, pg_catalog.generate_series(0, v_n - 1) AS r) AS l) THEN
            RETURN;
        END IF;
    END LOOP;
    IF v_found IS NOT NULL OR pg_catalog.to_regclass('kypost_catalog.releases') IS NOT NULL
        OR EXISTS (SELECT 1 FROM kypost_mail.mailboxes) THEN
        SELECT pg_catalog.string_agg(t || ' ' || (SELECT pg_catalog.count(*) FROM pg_catalog.unnest(v_found) AS l
            WHERE pg_catalog.starts_with(l, t || ' ')), ', ' ORDER BY o) INTO v_counts
        FROM pg_catalog.unnest(v_tables) WITH ORDINALITY AS u (t, o);
        RAISE EXCEPTION 'the parts of the mail tables are not one complete set of 16 or 32 (found: %); restore the database from a backup', v_counts;
    END IF;
    FOR i IN 0..31 LOOP
        EXECUTE pg_catalog.format(
            'CREATE TABLE kypost_mail.%I PARTITION OF kypost_mail.messages
                 FOR VALUES WITH (MODULUS 32, REMAINDER %s)
                 WITH (fillfactor = 85, autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)',
            pg_catalog.format('messages_p%s', pg_catalog.lpad(i::TEXT, 2, '0')), i);
        EXECUTE pg_catalog.format(
            'CREATE TABLE kypost_mail.%I PARTITION OF kypost_mail.message_bodies
                 FOR VALUES WITH (MODULUS 32, REMAINDER %s)
                 WITH (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)',
            pg_catalog.format('message_bodies_p%s', pg_catalog.lpad(i::TEXT, 2, '0')), i);
        EXECUTE pg_catalog.format(
            'CREATE TABLE kypost_mail.%I PARTITION OF kypost_mail.changes
                 FOR VALUES WITH (MODULUS 32, REMAINDER %s)
                 WITH (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)',
            pg_catalog.format('changes_p%s', pg_catalog.lpad(i::TEXT, 2, '0')), i);
    END LOOP;
END
$parts$;

-- 8-21. Unpartitioned children.
CREATE TABLE IF NOT EXISTS kypost_mail.incoming_replacements (
    org_id          TEXT   NOT NULL,
    mailbox_id      TEXT   NOT NULL,
    source_id       BIGINT NOT NULL,
    marker          TEXT   NOT NULL,
    source_hash     TEXT   NOT NULL,
    ciphertext_hash TEXT   NOT NULL,
    replacement_id  BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, source_id),
    UNIQUE (org_id, mailbox_id, marker),
    UNIQUE (org_id, mailbox_id, replacement_id),
    FOREIGN KEY (org_id, mailbox_id, source_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, mailbox_id, replacement_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.shared_reads (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    member     TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, member, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS shared_reads_message ON kypost_mail.shared_reads (org_id, mailbox_id, message_id);
CREATE TABLE IF NOT EXISTS kypost_mail.imported (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.import_verdicts (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    label      TEXT   NOT NULL,
    detail     TEXT   NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.receipts (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    gateway    TEXT   NOT NULL,
    delivery   TEXT   NOT NULL,
    envelope   TEXT   NOT NULL,
    digest     TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, gateway, delivery),
    CONSTRAINT receipts_mailbox_fkey FOREIGN KEY (org_id, mailbox_id)
        REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS receipts_message ON kypost_mail.receipts (org_id, mailbox_id, message_id);
-- A receipt outlives its retired message (gateway, delivery, digest and ID,
-- envelope cleared), so a late replay of that delivery is still recognized:
-- it binds to the mailbox, not the message.
ALTER TABLE kypost_mail.receipts DROP CONSTRAINT IF EXISTS receipts_org_id_mailbox_id_message_id_fkey;
DO $fk$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                   WHERE conname = 'receipts_mailbox_fkey' AND conrelid = 'kypost_mail.receipts'::pg_catalog.regclass) THEN
        ALTER TABLE kypost_mail.receipts ADD CONSTRAINT receipts_mailbox_fkey FOREIGN KEY (org_id, mailbox_id)
            REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT;
    END IF;
END
$fk$;
CREATE TABLE IF NOT EXISTS kypost_mail.outbox (
    org_id        TEXT   NOT NULL,
    mailbox_id    TEXT   NOT NULL,
    id            TEXT   NOT NULL,
    ciphertext    BYTEA  NOT NULL,
    sent_bytes    BIGINT NOT NULL,
    sent_reserved BIGINT NOT NULL,
    sent_id       BIGINT,
    created_at    BIGINT NOT NULL DEFAULT (pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT),
    PRIMARY KEY (org_id, mailbox_id, id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, mailbox_id, sent_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS outbox_reserved ON kypost_mail.outbox (org_id, mailbox_id) WHERE sent_reserved = 1;
CREATE TABLE IF NOT EXISTS kypost_mail.outbox_independent (
    org_id     TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    job        TEXT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, job),
    FOREIGN KEY (org_id, mailbox_id, job) REFERENCES kypost_mail.outbox (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.outbox_deliveries (
    org_id       TEXT   NOT NULL,
    mailbox_id   TEXT   NOT NULL,
    job          TEXT   NOT NULL,
    sequence     BIGINT NOT NULL,
    state        TEXT   NOT NULL CHECK (state IN ('queued', 'submitting', 'accepted', 'retryable', 'failed', 'uncertain', 'quarantined')),
    claim        TEXT   NOT NULL DEFAULT '',
    attempts     BIGINT NOT NULL DEFAULT 0,
    next_attempt BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, mailbox_id, job, sequence),
    FOREIGN KEY (org_id, mailbox_id, job) REFERENCES kypost_mail.outbox (org_id, mailbox_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS outbox_deliveries_pending
    ON kypost_mail.outbox_deliveries (next_attempt, org_id, mailbox_id)
    WHERE state IN ('queued', 'retryable', 'submitting');
-- What sys_unfinished_outbox_mailboxes looks for beside the submitting ones above.
CREATE INDEX IF NOT EXISTS outbox_deliveries_unfinished
    ON kypost_mail.outbox_deliveries (org_id, mailbox_id)
    WHERE state IN ('uncertain', 'quarantined') OR (state = 'failed' AND next_attempt = 2);
CREATE TABLE IF NOT EXISTS kypost_mail.outbox_feedback (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    job        TEXT   NOT NULL,
    sequence   BIGINT NOT NULL,
    id         TEXT   NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, job, sequence),
    FOREIGN KEY (org_id, mailbox_id, job, sequence)
        REFERENCES kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.bodies (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    object     TEXT   NOT NULL UNIQUE,
    size       BIGINT NOT NULL,
    sha256     BYTEA  NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
);
-- Failed reads of the object, from the first at missing_since: from 7 on the
-- body counts as lost (mailbox/lost.go).
ALTER TABLE kypost_mail.bodies ADD COLUMN IF NOT EXISTS missing_since BIGINT NOT NULL DEFAULT 0;
ALTER TABLE kypost_mail.bodies ADD COLUMN IF NOT EXISTS missing_tries BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS bodies_missing ON kypost_mail.bodies (org_id, mailbox_id) WHERE missing_tries > 0;
-- No FK to mailboxes: S3 tombstones outlive mailbox erasure until SweepBodies
-- confirms the object is gone.
CREATE TABLE IF NOT EXISTS kypost_mail.body_tombstones (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    object     TEXT   NOT NULL UNIQUE,
    at         BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, object)
);
CREATE INDEX IF NOT EXISTS body_tombstones_at ON kypost_mail.body_tombstones (at);
CREATE TABLE IF NOT EXISTS kypost_mail.body_orphans (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    object     TEXT   NOT NULL UNIQUE,
    seen_at    BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, object)
);
CREATE INDEX IF NOT EXISTS body_orphans_seen_at ON kypost_mail.body_orphans (seen_at);
CREATE TABLE IF NOT EXISTS kypost_mail.message_junk_links (
    org_id     TEXT   NOT NULL,
    mailbox_id TEXT   NOT NULL,
    message_id BIGINT NOT NULL,
    intent_id  TEXT   NOT NULL,
    generation BIGINT NOT NULL,
    canceled   BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, message_id, intent_id, generation),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS kypost_mail.message_junk_fences (
    org_id                  TEXT   NOT NULL,
    mailbox_id              TEXT   NOT NULL,
    message_id              BIGINT NOT NULL,
    actor                   TEXT   NOT NULL,
    nonce                   TEXT   NOT NULL,
    cancel_fence_generation BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, message_id, actor, nonce),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);

-- Spec §2.2 shared triggers (PR 2 store). Five usage triggers keep the parent
-- row's records / payload_bytes in the writing transaction, with the legacy
-- per-schema arithmetic: a message is one record whatever its state; live
-- bytes are its inline body or its object; queued mail is charged as before.
-- Counters are unindexed, so these updates stay HOT.
CREATE OR REPLACE FUNCTION kypost_mail.trg_messages_usage()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE kypost_mail.mailboxes SET records = records + 1
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSE
        UPDATE kypost_mail.mailboxes SET records = records - 1
        WHERE org_id = OLD.org_id AND mailbox_id = OLD.mailbox_id;
    END IF;
    RETURN NULL;
END
$fn$;
CREATE OR REPLACE TRIGGER mailbox_usage AFTER INSERT OR DELETE ON kypost_mail.messages
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_messages_usage();

CREATE OR REPLACE FUNCTION kypost_mail.trg_message_bodies_usage()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE kypost_mail.mailboxes SET payload_bytes = payload_bytes + pg_catalog.octet_length(NEW.raw)
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSIF TG_OP = 'UPDATE' THEN
        UPDATE kypost_mail.mailboxes
        SET payload_bytes = payload_bytes - pg_catalog.octet_length(OLD.raw) + pg_catalog.octet_length(NEW.raw)
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSE
        UPDATE kypost_mail.mailboxes SET payload_bytes = payload_bytes - pg_catalog.octet_length(OLD.raw)
        WHERE org_id = OLD.org_id AND mailbox_id = OLD.mailbox_id;
    END IF;
    RETURN NULL;
END
$fn$;
CREATE OR REPLACE TRIGGER mailbox_usage AFTER INSERT OR DELETE OR UPDATE OF raw ON kypost_mail.message_bodies
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_message_bodies_usage();

CREATE OR REPLACE FUNCTION kypost_mail.trg_bodies_usage()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE kypost_mail.mailboxes SET payload_bytes = payload_bytes + NEW.size
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSIF TG_OP = 'UPDATE' THEN
        UPDATE kypost_mail.mailboxes SET payload_bytes = payload_bytes - OLD.size + NEW.size
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSE
        UPDATE kypost_mail.mailboxes SET payload_bytes = payload_bytes - OLD.size
        WHERE org_id = OLD.org_id AND mailbox_id = OLD.mailbox_id;
    END IF;
    RETURN NULL;
END
$fn$;
CREATE OR REPLACE TRIGGER mailbox_usage AFTER INSERT OR DELETE OR UPDATE OF size ON kypost_mail.bodies
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_bodies_usage();

CREATE OR REPLACE FUNCTION kypost_mail.trg_outbox_usage()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE kypost_mail.mailboxes
        SET records = records + 1 + NEW.sent_reserved,
            payload_bytes = payload_bytes + pg_catalog.octet_length(NEW.ciphertext) + NEW.sent_bytes
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE kypost_mail.mailboxes
        SET records = records - 1 - OLD.sent_reserved,
            payload_bytes = payload_bytes - pg_catalog.octet_length(OLD.ciphertext) - OLD.sent_bytes
        WHERE org_id = OLD.org_id AND mailbox_id = OLD.mailbox_id;
    ELSE
        UPDATE kypost_mail.mailboxes
        SET records = records + NEW.sent_reserved - OLD.sent_reserved,
            payload_bytes = payload_bytes + pg_catalog.octet_length(NEW.ciphertext) - pg_catalog.octet_length(OLD.ciphertext)
                            + NEW.sent_bytes - OLD.sent_bytes
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    END IF;
    RETURN NULL;
END
$fn$;
CREATE OR REPLACE TRIGGER mailbox_usage AFTER INSERT OR UPDATE OR DELETE ON kypost_mail.outbox
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_outbox_usage();

CREATE OR REPLACE FUNCTION kypost_mail.trg_outbox_delivery_usage()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE kypost_mail.mailboxes SET records = records + 1
        WHERE org_id = NEW.org_id AND mailbox_id = NEW.mailbox_id;
    ELSE
        UPDATE kypost_mail.mailboxes SET records = records - 1
        WHERE org_id = OLD.org_id AND mailbox_id = OLD.mailbox_id;
    END IF;
    RETURN NULL;
END
$fn$;
CREATE OR REPLACE TRIGGER mailbox_usage AFTER INSERT OR DELETE ON kypost_mail.outbox_deliveries
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_outbox_delivery_usage();

-- Spec §3.2: the two mailbox_dirty wake triggers. Every structural message
-- change and every import_verdicts change re-queues the mailbox for the
-- poller; seen/starred flips, thread-token backfill, shared reads, outbox and
-- body bookkeeping never do (they are outside these column lists and tables).
CREATE OR REPLACE FUNCTION kypost_mail.trg_mailbox_dirty()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_org TEXT;
    v_mbx TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        v_org := OLD.org_id;
        v_mbx := OLD.mailbox_id;
    ELSE
        v_org := NEW.org_id;
        v_mbx := NEW.mailbox_id;
    END IF;
    -- dirty_seq only grows, whatever order concurrent writers drew their
    -- sequence numbers in, so every write lands above any settled_seq.
    INSERT INTO kypost_mail.mailbox_dirty (org_id, mailbox_id) VALUES (v_org, v_mbx)
    ON CONFLICT (org_id, mailbox_id)
        DO UPDATE SET dirty_seq = GREATEST(kypost_mail.mailbox_dirty.dirty_seq + 1, EXCLUDED.dirty_seq);
    RETURN NULL;
END
$fn$;
CREATE OR REPLACE TRIGGER mailbox_dirty
    AFTER INSERT OR DELETE OR UPDATE OF folder, body_state, draft, labels ON kypost_mail.messages
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_mailbox_dirty();
CREATE OR REPLACE TRIGGER mailbox_dirty
    AFTER INSERT OR UPDATE OR DELETE ON kypost_mail.import_verdicts
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.trg_mailbox_dirty();
