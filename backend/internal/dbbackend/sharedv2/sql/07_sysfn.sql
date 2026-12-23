-- Spec §4.1 Layer 2.3: the audited SECURITY DEFINER system and purge
-- functions, nine from the spec plus #10 (PR 2b retention) and #11/#12 (PR 3
-- decisions retention). Each is owned by kypost_sysfn (#11 by kypost_owner),
-- pins search_path = pg_catalog, schema-qualifies every relation and
-- function, and returns no body, subject, sender, header or PII. #1-#6 and
-- #10-#12 are executable by kypost; #7-#9 only by kypost_purge.

-- Purge evidence columns (§4.2): the four-state lifecycle and the hash of the
-- signed order that authorized the row. Legacy rows carry no hash, so no
-- sys_purge_* call accepts them until sys_authorize_purge adopts the row:
-- a fully checked signed order for the same (org_id, subject) sets the hash
-- once, only if every legacy member snapshot row is also in the order.
ALTER TABLE kypost_tenancy.org_purges
    ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'admission_blocked'
        CHECK (state IN ('admission_blocked', 'db_rows_removed', 's3_objects_deleted', 'backups_expired')),
    ADD COLUMN IF NOT EXISTS auth_order_hash BYTEA;

-- org_purges rows are permanent, one-way erasure evidence.
CREATE OR REPLACE FUNCTION kypost_tenancy.forbid_purge_regression()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_order CONSTANT TEXT[] := ARRAY['admission_blocked', 'db_rows_removed', 's3_objects_deleted', 'backups_expired'];
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'org_purges rows are permanent erasure evidence' USING ERRCODE = '42501';
    END IF;
    IF NEW.org_id IS DISTINCT FROM OLD.org_id OR NEW.subject IS DISTINCT FROM OLD.subject
       OR NEW.started_at IS DISTINCT FROM OLD.started_at
       OR (OLD.auth_order_hash IS NOT NULL AND NEW.auth_order_hash IS DISTINCT FROM OLD.auth_order_hash) THEN
        RAISE EXCEPTION 'org_purges identity and authorization are immutable' USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.array_position(v_order, NEW.state) < pg_catalog.array_position(v_order, OLD.state) THEN
        RAISE EXCEPTION 'org_purges state cannot move from % back to %', OLD.state, NEW.state USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$fn$;
CREATE OR REPLACE TRIGGER forbid_purge_regression
    BEFORE UPDATE OR DELETE ON kypost_tenancy.org_purges
    FOR EACH ROW EXECUTE FUNCTION kypost_tenancy.forbid_purge_regression();

-- #1
CREATE OR REPLACE FUNCTION kypost_mail.sys_org_usage_totals(p_org_ids TEXT[])
RETURNS TABLE (org_id TEXT, total_records BIGINT, total_payload_bytes BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT m.org_id, pg_catalog.sum(m.records)::BIGINT, pg_catalog.sum(m.payload_bytes)::BIGINT
    FROM kypost_mail.mailboxes AS m
    WHERE m.status = 'active' AND m.org_id = ANY (p_org_ids)
    GROUP BY m.org_id
$fn$;

-- #2: a mailbox has due work when the legacy pendingOutbound query would
-- return a job: a queued or retryable delivery whose attempt is due and
-- which may be sent (its job is independent, it is sequence 0, or the job's
-- sequence 0 is accepted; primary-key lookups), or an accepted delivery
-- whose job still holds a Sent reservation or has feedback pending. Each source is pending-only (a partial index or rows
-- deleted when done), so the scan follows outstanding work, not history.
-- Pages are a keyset on (org, mailbox): the mailboxes after (p_after_org,
-- p_after_mailbox), in that order, so a caller walks every page and no
-- first page that stays due can hide later ones.
DROP FUNCTION IF EXISTS kypost_mail.sys_pending_outbox_mailboxes(BIGINT, INTEGER);
CREATE OR REPLACE FUNCTION kypost_mail.sys_pending_outbox_mailboxes(p_now BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT, has_due BOOLEAN, has_active BOOLEAN)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT w.org_id, w.mailbox_id, pg_catalog.bool_or(w.due), pg_catalog.bool_or(w.active)
    FROM (
        SELECT od.org_id, od.mailbox_id,
               od.state IN ('queued', 'retryable') AND od.next_attempt <= p_now
                   AND (od.sequence = 0
                        OR EXISTS (SELECT 1 FROM kypost_mail.outbox_independent AS i
                                   WHERE i.org_id = od.org_id AND i.mailbox_id = od.mailbox_id AND i.job = od.job)
                        OR EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS p
                                   WHERE p.org_id = od.org_id AND p.mailbox_id = od.mailbox_id AND p.job = od.job
                                     AND p.sequence = 0 AND p.state = 'accepted')),
               od.state = 'submitting'
        FROM kypost_mail.outbox_deliveries AS od
        WHERE od.state IN ('queued', 'retryable', 'submitting')
          AND (od.org_id, od.mailbox_id) > (p_after_org, p_after_mailbox)
        UNION ALL
        SELECT o.org_id, o.mailbox_id,
               EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS od
                       WHERE od.org_id = o.org_id AND od.mailbox_id = o.mailbox_id AND od.job = o.id
                         AND od.state = 'accepted'), TRUE
        FROM kypost_mail.outbox AS o
        WHERE o.sent_reserved = 1
          AND (o.org_id, o.mailbox_id) > (p_after_org, p_after_mailbox)
        UNION ALL
        SELECT f.org_id, f.mailbox_id, od.state = 'accepted', TRUE
        FROM kypost_mail.outbox_feedback AS f
        JOIN kypost_mail.outbox_deliveries AS od
          ON od.org_id = f.org_id AND od.mailbox_id = f.mailbox_id AND od.job = f.job AND od.sequence = f.sequence
        WHERE (f.org_id, f.mailbox_id) > (p_after_org, p_after_mailbox)
    ) AS w (org_id, mailbox_id, due, active)
    GROUP BY w.org_id, w.mailbox_id
    ORDER BY 1, 2
    LIMIT GREATEST(p_limit, 0)
$fn$;

-- #4: the distinct mailboxes with a tombstone written before p_before, as
-- a keyset page on (org, mailbox) after (p_after_org, p_after_mailbox), so
-- mailboxes whose sweep keeps failing (their tombstones stay due) never
-- hide later ones.
DROP FUNCTION IF EXISTS kypost_mail.sys_due_body_tombstones(BIGINT, INTEGER);
CREATE OR REPLACE FUNCTION kypost_mail.sys_due_body_tombstones(p_before BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT t.org_id, t.mailbox_id
    FROM kypost_mail.body_tombstones AS t
    WHERE t.at < p_before AND (t.org_id, t.mailbox_id) > (p_after_org, p_after_mailbox)
    GROUP BY t.org_id, t.mailbox_id
    ORDER BY 1, 2
    LIMIT GREATEST(p_limit, 0)
$fn$;

-- #4b: the distinct mailboxes with a body whose read failed (bodies_missing),
-- paged as #4.
CREATE OR REPLACE FUNCTION kypost_mail.sys_missing_bodies(p_after_org TEXT, p_after_mailbox TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT b.org_id, b.mailbox_id
    FROM kypost_mail.bodies AS b
    WHERE b.missing_tries > 0 AND (b.org_id, b.mailbox_id) > (p_after_org, p_after_mailbox)
    GROUP BY b.org_id, b.mailbox_id
    ORDER BY 1, 2
    LIMIT GREATEST(p_limit, 0)
$fn$;

-- #4c: the distinct mailboxes with a message that no attempt will end
-- (Store.UnfinishedOutbound, whose conditions these are; 2 is owedFailed),
-- paged as #4. p_claimed is the time before which a claim counts as unconfirmed.
CREATE OR REPLACE FUNCTION kypost_mail.sys_unfinished_outbox_mailboxes(p_claimed BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT w.org_id, w.mailbox_id
    FROM (
        SELECT d.org_id, d.mailbox_id
        FROM kypost_mail.outbox_deliveries AS d
        WHERE d.state = 'submitting' AND d.next_attempt <= p_claimed
        UNION ALL
        SELECT d.org_id, d.mailbox_id
        FROM kypost_mail.outbox_deliveries AS d
        WHERE (d.state IN ('uncertain', 'quarantined') OR (d.state = 'failed' AND d.next_attempt = 2))
          AND (d.state <> 'uncertain' OR d.next_attempt <= p_claimed)
        UNION ALL
        SELECT o.org_id, o.mailbox_id
        FROM kypost_mail.outbox AS o
        WHERE o.sent_reserved = 1
          AND EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS d
                      WHERE d.org_id = o.org_id AND d.mailbox_id = o.mailbox_id AND d.job = o.id AND d.state = 'failed')
    ) AS w
    WHERE (w.org_id, w.mailbox_id) > (p_after_org, p_after_mailbox)
    GROUP BY w.org_id, w.mailbox_id
    ORDER BY 1, 2
    LIMIT GREATEST(p_limit, 0)
$fn$;

-- #5b: whether any account holds a sealed Web Push secret, which the start
-- asks when it cannot read the key they are sealed with.
CREATE OR REPLACE FUNCTION kypost_user_state.sys_sealed_push_auth()
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT EXISTS (SELECT 1 FROM kypost_user_state.native_devices AS d WHERE d.auth LIKE 'kpps1:%')
        OR EXISTS (SELECT 1 FROM kypost_user_state.notifications AS n WHERE n.auth LIKE 'kpps1:%')
$fn$;

-- #5: the distinct scopes with a snooze due at p_now, as a keyset page on
-- (org, scope) after (p_after_org, p_after_scope), so a caller reads every
-- page however many scopes fall due at once.
DROP FUNCTION IF EXISTS kypost_user_state.sys_due_snoozes(BIGINT, INTEGER);
CREATE OR REPLACE FUNCTION kypost_user_state.sys_due_snoozes(p_now BIGINT, p_after_org TEXT, p_after_scope TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT s.org_id, s.scope_id
    FROM kypost_user_state.snoozes AS s
    WHERE s.woken_at = 0 AND s.wake_at <= p_now AND (s.org_id, s.scope_id) > (p_after_org, p_after_scope)
    GROUP BY s.org_id, s.scope_id
    ORDER BY 1, 2
    LIMIT GREATEST(p_limit, 0)
$fn$;

-- #6: p_kind 'device' (native_devices.device_id) or 'subscriber' (scopes.subscriber_id).
CREATE OR REPLACE FUNCTION kypost_user_state.sys_lookup_routing_owner(p_kind TEXT, p_key TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT n.org_id, n.scope_id
    FROM kypost_user_state.native_devices AS n
    WHERE p_kind = 'device' AND n.device_id = p_key
    UNION ALL
    SELECT s.org_id, s.scope_id
    FROM kypost_user_state.scopes AS s
    WHERE p_kind = 'subscriber' AND p_key <> '' AND s.subscriber_id = p_key AND s.status = 'active'
$fn$;

-- mailbox_owned_by: does this subject own the mailbox now? The founder in the
-- mailbox's row owns it until a shared mailbox passes on, which one ledger row
-- records (handover:<mailbox ID>, a JSON array of issuer and subject).
CREATE OR REPLACE FUNCTION kypost_tenancy.mailbox_owned_by(p_mailbox TEXT, p_founder_issuer TEXT, p_founder TEXT, p_issuer TEXT, p_subject TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = pg_catalog
AS $fn$
    SELECT COALESCE((
        SELECT h.value::JSONB ->> 0 = p_issuer AND h.value::JSONB ->> 1 = p_subject
        FROM kypost_native_authority.meta AS h WHERE h.key = 'handover:' || p_mailbox),
        p_founder_issuer = p_issuer AND p_founder = p_subject)
$fn$;

-- #7: verifies a fresh purge order from the pinned purge authority and records
-- it atomically. Both signatures cover the same bytes: a first line that names
-- the purpose and version, then UTF-8 JSON with exactly these keys:
--   kypost-purge-order/2
--   {"kind":"org"|"member","org_id":O,"issuer":I,"subject":S,"database":D,
--    "cell":C,"list_sha256":H,"list_count":N,"nonce":R,"issued_at":T}
-- Ed25519 signs the bytes; SLH-DSA-SHA2-192s signs them in its pure form with
-- an empty context (FIPS 205 algorithm 22). I and S are '' for a whole org.
--
-- p_list is everything the order covers, one line for each entry, each ended
-- by a line feed: <kind> TAB <issuer> TAB <id>, kind mailbox, subject or user,
-- the issuer only for a subject. The lines ascend strictly in byte order, so
-- one set has one encoding and one hash. Every entry must be bound to O (and
-- S) by rows already here, and the list must be complete.
--
-- Returns the order's SHA-256, stored as org_purges.auth_order_hash.
DROP FUNCTION IF EXISTS kypost_tenancy.sys_authorize_purge(BYTEA, SMALLINT, BYTEA);
CREATE OR REPLACE FUNCTION kypost_tenancy.sys_authorize_purge(p_order BYTEA, p_list BYTEA, p_key_id SMALLINT, p_ed25519 BYTEA, p_slhdsa BYTEA)
RETURNS BYTEA
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    c_head   CONSTANT BYTEA := '\x6b79706f73742d70757267652d6f726465722f320a'; -- kypost-purge-order/2 LF
    v_ed     BYTEA;
    v_slh    BYTEA;
    v_cell   TEXT;
    v_order  JSONB;
    v_list   TEXT;
    v_hash   BYTEA := pg_catalog.sha256(p_order);
    v_now    TIMESTAMPTZ := pg_catalog.statement_timestamp();
    v_issued BIGINT;
    v_org    TEXT;
    v_subj   TEXT;
    v_iss    TEXT;
    v_bad    TEXT;
    v_n      BIGINT;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'purge order refused: authorize at READ COMMITTED' USING ERRCODE = '42501';
    END IF;
    IF p_order IS NULL OR p_list IS NULL OR p_key_id IS NULL OR p_ed25519 IS NULL OR p_slhdsa IS NULL
       OR pg_catalog.length(p_order) > 4096 OR pg_catalog.length(p_list) > 67108864
       OR pg_catalog.length(p_ed25519) <> 64 OR pg_catalog.length(p_slhdsa) <> 16224
       OR pg_catalog.substr(p_order, 1, pg_catalog.length(c_head)) <> c_head THEN
        RAISE EXCEPTION 'purge order refused: malformed' USING ERRCODE = '42501';
    END IF;
    SELECT k.public_key, k.slhdsa_public_key, k.cell INTO v_ed, v_slh, v_cell
    FROM kypost_rls.purge_verify_keys AS k
    WHERE k.key_id = p_key_id AND k.active
      AND (k.expires_at = 0 OR pg_catalog.to_timestamp(k.expires_at::DOUBLE PRECISION) > v_now);
    IF NOT FOUND
       OR kypost_rls.ed25519_verify(v_ed, p_order, p_ed25519) IS DISTINCT FROM TRUE
       OR kypost_rls.slhdsa_verify_internal(v_slh, '\x0000'::BYTEA || p_order, p_slhdsa) IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'purge order refused: signature' USING ERRCODE = '42501';
    END IF;
    BEGIN
        v_order := pg_catalog.convert_from(pg_catalog.substr(p_order, pg_catalog.length(c_head) + 1), 'UTF8')::JSONB;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'purge order refused: not JSON' USING ERRCODE = '42501';
    END;
    IF pg_catalog.jsonb_typeof(v_order) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'purge order refused: fields' USING ERRCODE = '42501';
    END IF;
    v_org := v_order ->> 'org_id';
    v_iss := v_order ->> 'issuer';
    v_subj := v_order ->> 'subject';
    IF (SELECT pg_catalog.array_agg(j.key || ' ' || pg_catalog.jsonb_typeof(j.value) ORDER BY j.key COLLATE "C")
        FROM pg_catalog.jsonb_each(v_order) AS j) IS DISTINCT FROM ARRAY[
            'cell string', 'database string', 'issued_at number', 'issuer string', 'kind string', 'list_count number',
            'list_sha256 string', 'nonce string', 'org_id string', 'subject string']
       OR v_order ->> 'cell' <> v_cell
       OR v_order ->> 'database' IS DISTINCT FROM (SELECT d.id FROM kypost_rls.database_id AS d)
       OR v_org = ''
       OR CASE v_order ->> 'kind' WHEN 'org' THEN v_iss <> '' OR v_subj <> ''
                                  WHEN 'member' THEN v_iss = '' OR v_subj = ''
                                  ELSE TRUE END
       OR v_order ->> 'nonce' !~ '^[A-Za-z0-9_-]{16,128}$'
       OR v_order ->> 'list_count' !~ '^[0-9]{1,9}$'
       OR v_order ->> 'issued_at' !~ '^[0-9]{1,12}$' THEN
        RAISE EXCEPTION 'purge order refused: fields' USING ERRCODE = '42501';
    END IF;
    v_issued := (v_order ->> 'issued_at')::BIGINT;
    IF pg_catalog.to_timestamp(v_issued::DOUBLE PRECISION) < v_now - INTERVAL '5 minutes'
       OR pg_catalog.to_timestamp(v_issued::DOUBLE PRECISION) > v_now + INTERVAL '60 seconds' THEN
        RAISE EXCEPTION 'purge order refused: stale' USING ERRCODE = '42501';
    END IF;
    IF v_order ->> 'list_sha256' <> pg_catalog.encode(pg_catalog.sha256(p_list), 'hex') THEN
        RAISE EXCEPTION 'purge order refused: another list' USING ERRCODE = '42501';
    END IF;
    BEGIN
        v_list := pg_catalog.convert_from(p_list, 'UTF8');
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'purge order refused: list' USING ERRCODE = '42501';
    END;
    IF v_list !~ E'\n$' OR EXISTS (
        SELECT 1 FROM (
            SELECT l.line, pg_catalog.lag(l.line) OVER (ORDER BY l.n) AS prior
            FROM pg_catalog.string_to_table(pg_catalog.left(v_list, -1), E'\n') WITH ORDINALITY AS l(line, n)) AS x
        WHERE x.line !~ E'^(mailbox|user)\t\t[^\\x01-\\x1f\\x7f]+$' AND x.line !~ E'^subject\t[^\\x01-\\x1f\\x7f]+\t[^\\x01-\\x1f\\x7f]+$'
           OR x.line COLLATE "C" <= x.prior COLLATE "C")
       OR pg_catalog.length(v_list) - pg_catalog.length(pg_catalog.replace(v_list, E'\n', '')) <> (v_order ->> 'list_count')::BIGINT THEN
        RAISE EXCEPTION 'purge order refused: list' USING ERRCODE = '42501';
    END IF;
    -- Serialize with parent inserts of this org (forbid_purged_admission):
    -- every check below runs after any racing insert has committed.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('kypost-purge-admission/' || v_org, 0));
    BEGIN
        INSERT INTO kypost_rls.purge_nonces (nonce, used_at)
        VALUES (v_order ->> 'nonce', pg_catalog.floor(pg_catalog.date_part('epoch', v_now))::BIGINT);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'purge order refused: replayed' USING ERRCODE = '42501';
    END;
    -- A new scope gets a new row. An unsigned row for the same scope, recorded
    -- when the erasure was asked for, is adopted: the hash is set once, its
    -- started_at and state are kept. Any other existing row is refused.
    INSERT INTO kypost_tenancy.org_purges AS p (org_id, subject, step, started_at, state, auth_order_hash)
    VALUES (v_org, v_subj, 0,
            pg_catalog.floor(pg_catalog.date_part('epoch', v_now))::BIGINT, 'admission_blocked', v_hash)
    ON CONFLICT (org_id, subject) DO UPDATE SET auth_order_hash = EXCLUDED.auth_order_hash
    WHERE p.auth_order_hash IS NULL AND p.state = 'admission_blocked';
    GET DIAGNOSTICS v_n = ROW_COUNT;
    IF v_n = 0 THEN
        RAISE EXCEPTION 'purge order refused: a purge for this scope is already recorded' USING ERRCODE = '42501';
    END IF;
    INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id)
    SELECT v_org, v_subj, pg_catalog.split_part(l.line, E'\t', 1), pg_catalog.split_part(l.line, E'\t', 2), pg_catalog.split_part(l.line, E'\t', 3)
    FROM pg_catalog.string_to_table(pg_catalog.left(v_list, -1), E'\n') AS l(line)
    ON CONFLICT DO NOTHING;
    -- From here on the recorded entries are the list. More of them than the
    -- order counts: the unsigned row named an entry that the order lacks, and
    -- nothing unsigned may gain authority.
    IF (SELECT count(*) FROM kypost_tenancy.org_purge_members AS m WHERE m.org_id = v_org AND m.subject = v_subj)
       <> (v_order ->> 'list_count')::BIGINT THEN
        RAISE EXCEPTION 'purge order refused: a purge for this scope is already recorded with other entries' USING ERRCODE = '42501';
    END IF;
    -- Defence in depth against a signer bug or a mixed-up list: every entry
    -- must be bound to the order's org (and subject) by rows already in this
    -- database.
    --  mailbox  one of this org; for a member, one the subject owns now: a
    --           shared mailbox that passed on is its new owner's
    --           (kypost_native_authority.meta, handover:<mailbox ID>).
    --  user     a user scope of this org; for a member, one whose account is
    --           positively that subject's. The account's issuer and subject
    --           are the only user -> subject relation: a user with no account
    --           row is bound to no subject and is refused.
    --  subject  recorded for this org; for a member, that subject, which must
    --           itself be in the list.
    SELECT m.kind INTO v_bad FROM kypost_tenancy.org_purge_members AS m
    WHERE m.org_id = v_org AND m.subject = v_subj AND NOT CASE m.kind
        WHEN 'mailbox' THEN EXISTS (
            SELECT 1 FROM kypost_mail.mailboxes AS b
            WHERE b.mailbox_id = m.id AND b.org_id = v_org
              AND (v_subj = '' OR kypost_tenancy.mailbox_owned_by(b.mailbox_id, b.issuer, b.subject, v_iss, v_subj)))
        WHEN 'user' THEN EXISTS (
            SELECT 1 FROM kypost_user_state.scopes AS s
            WHERE s.scope_id = m.id AND s.org_id = v_org AND s.scope_kind = 'user')
            AND (v_subj = '' OR EXISTS (
                SELECT 1 FROM kypost_volumes.accounts AS a
                WHERE a.id = m.id AND a.issuer = v_iss AND a.subject = v_subj))
        ELSE (v_subj = '' OR (m.issuer = v_iss AND m.id = v_subj)) AND EXISTS (
            SELECT 1 FROM kypost_tenancy.subject_orgs AS o
            WHERE o.issuer = m.issuer AND o.subject = m.id AND o.org_id = v_org)
        END
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'purge order refused: a % entry is not bound to the order''s org and subject', v_bad USING ERRCODE = '42501';
    END IF;
    -- And the list may omit nothing the scope owns.
    IF EXISTS (
        SELECT 1 FROM kypost_mail.mailboxes AS b
        WHERE b.org_id = v_org AND b.status <> 'purged'
          AND (v_subj = '' OR kypost_tenancy.mailbox_owned_by(b.mailbox_id, b.issuer, b.subject, v_iss, v_subj))
          AND NOT EXISTS (
              SELECT 1 FROM kypost_tenancy.org_purge_members AS m
              WHERE m.org_id = v_org AND m.subject = v_subj AND m.kind = 'mailbox' AND m.issuer = '' AND m.id = b.mailbox_id))
    OR EXISTS (
        SELECT 1 FROM kypost_user_state.scopes AS s
        WHERE s.org_id = v_org AND s.status <> 'purged'
          AND (v_subj = '' OR (s.scope_kind = 'user' AND EXISTS (
              SELECT 1 FROM kypost_volumes.accounts AS a
              WHERE a.id = s.scope_id AND a.issuer = v_iss AND a.subject = v_subj)))
          AND NOT EXISTS (
              SELECT 1 FROM kypost_tenancy.org_purge_members AS m
              WHERE m.org_id = v_org AND m.subject = v_subj AND m.kind = s.scope_kind AND m.issuer = '' AND m.id = s.scope_id))
    OR EXISTS (
        SELECT 1 FROM kypost_tenancy.subject_orgs AS o
        WHERE o.org_id = v_org AND (v_subj = '' OR (o.issuer = v_iss AND o.subject = v_subj))
          AND NOT EXISTS (
              SELECT 1 FROM kypost_tenancy.org_purge_members AS m
              WHERE m.org_id = v_org AND m.subject = v_subj AND m.kind = 'subject' AND m.issuer = o.issuer AND m.id = o.subject))
    OR (v_subj <> '' AND NOT EXISTS (
        SELECT 1 FROM kypost_tenancy.org_purge_members AS m
        WHERE m.org_id = v_org AND m.subject = v_subj AND m.kind = 'subject')) THEN
        RAISE EXCEPTION 'purge order refused: it omits rows the purged scope owns' USING ERRCODE = '42501';
    END IF;
    RETURN v_hash;
END
$fn$;

-- #8: erases one mailbox's kypost_mail rows under a signed, live purge.
-- S3 objects become body_tombstones (at = 0, due at once) before any row goes.
CREATE OR REPLACE FUNCTION kypost_mail.sys_purge_mailbox(p_org_id TEXT, p_mailbox_id TEXT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_rows BIGINT := 0;
    v_n    BIGINT;
BEGIN
    PERFORM 1
    FROM kypost_tenancy.org_purges AS p
    JOIN kypost_tenancy.org_purge_members AS m ON m.org_id = p.org_id AND m.subject = p.subject
    WHERE p.org_id = p_org_id AND p.state = 'admission_blocked' AND p.auth_order_hash IS NOT NULL
      AND m.kind = 'mailbox' AND m.id = p_mailbox_id -- exact kind: a primary mailbox shares its user's ID
    FOR SHARE OF p;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no authorized purge covers this mailbox' USING ERRCODE = '42501';
    END IF;
    UPDATE kypost_mail.mailboxes SET status = 'purged',
        purged_at = pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT
    WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id AND status <> 'purged';
    INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at)
    SELECT b.org_id, b.mailbox_id, b.object, 0
    FROM kypost_mail.bodies AS b
    WHERE b.org_id = p_org_id AND b.mailbox_id = p_mailbox_id
    ON CONFLICT DO NOTHING;
    DELETE FROM kypost_mail.outbox_feedback WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.outbox_deliveries WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.outbox_independent WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.outbox WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.message_junk_fences WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.message_junk_links WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.receipts WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.import_verdicts WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.imported WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.shared_reads WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.incoming_replacements WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.bodies WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.message_bodies WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.changes WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.messages WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.labels WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.folders WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.mailbox_dirty WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_mail.mailboxes WHERE org_id = p_org_id AND mailbox_id = p_mailbox_id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    RETURN v_rows;
END
$fn$;

-- #9: erases one scope's kypost_user_state rows under a signed, live purge.
CREATE OR REPLACE FUNCTION kypost_user_state.sys_purge_scope(p_org_id TEXT, p_scope_id TEXT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_rows BIGINT := 0;
    v_n    BIGINT;
    v_t    TEXT;
    v_kind TEXT;
BEGIN
    -- The member must name this scope by its own kind ('user' or 'mailbox'):
    -- a user scope shares its ID with the user's primary mailbox.
    SELECT s.scope_kind INTO v_kind FROM kypost_user_state.scopes AS s
    WHERE s.org_id = p_org_id AND s.scope_id = p_scope_id
    FOR UPDATE;
    PERFORM 1
    FROM kypost_tenancy.org_purges AS p
    JOIN kypost_tenancy.org_purge_members AS m ON m.org_id = p.org_id AND m.subject = p.subject
    WHERE p.org_id = p_org_id AND p.state = 'admission_blocked' AND p.auth_order_hash IS NOT NULL
      AND m.kind = COALESCE(v_kind, m.kind) AND m.id = p_scope_id
    FOR SHARE OF p;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no authorized purge covers this scope' USING ERRCODE = '42501';
    END IF;
    IF v_kind IS NULL THEN
        RETURN 0; -- already erased: every user_state child FKs to scopes, so nothing remains
    END IF;
    UPDATE kypost_user_state.scopes SET status = 'purged',
        purged_at = pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT
    WHERE org_id = p_org_id AND scope_id = p_scope_id AND status <> 'purged';
    FOREACH v_t IN ARRAY ARRAY['scope_meta', 'decisions', 'processed', 'notifications', 'native_devices',
        'pull_notifications', 'pending_notifications', 'deferrals', 'sorter_predictions', 'sorter_corrections', 'snoozes',
        'ooo_messages', 'ooo_senders', 'scopes'] LOOP
        EXECUTE pg_catalog.format('DELETE FROM kypost_user_state.%I WHERE org_id = $1 AND scope_id = $2', v_t)
            USING p_org_id, p_scope_id;
        GET DIAGNOSTICS v_n = ROW_COUNT;
        v_rows := v_rows + v_n;
    END LOOP;
    RETURN v_rows;
END
$fn$;

-- #24: blanks what still names who and what the given expunged messages of the
-- caller's mailbox (its verified mailbox capability) were, outside the mailbox
-- itself: the sorting decisions of its scope, and the queued phone
-- notifications of everybody in the organization who reads it. IDs, label,
-- status, time and a notification's place in its queue stay. A message is also
-- found by the ID it had before its incoming encryption; one that isn't
-- expunged is left alone.
CREATE OR REPLACE FUNCTION kypost_mail.sys_forget_messages(p_ids BIGINT[])
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_org  TEXT;
    v_mbx  TEXT;
    v_ids  TEXT[];
    v_refs TEXT[];
BEGIN
    SELECT c.org_id, c.mailbox_id INTO v_org, v_mbx FROM kypost_rls.verified_mailbox_cap() AS c;
    IF v_org IS NULL OR v_mbx IS NULL THEN
        RAISE EXCEPTION 'no verified mailbox capability' USING ERRCODE = '42501';
    END IF;
    SELECT pg_catalog.array_agg(x.id::TEXT), pg_catalog.array_agg('n1:' || b.ref_gen_token || ':' || x.id::TEXT) INTO v_ids, v_refs
    FROM (SELECT m.id FROM kypost_mail.messages AS m
          WHERE m.org_id = v_org AND m.mailbox_id = v_mbx AND m.id = ANY (p_ids) AND m.body_state = 0
          UNION
          SELECT r.source_id FROM kypost_mail.incoming_replacements AS r
          JOIN kypost_mail.messages AS m ON m.org_id = r.org_id AND m.mailbox_id = r.mailbox_id AND m.id = r.replacement_id
          WHERE r.org_id = v_org AND r.mailbox_id = v_mbx AND r.replacement_id = ANY (p_ids) AND m.body_state = 0) AS x
    CROSS JOIN kypost_mail.mailboxes AS b
    WHERE b.org_id = v_org AND b.mailbox_id = v_mbx;
    UPDATE kypost_user_state.decisions SET sender = '', sent_to = '', subject = '', detail = ''
        WHERE org_id = v_org AND scope_id = v_mbx AND message_id = ANY (v_ids)
          AND (sender <> '' OR sent_to <> '' OR subject <> '' OR detail <> '');
    UPDATE kypost_user_state.pull_notifications SET title = '', body = '', data = ''
        WHERE org_id = v_org AND message_ref = ANY (v_refs) AND message_ref <> '' AND data <> '';
END
$fn$;

-- #10: retires one mailbox's finished rows past BodyRetention (15 days), the
-- mailbox being the one the caller's verified mailbox capability names:
--  - outbox jobs whose every delivery is accepted or failed, with no Sent
--    copy still reserved and no accounting work left, created before then;
--  - messages expunged before then (body_state 0) that no remaining job's
--    Sent copy names and no object body still backs: the row goes with its
--    imported/verdict/replacement/junk/shared-read rows. Its receipt keeps
--    only the delivery key (gateway, delivery: opaque gateway IDs, never
--    content); envelope, content digest and message ID are cleared, since
--    receiving may present that delivery for as long as any bound mailbox's
--    obligation is open, and a late retry must be answered as delivered,
--    never stored. Its change events keep revision, ID and removed but lose
--    the folder name. What still names it elsewhere (written while it was being
--    deleted) is blanked, as its delete does (#24);
--  - phone notifications queued for this scope before then, whatever the queue's
--    length. The queue's counter stays, so a phone's place in it stays right.
-- At most p_limit of each per call; the usage and mailbox_dirty triggers
-- fire as for any delete. No row locks: neither state can be left once
-- reached, and a Sent copy named concurrently fails the delete on its FK
-- (the next call retries).
CREATE OR REPLACE FUNCTION kypost_mail.sys_retire_mailbox_rows(p_limit INTEGER)
RETURNS TABLE (messages BIGINT, jobs BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_org    TEXT;
    v_mbx    TEXT;
    v_cutoff BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT - 1296000;
    v_jobs   TEXT[];
    v_ids    BIGINT[];
BEGIN
    SELECT c.org_id, c.mailbox_id INTO v_org, v_mbx FROM kypost_rls.verified_mailbox_cap() AS c;
    IF v_org IS NULL OR v_mbx IS NULL THEN
        RAISE EXCEPTION 'no verified mailbox capability' USING ERRCODE = '42501';
    END IF;
    SELECT COALESCE(pg_catalog.array_agg(d.id), '{}') INTO v_jobs FROM (
        SELECT o.id FROM kypost_mail.outbox AS o
        WHERE o.org_id = v_org AND o.mailbox_id = v_mbx AND o.created_at < v_cutoff AND o.sent_reserved = 0
          AND NOT EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS d
                          WHERE d.org_id = o.org_id AND d.mailbox_id = o.mailbox_id AND d.job = o.id
                            AND d.state NOT IN ('accepted', 'failed'))
          AND NOT EXISTS (SELECT 1 FROM kypost_mail.outbox_feedback AS f
                          WHERE f.org_id = o.org_id AND f.mailbox_id = o.mailbox_id AND f.job = o.id)
        ORDER BY o.created_at, o.id
        LIMIT GREATEST(p_limit, 0)
    ) AS d;
    DELETE FROM kypost_mail.outbox_independent WHERE org_id = v_org AND mailbox_id = v_mbx AND job = ANY (v_jobs);
    DELETE FROM kypost_mail.outbox_deliveries WHERE org_id = v_org AND mailbox_id = v_mbx AND job = ANY (v_jobs);
    DELETE FROM kypost_mail.outbox WHERE org_id = v_org AND mailbox_id = v_mbx AND id = ANY (v_jobs);

    SELECT COALESCE(pg_catalog.array_agg(d.id), '{}') INTO v_ids FROM (
        SELECT m.id FROM kypost_mail.messages AS m
        WHERE m.org_id = v_org AND m.mailbox_id = v_mbx AND m.body_state = 0 AND m.expunged_at < v_cutoff
          AND NOT EXISTS (SELECT 1 FROM kypost_mail.outbox AS o
                          WHERE o.org_id = m.org_id AND o.mailbox_id = m.mailbox_id AND o.sent_id = m.id)
          AND NOT EXISTS (SELECT 1 FROM kypost_mail.bodies AS b
                          WHERE b.org_id = m.org_id AND b.mailbox_id = m.mailbox_id AND b.message_id = m.id)
        ORDER BY m.expunged_at, m.id
        LIMIT GREATEST(p_limit, 0)
    ) AS d;
    PERFORM kypost_mail.sys_forget_messages(v_ids);
    DELETE FROM kypost_mail.shared_reads WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    DELETE FROM kypost_mail.imported WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    DELETE FROM kypost_mail.import_verdicts WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    DELETE FROM kypost_mail.incoming_replacements WHERE org_id = v_org AND mailbox_id = v_mbx
        AND (source_id = ANY (v_ids) OR replacement_id = ANY (v_ids));
    DELETE FROM kypost_mail.message_junk_links WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    DELETE FROM kypost_mail.message_junk_fences WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    DELETE FROM kypost_mail.message_bodies WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    UPDATE kypost_mail.receipts SET envelope = '', digest = '', message_id = 0
        WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    UPDATE kypost_mail.changes SET folder = '' WHERE org_id = v_org AND mailbox_id = v_mbx AND message_id = ANY (v_ids);
    DELETE FROM kypost_mail.messages WHERE org_id = v_org AND mailbox_id = v_mbx AND id = ANY (v_ids);
    DELETE FROM kypost_user_state.pull_notifications WHERE org_id = v_org AND scope_id = v_mbx
        AND created_at < pg_catalog.to_char(pg_catalog.to_timestamp(v_cutoff::DOUBLE PRECISION) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
    RETURN QUERY SELECT pg_catalog.cardinality(v_ids)::BIGINT, pg_catalog.cardinality(v_jobs)::BIGINT;
END
$fn$;

-- #11 and #12 (PR 3): the two-stage 30-day decisions retention of spec §2.3,
-- one tenant-wide sweep per cell. Weekly partitions are named
-- decisions_w<N> and hold at_unix in [N * 604800, (N + 1) * 604800).
--
-- #11 drops every weekly partition wholly older than 30 days and creates the
-- weeks from the one holding the cutoff to four ahead. It is the one function
-- owned by kypost_owner, since only the table's owner may run partition DDL;
-- it reads no tenant row (the default-partition check is EXISTS only). A week
-- whose rows already sit in decisions_default (the sweep did not run for four
-- weeks) is not created: those rows stay there under #12's sweep.
-- ponytail: CREATE ... PARTITION OF and DROP take the parent's ACCESS
-- EXCLUSIVE lock for milliseconds once a week; lock_timeout makes a busy
-- moment fail the call instead of queueing writers, and the next run retries.
CREATE OR REPLACE FUNCTION kypost_user_state.sys_rotate_decision_partitions()
RETURNS TABLE (created INTEGER, dropped INTEGER)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
SET lock_timeout = '1s'
AS $fn$
DECLARE
    c_week  CONSTANT BIGINT := 604800;
    v_now   BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT;
    v_first BIGINT := (v_now - 2592000) / c_week;
    v_w     BIGINT;
    v_name  TEXT;
    r       record;
BEGIN
    created := 0;
    dropped := 0;
    -- A new partition locks scopes for its foreign key after decisions; a writer locks scopes
    -- first. So take it first here too, or each waits for the other.
    IF EXISTS (SELECT 1 FROM pg_catalog.generate_series(v_first, v_now / c_week + 4) AS w
               WHERE pg_catalog.to_regclass('kypost_user_state.decisions_w' || w) IS NULL) THEN
        LOCK TABLE kypost_user_state.scopes IN SHARE ROW EXCLUSIVE MODE;
    END IF;
    FOR r IN
        SELECT c.relname, pg_catalog.substring(c.relname, '^decisions_w([0-9]{1,12})$')::BIGINT AS w
        FROM pg_catalog.pg_inherits AS i
        JOIN pg_catalog.pg_class AS c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'kypost_user_state.decisions'::pg_catalog.regclass
          AND c.relname ~ '^decisions_w[0-9]{1,12}$'
    LOOP
        IF r.w < v_first THEN
            EXECUTE pg_catalog.format('DROP TABLE kypost_user_state.%I', r.relname);
            dropped := dropped + 1;
        END IF;
    END LOOP;
    FOR v_w IN v_first .. v_now / c_week + 4 LOOP
        v_name := 'decisions_w' || v_w;
        CONTINUE WHEN pg_catalog.to_regclass('kypost_user_state.' || v_name) IS NOT NULL
            OR EXISTS (SELECT 1 FROM kypost_user_state.decisions_default AS d
                       WHERE d.at_unix >= v_w * c_week AND d.at_unix < (v_w + 1) * c_week);
        EXECUTE pg_catalog.format('CREATE TABLE kypost_user_state.%I PARTITION OF kypost_user_state.decisions FOR VALUES FROM (%s) TO (%s)',
            v_name, v_w * c_week, (v_w + 1) * c_week);
        created := created + 1;
    END LOOP;
    RETURN NEXT;
END
$fn$;

-- #12 deletes at most p_limit decisions older than 30 days, tenant-wide:
-- first rows whose own at_unix is past the cutoff (in practice the one
-- weekly partition straddling it, #11 having dropped the older ones, plus
-- any dated rows in decisions_default), then decisions_default rows with no
-- usable timestamp (at_unix <= 0) inserted before it. p_now only moves the
-- cutoff earlier: a caller cannot expire a row before its 30 days.
CREATE OR REPLACE FUNCTION kypost_user_state.sys_expire_decisions(p_now BIGINT, p_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_cutoff BIGINT := LEAST(p_now,
        pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT) - 2592000;
    v_n BIGINT;
    v_m BIGINT;
BEGIN
    DELETE FROM kypost_user_state.decisions AS d
    WHERE (d.org_id, d.scope_id, d.at_unix, d.id) IN (
        SELECT x.org_id, x.scope_id, x.at_unix, x.id FROM kypost_user_state.decisions AS x
        WHERE x.at_unix > 0 AND x.at_unix < v_cutoff
        LIMIT GREATEST(p_limit, 0));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    DELETE FROM kypost_user_state.decisions_default AS d
    WHERE (d.org_id, d.scope_id, d.at_unix, d.id) IN (
        SELECT x.org_id, x.scope_id, x.at_unix, x.id FROM kypost_user_state.decisions_default AS x
        WHERE x.at_unix <= 0 AND x.inserted_at < v_cutoff
        LIMIT GREATEST(p_limit - v_n, 0));
    GET DIAGNOSTICS v_m = ROW_COUNT;
    RETURN v_n + v_m;
END
$fn$;
