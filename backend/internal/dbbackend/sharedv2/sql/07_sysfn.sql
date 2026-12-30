-- Spec §4.1 Layer 2.3: the audited SECURITY DEFINER system and purge
-- functions, the spec's nine, #7's list, #10 (PR 2b retention) and #11/#12 (PR 3
-- decisions retention). Each is owned by kypost_sysfn (#11 by kypost_owner),
-- pins search_path = pg_catalog, schema-qualifies every relation and
-- function, and returns no body, subject, sender, header or PII. #1-#6 and
-- #10-#12 are executable by kypost; #7-#9 only by kypost_purge.

-- Purge evidence columns (§4.2): the four-state lifecycle and the hash of the
-- signed order that authorized the row. Legacy rows carry no hash, so no
-- sys_purge_* call accepts them until sys_authorize_purge adopts the row:
-- a fully checked signed order for the same (org_id, subject) sets the hash
-- once, only if every legacy member snapshot row is also in the order's list.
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

-- What a signed purge covers is fixed with the order: kypost_system writes an
-- unsigned request, and may add nothing to it afterwards. The entries stay for
-- good, so forbid_purged_admission keeps every erased ID out.
CREATE OR REPLACE FUNCTION kypost_tenancy.forbid_signed_purge_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_row  RECORD := COALESCE(NEW, OLD);
    v_hash BYTEA;
BEGIN
    -- Locked before it is judged: a racing sys_authorize_purge has either
    -- committed its hash here or counts this change. An entry whose purge isn't
    -- there, or isn't committed yet, can't be judged.
    SELECT p.auth_order_hash INTO v_hash FROM kypost_tenancy.org_purges AS p
    WHERE p.org_id = v_row.org_id AND p.subject = v_row.subject
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'an entry needs its purge' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' OR v_hash IS NOT NULL THEN
        RAISE EXCEPTION 'the entries of a signed purge are fixed' USING ERRCODE = '42501';
    END IF;
    RETURN v_row;
END
$fn$;
CREATE OR REPLACE TRIGGER forbid_signed_purge_change
    BEFORE INSERT OR UPDATE OR DELETE ON kypost_tenancy.org_purge_members
    FOR EACH ROW EXECUTE FUNCTION kypost_tenancy.forbid_signed_purge_change();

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

-- Whether any record says that one of these accounts, scopes or mailboxes is another org's:
-- its person's org, which is fixed, or the org written on the row itself. No record is no
-- conflict. An erasure asks it before it lists, scrubs the ledger or removes an account, for
-- user_orgs can be replaced and must not carry one org's account into another's erasure.
CREATE OR REPLACE FUNCTION kypost_tenancy.sys_other_orgs(p_org_id TEXT, p_ids TEXT[])
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT EXISTS (SELECT 1 FROM kypost_tenancy.user_orgs AS u WHERE u.user_id = ANY (p_ids) AND u.org_id <> p_org_id)
        OR EXISTS (SELECT 1 FROM kypost_volumes.accounts AS a
                   JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = a.issuer AND o.subject = a.subject
                   WHERE a.id = ANY (p_ids) AND o.org_id <> p_org_id)
        OR EXISTS (SELECT 1 FROM kypost_native_authority.mailboxes AS l
                   JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = l.issuer AND o.subject = l.subject
                   WHERE l.id = ANY (p_ids) AND o.org_id <> p_org_id)
        OR EXISTS (SELECT 1 FROM kypost_user_state.scopes AS s WHERE s.scope_id = ANY (p_ids) AND s.org_id <> p_org_id)
        OR EXISTS (SELECT 1 FROM kypost_mail.mailboxes AS b WHERE b.mailbox_id = ANY (p_ids) AND b.org_id <> p_org_id)
$fn$;

-- #7: everything an erasure of this org (issuer and subject '') or of this member covers,
-- one line for each entry, each ended by a line feed: <kind> TAB <issuer> TAB <id>, kind
-- mailbox, subject or user, the issuer only for a subject. The lines ascend in byte order,
-- so one set has one encoding and one hash. KyPost sends the list to the purge authority;
-- sys_authorize_purge builds it again and compares, so an order can name nothing foreign
-- and leave nothing out. It refuses to list what any record gives to another org.
CREATE OR REPLACE FUNCTION kypost_tenancy.sys_purge_list(p_org_id TEXT, p_issuer TEXT, p_subject TEXT)
RETURNS BYTEA
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_list TEXT;
    v_bad  BOOLEAN;
    v_ids  TEXT[];
BEGIN
    IF COALESCE(p_org_id, '') = '' OR p_issuer IS NULL OR p_subject IS NULL OR (p_issuer = '') <> (p_subject = '') THEN
        RAISE EXCEPTION 'purge list: name an org, or an org, issuer and subject' USING ERRCODE = '22023';
    END IF;
    SELECT COALESCE(pg_catalog.string_agg(x.line || E'\n', '' ORDER BY x.line COLLATE "C"), ''),
           COALESCE(pg_catalog.bool_or(x.issuer || x.id ~ E'[\\x01-\\x1f\\x7f]' OR x.id = ''), false),
           pg_catalog.array_agg(x.id) FILTER (WHERE x.kind <> 'subject')
    INTO v_list, v_bad, v_ids
    FROM (
        SELECT e.kind, e.issuer, e.id, e.kind || E'\t' || e.issuer || E'\t' || e.id AS line
        FROM (
            -- A member's erasure takes the mailboxes that member founded, except one that ever
            -- passed on, which one ledger row records (handover:<mailbox ID>) and nothing takes
            -- back. Such a mailbox goes with its org only: the ledger's writers could name
            -- anybody in that row, but nobody can write a founder anew. Only a shared mailbox
            -- passes on. The ledger's founder counts before the mail tables'.
            SELECT 'mailbox' AS kind, '' AS issuer, b.mailbox_id AS id
            FROM kypost_mail.mailboxes AS b
            LEFT JOIN kypost_native_authority.mailboxes AS l ON l.id = b.mailbox_id
            LEFT JOIN kypost_native_authority.meta AS h ON l.kind = 'extra' AND h.key = 'handover:' || b.mailbox_id
            WHERE b.org_id = p_org_id AND b.status <> 'purged' AND (p_subject = ''
                OR h.key IS NULL AND COALESCE(l.issuer, b.issuer) = p_issuer AND COALESCE(l.subject, b.subject) = p_subject)
            UNION
            -- One that the ledger has and that no mail was ever stored for: its founder's org is its own.
            SELECT 'mailbox', '', l.id
            FROM kypost_native_authority.mailboxes AS l
            JOIN kypost_tenancy.subject_orgs AS f ON f.issuer = l.issuer AND f.subject = l.subject
            LEFT JOIN kypost_native_authority.meta AS h ON l.kind = 'extra' AND h.key = 'handover:' || l.id
            WHERE f.org_id = p_org_id AND (p_subject = ''
                OR h.key IS NULL AND l.issuer = p_issuer AND l.subject = p_subject)
              AND NOT EXISTS (SELECT 1 FROM kypost_mail.mailboxes AS b WHERE b.mailbox_id = l.id AND b.org_id <> p_org_id)
            UNION
            -- A user scope belongs to its account's member. Provisioning makes the primary
            -- mailbox, which has the same ID, and the scope before the account: until then
            -- the mailbox's founder says whose it is. A scope with neither goes with its org.
            SELECT s.scope_kind, '', s.scope_id
            FROM kypost_user_state.scopes AS s
            WHERE s.org_id = p_org_id AND s.status <> 'purged' AND (p_subject = ''
                OR s.scope_kind = 'user' AND EXISTS (
                    SELECT 1 FROM kypost_volumes.accounts AS a
                    WHERE a.id = s.scope_id AND a.issuer = p_issuer AND a.subject = p_subject
                    UNION ALL
                    SELECT 1 FROM kypost_mail.mailboxes AS b
                    WHERE b.org_id = s.org_id AND b.mailbox_id = s.scope_id AND b.issuer = p_issuer AND b.subject = p_subject))
            UNION
            -- An account without a scope: its owner never signed in, or a start was cut short
            -- between the account, its org and its scope.
            SELECT 'user', '', a.id
            FROM kypost_volumes.accounts AS a
            LEFT JOIN kypost_tenancy.user_orgs AS u ON u.user_id = a.id
            LEFT JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = a.issuer AND o.subject = a.subject
            WHERE COALESCE(u.org_id, o.org_id) = p_org_id AND (p_subject = '' OR a.issuer = p_issuer AND a.subject = p_subject)
            UNION
            SELECT 'user', '', u.user_id
            FROM kypost_tenancy.user_orgs AS u
            WHERE u.org_id = p_org_id AND p_subject = ''
            UNION
            SELECT 'subject', o.issuer, o.subject
            FROM kypost_tenancy.subject_orgs AS o
            WHERE o.org_id = p_org_id AND (p_subject = '' OR o.issuer = p_issuer AND o.subject = p_subject)) AS e) AS x;
    IF v_bad THEN
        RAISE EXCEPTION 'purge list: an ID is empty or has a control character' USING ERRCODE = '22023';
    END IF;
    IF p_subject <> '' AND v_list !~ E'(^|\\n)subject\t' THEN
        RAISE EXCEPTION 'purge list: this org has no such member' USING ERRCODE = '02000';
    END IF;
    IF kypost_tenancy.sys_other_orgs(p_org_id, v_ids) THEN
        RAISE EXCEPTION 'purge list: an account or mailbox is recorded for another org too' USING ERRCODE = '42501';
    END IF;
    RETURN pg_catalog.convert_to(v_list, 'UTF8');
END
$fn$;

-- #7: verifies a fresh purge order from the pinned purge authority and records
-- it atomically. Both signatures cover the same bytes: a first line that names
-- the purpose and version, then UTF-8 JSON with exactly these keys:
--   kypost-purge-order/2
--   {"kind":"org"|"member","org_id":O,"issuer":I,"subject":S,"database":D,
--    "cell":C,"list_sha256":H,"list_count":N,"nonce":R,"issued_at":T}
-- Ed25519 signs the bytes; SLH-DSA-SHA2-192s signs them in its pure form with
-- an empty context (FIPS 205 algorithm 22). I and S are '' for a whole org.
-- H and N are of sys_purge_list as it is now.
--
-- Returns the order's SHA-256, stored as org_purges.auth_order_hash.
DROP FUNCTION IF EXISTS kypost_tenancy.sys_authorize_purge(BYTEA, SMALLINT, BYTEA);
CREATE OR REPLACE FUNCTION kypost_tenancy.sys_authorize_purge(p_order BYTEA, p_key_id SMALLINT, p_ed25519 BYTEA, p_slhdsa BYTEA)
RETURNS BYTEA
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    c_head   CONSTANT BYTEA := '\x6b79706f73742d70757267652d6f726465722f320a'; -- kypost-purge-order/2 LF
    v_ed     BYTEA;
    v_slh    BYTEA;
    v_cell   TEXT;
    v_text   TEXT;
    v_order  JSONB;
    v_list   TEXT;
    v_hash   BYTEA := pg_catalog.sha256(p_order);
    v_now    TIMESTAMPTZ := pg_catalog.statement_timestamp();
    v_issued BIGINT;
    v_org    TEXT;
    v_subj   TEXT;
    v_iss    TEXT;
    v_n      BIGINT;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'purge order refused: authorize at READ COMMITTED' USING ERRCODE = '42501';
    END IF;
    IF p_order IS NULL OR p_key_id IS NULL OR p_ed25519 IS NULL OR p_slhdsa IS NULL
       OR pg_catalog.length(p_order) > 4096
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
        v_text := pg_catalog.convert_from(pg_catalog.substr(p_order, pg_catalog.length(c_head) + 1), 'UTF8');
        v_order := v_text::JSONB;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'purge order refused: not JSON' USING ERRCODE = '42501';
    END;
    IF pg_catalog.jsonb_typeof(v_order) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'purge order refused: fields' USING ERRCODE = '42501';
    END IF;
    v_org := v_order ->> 'org_id';
    v_iss := v_order ->> 'issuer';
    v_subj := v_order ->> 'subject';
    -- As JSON, not JSONB: a key given twice is seen twice here.
    IF (SELECT pg_catalog.array_agg(j.key || ' ' || pg_catalog.json_typeof(j.value) ORDER BY j.key COLLATE "C")
        FROM pg_catalog.json_each(v_text::JSON) AS j) IS DISTINCT FROM ARRAY[
            'cell string', 'database string', 'issued_at number', 'issuer string', 'kind string', 'list_count number',
            'list_sha256 string', 'nonce string', 'org_id string', 'subject string']
       OR v_order ->> 'cell' <> v_cell
       OR NOT EXISTS (SELECT 1 FROM kypost_rls.database_id AS d WHERE d.id = v_order ->> 'database' AND d.cell = v_order ->> 'cell')
       OR v_org = ''
       OR (CASE v_order ->> 'kind' WHEN 'org' THEN v_iss <> '' OR v_subj <> ''
                                   WHEN 'member' THEN v_iss = '' OR v_subj = ''
                                   ELSE TRUE END)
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
    BEGIN
        INSERT INTO kypost_rls.purge_nonces (nonce, used_at)
        VALUES (v_order ->> 'nonce', pg_catalog.floor(pg_catalog.date_part('epoch', v_now))::BIGINT);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'purge order refused: replayed' USING ERRCODE = '42501';
    END;
    -- Serialize with parent inserts of this org (forbid_purged_admission):
    -- the list below is read after any racing insert has committed.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('kypost-purge-admission/' || v_org, 0));
    v_list := pg_catalog.convert_from(kypost_tenancy.sys_purge_list(v_org, v_iss, v_subj), 'UTF8');
    v_n := pg_catalog.length(v_list) - pg_catalog.length(pg_catalog.replace(v_list, E'\n', ''));
    IF v_order ->> 'list_sha256' <> pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(v_list, 'UTF8')), 'hex')
       OR (v_order ->> 'list_count')::BIGINT <> v_n THEN
        RAISE EXCEPTION 'purge order refused: another list' USING ERRCODE = '42501';
    END IF;
    -- A new scope gets a new row. An unsigned row for the same scope, recorded
    -- when the erasure was asked for, is adopted: the hash is set once, its
    -- started_at and state are kept. Any other existing row is refused.
    INSERT INTO kypost_tenancy.org_purges AS p (org_id, subject, step, started_at, state, auth_order_hash)
    VALUES (v_org, v_subj, 0,
            pg_catalog.floor(pg_catalog.date_part('epoch', v_now))::BIGINT, 'admission_blocked', NULL)
    ON CONFLICT (org_id, subject) DO UPDATE SET state = p.state -- for its row lock
    WHERE p.auth_order_hash IS NULL AND p.state = 'admission_blocked';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'purge order refused: a purge for this scope is already recorded' USING ERRCODE = '42501';
    END IF;
    INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id)
    SELECT v_org, v_subj, pg_catalog.split_part(l.line, E'\t', 1), pg_catalog.split_part(l.line, E'\t', 2), pg_catalog.split_part(l.line, E'\t', 3)
    FROM pg_catalog.string_to_table(v_list, E'\n') AS l(line) WHERE l.line <> ''
    ON CONFLICT DO NOTHING;
    -- More entries than the list has: the unsigned row named one that the
    -- order lacks, and nothing unsigned may gain authority.
    IF (SELECT count(*) FROM kypost_tenancy.org_purge_members AS m WHERE m.org_id = v_org AND m.subject = v_subj) <> v_n THEN
        RAISE EXCEPTION 'purge order refused: a purge for this scope is already recorded with other entries' USING ERRCODE = '42501';
    END IF;
    -- Last: from here on forbid_signed_purge_change lets no entry in or out.
    UPDATE kypost_tenancy.org_purges SET auth_order_hash = v_hash WHERE org_id = v_org AND subject = v_subj;
    RETURN v_hash;
END
$fn$;

-- That a shared mailbox passed on keeps it out of every member's erasure, so the first
-- hand-over is refused once a signed one has the mailbox, and none is ever taken back: later
-- ones only change the row. An org's erasure takes its mailboxes whoever has them. As with
-- forbid_purged_admission, the lock orders this against sys_authorize_purge.
CREATE OR REPLACE FUNCTION kypost_native_authority.forbid_signed_handover()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_mailbox TEXT;
    v_org     TEXT;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' AND NEW.key <> OLD.key THEN
        RAISE EXCEPTION 'a hand-over is never taken back' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        RETURN NEW;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'hand-overs are recorded only at READ COMMITTED' USING ERRCODE = '42501';
    END IF;
    v_mailbox := pg_catalog.substr(NEW.key, 10); -- after 'handover:'
    FOR v_org IN
        SELECT f.org_id FROM kypost_native_authority.mailboxes AS l
        JOIN kypost_tenancy.subject_orgs AS f ON f.issuer = l.issuer AND f.subject = l.subject
        WHERE l.id = v_mailbox
        UNION
        SELECT b.org_id FROM kypost_mail.mailboxes AS b WHERE b.mailbox_id = v_mailbox
        ORDER BY 1
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock_shared(
            pg_catalog.hashtextextended('kypost-purge-admission/' || v_org, 0));
    END LOOP;
    IF EXISTS (
        SELECT 1 FROM kypost_tenancy.org_purge_members AS m
        JOIN kypost_tenancy.org_purges AS p ON p.org_id = m.org_id AND p.subject = m.subject
        WHERE m.kind = 'mailbox' AND m.id = v_mailbox AND m.subject <> '' AND p.auth_order_hash IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'this mailbox is part of a signed erasure and changes no hands' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$fn$;
CREATE OR REPLACE TRIGGER forbid_signed_handover_insert BEFORE INSERT ON kypost_native_authority.meta
    FOR EACH ROW WHEN (NEW.key LIKE 'handover:%')
    EXECUTE FUNCTION kypost_native_authority.forbid_signed_handover();
CREATE OR REPLACE TRIGGER forbid_signed_handover_update BEFORE UPDATE ON kypost_native_authority.meta
    FOR EACH ROW WHEN (OLD.key LIKE 'handover:%' OR NEW.key LIKE 'handover:%')
    EXECUTE FUNCTION kypost_native_authority.forbid_signed_handover();
CREATE OR REPLACE TRIGGER forbid_signed_handover_delete BEFORE DELETE ON kypost_native_authority.meta
    FOR EACH ROW WHEN (OLD.key LIKE 'handover:%' AND current_user <> 'kypost_sysfn')
    EXECUTE FUNCTION kypost_native_authority.forbid_signed_handover();

-- #8: erases one mailbox's kypost_mail rows under a signed, live purge. Under a member's, only
-- while the ledger has that member as its founder and no hand-over; once the ledger is scrubbed
-- there is no row to ask.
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
    IF NOT EXISTS (
        SELECT 1 FROM kypost_tenancy.org_purges AS p
        JOIN kypost_tenancy.org_purge_members AS m ON m.org_id = p.org_id AND m.subject = p.subject
        LEFT JOIN kypost_native_authority.mailboxes AS l ON l.id = m.id
        LEFT JOIN kypost_native_authority.meta AS h ON l.kind = 'extra' AND h.key = 'handover:' || l.id
        WHERE p.org_id = p_org_id AND p.state = 'admission_blocked' AND p.auth_order_hash IS NOT NULL
          AND m.kind = 'mailbox' AND m.id = p_mailbox_id
          AND (p.subject = '' OR l.id IS NULL OR h.key IS NULL AND EXISTS (
              SELECT 1 FROM kypost_tenancy.org_purge_members AS s
              WHERE s.org_id = p.org_id AND s.subject = p.subject AND s.kind = 'subject'
                AND s.issuer = l.issuer AND s.id = l.subject))
    ) THEN
        RAISE EXCEPTION 'this mailbox is not that member''s' USING ERRCODE = '42501';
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
        'ooo_messages', 'ooo_senders', 'address_keys', 'masked_addresses', 'scopes'] LOOP
        EXECUTE pg_catalog.format('DELETE FROM kypost_user_state.%I WHERE org_id = $1 AND scope_id = $2', v_t)
            USING p_org_id, p_scope_id;
        GET DIAGNOSTICS v_n = ROW_COUNT;
        v_rows := v_rows + v_n;
    END LOOP;
    RETURN v_rows;
END
$fn$;

-- #9a: erases what the ledger has on a signed purge's mailboxes and people: the
-- addresses, their history and routes, extra mailboxes and hand-overs. Every address
-- needs its tombstone first, or it would be free for somebody else: the caller gives
-- the padded tombstone key (RFC 2104), and nothing is erased while the HMAC of one
-- address is not in address_tombstones. Nor is anything while a mailbox was founded by
-- another org's subject, or any record gives an entry to another org, whatever the
-- entries say. An address that has passed to another mailbox stays that mailbox's,
-- and only the history here goes. A primary
-- mailbox stays as a disabled marker, and a person's rows as the revision fence,
-- without personal data.
CREATE OR REPLACE FUNCTION kypost_native_authority.sys_purge_ledger(p_org_id TEXT, p_subject TEXT, p_ipad BYTEA, p_opad BYTEA)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_mailboxes TEXT[];
    v_addresses TEXT[];
    v_rows      BIGINT := 0;
    v_n         BIGINT;
BEGIN
    PERFORM 1 FROM kypost_tenancy.org_purges AS p
    WHERE p.org_id = p_org_id AND p.subject = p_subject AND p.auth_order_hash IS NOT NULL
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no authorized purge for this scope' USING ERRCODE = '42501';
    END IF;
    SELECT pg_catalog.array_agg(m.id) INTO v_mailboxes FROM kypost_tenancy.org_purge_members AS m
    WHERE m.org_id = p_org_id AND m.subject = p_subject AND m.kind = 'mailbox';
    IF EXISTS (SELECT 1 FROM kypost_native_authority.mailboxes AS l
               LEFT JOIN kypost_tenancy.subject_orgs AS f ON f.issuer = l.issuer AND f.subject = l.subject
               WHERE l.id = ANY (v_mailboxes) AND f.org_id IS DISTINCT FROM p_org_id)
       OR kypost_tenancy.sys_other_orgs(p_org_id, (
               SELECT pg_catalog.array_agg(m.id) FROM kypost_tenancy.org_purge_members AS m
               WHERE m.org_id = p_org_id AND m.subject = p_subject AND m.kind <> 'subject')) THEN
        RAISE EXCEPTION 'a mailbox of this purge is not this org''s' USING ERRCODE = '42501';
    END IF;
    SELECT COALESCE(pg_catalog.array_agg(a.address), '{}') INTO v_addresses
    FROM kypost_native_authority.addresses AS a WHERE a.mailbox = ANY (v_mailboxes);
    IF pg_catalog.length(p_ipad) IS DISTINCT FROM 64 OR pg_catalog.length(p_opad) IS DISTINCT FROM 64 OR EXISTS (
        SELECT 1 FROM pg_catalog.unnest(v_addresses) AS a(address)
        WHERE NOT EXISTS (SELECT 1 FROM kypost_tenancy.address_tombstones AS t
            WHERE t.hmac = pg_catalog.encode(pg_catalog.sha256(p_opad || pg_catalog.sha256(p_ipad || pg_catalog.convert_to(a.address, 'UTF8'))), 'hex'))) THEN
        RAISE EXCEPTION 'an address of this purge has no tombstone' USING ERRCODE = '55000';
    END IF;
    DELETE FROM kypost_native_authority.address_history WHERE address = ANY (v_addresses) OR mailbox = ANY (v_mailboxes);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_native_authority.addresses WHERE address = ANY (v_addresses);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_native_authority.routes_pending WHERE address = ANY (v_addresses);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    DELETE FROM kypost_native_authority.mailboxes WHERE id = ANY (v_mailboxes) AND kind = 'extra';
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    UPDATE kypost_native_authority.mailboxes SET state = 'disabled' WHERE id = ANY (v_mailboxes) AND state <> 'disabled';
    DELETE FROM kypost_native_authority.meta WHERE key IN (SELECT x.prefix || u.id
        FROM pg_catalog.unnest(v_mailboxes) AS u(id), (VALUES ('handover:'), ('kept:'), ('passed:')) AS x(prefix));
    UPDATE kypost_native_authority.accounts AS a SET desired_active = 0
    FROM kypost_tenancy.org_purge_members AS m
    WHERE m.org_id = p_org_id AND m.subject = p_subject AND m.kind = 'subject' AND a.issuer = m.issuer AND a.subject = m.id;
    UPDATE kypost_native_authority.directory AS d SET resource = NULL, active = 0
    FROM kypost_tenancy.org_purge_members AS m
    WHERE m.org_id = p_org_id AND m.subject = p_subject AND m.kind = 'subject' AND d.issuer = m.issuer AND d.subject = m.id;
    DELETE FROM kypost_native_authority.directory_primary_emails AS e
    USING kypost_tenancy.org_purge_members AS m
    WHERE m.org_id = p_org_id AND m.subject = p_subject AND m.kind = 'subject' AND e.issuer = m.issuer AND e.subject = m.id;
    GET DIAGNOSTICS v_n = ROW_COUNT; v_rows := v_rows + v_n;
    RETURN v_rows;
END
$fn$;
-- The ledger's rows are never deleted but by that function.
CREATE OR REPLACE TRIGGER mailboxes_no_delete BEFORE DELETE ON kypost_native_authority.mailboxes
    FOR EACH ROW WHEN (current_user <> 'kypost_sysfn') EXECUTE FUNCTION kypost_native_authority.authority_abort('native authority rows are never deleted');
CREATE OR REPLACE TRIGGER addresses_no_delete BEFORE DELETE ON kypost_native_authority.addresses
    FOR EACH ROW WHEN (current_user <> 'kypost_sysfn') EXECUTE FUNCTION kypost_native_authority.authority_abort('native authority rows are never deleted');
CREATE OR REPLACE TRIGGER address_history_no_delete BEFORE DELETE ON kypost_native_authority.address_history
    FOR EACH ROW WHEN (current_user <> 'kypost_sysfn') EXECUTE FUNCTION kypost_native_authority.authority_abort('native authority rows are never deleted');

-- #9b: moves a signed purge to its next state, and only if that is true as far
-- as the database can see:
--   db_rows_removed     no table of kypost_mail or kypost_user_state has a row
--                       that the purge covers, but the object names below;
--   s3_objects_deleted  done_at: the purge runner, which has another database
--                       role, looked at the bucket itself and has finished. The
--                       names of deleted objects go only with it;
--   backups_expired     storage_erasure_due_at has passed.
-- A state already reached is no error, so an interrupted purge repeats a call.
CREATE OR REPLACE FUNCTION kypost_tenancy.sys_advance_purge(p_org_id TEXT, p_subject TEXT, p_state TEXT)
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    c_order CONSTANT TEXT[] := ARRAY['admission_blocked', 'db_rows_removed', 's3_objects_deleted', 'backups_expired'];
    c_mine  CONSTANT TEXT := ' WHERE t.org_id = $1 AND ($2 = '''' OR EXISTS (SELECT 1 FROM kypost_tenancy.org_purge_members AS m
        WHERE m.org_id = $1 AND m.subject = $2 AND m.kind <> ''subject'' AND m.id = t.%I))';
    v_state TEXT;
    v_due   BIGINT;
    v_done  BIGINT;
    v_left  BOOLEAN;
    t       RECORD;
BEGIN
    SELECT p.state, p.storage_erasure_due_at, p.done_at INTO v_state, v_due, v_done
    FROM kypost_tenancy.org_purges AS p
    WHERE p.org_id = p_org_id AND p.subject = p_subject AND p.auth_order_hash IS NOT NULL
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no authorized purge for this scope' USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.array_position(c_order, v_state) >= pg_catalog.array_position(c_order, p_state) THEN
        RETURN;
    END IF;
    IF pg_catalog.array_position(c_order, v_state) + 1 IS DISTINCT FROM pg_catalog.array_position(c_order, p_state) THEN
        RAISE EXCEPTION 'a purge in state % does not move to %', v_state, p_state USING ERRCODE = '42501';
    END IF;
    IF p_state = 's3_objects_deleted' AND v_done IS NULL THEN
        RAISE EXCEPTION 'the purge runner has not finished this purge' USING ERRCODE = '55000';
    END IF;
    FOR t IN
        SELECT n.nspname, c.relname, a.attname, c.relname IN ('body_tombstones', 'body_orphans') AS objects
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        LEFT JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid AND a.attnum > 0
            AND a.attname = CASE n.nspname WHEN 'kypost_mail' THEN 'mailbox_id' ELSE 'scope_id' END
        WHERE n.nspname IN ('kypost_mail', 'kypost_user_state') AND c.relkind IN ('r', 'p') AND NOT c.relispartition
        ORDER BY 1, 2
    LOOP
        -- A table without the column fails here: format refuses a NULL name.
        IF p_state = 'db_rows_removed' AND NOT t.objects THEN
            EXECUTE pg_catalog.format('SELECT EXISTS (SELECT 1 FROM %I.%I AS t' || c_mine || ')', t.nspname, t.relname, t.attname)
                INTO v_left USING p_org_id, p_subject;
            IF v_left THEN
                RAISE EXCEPTION 'the purge has rows left in %.%', t.nspname, t.relname USING ERRCODE = '55000';
            END IF;
        ELSIF p_state = 's3_objects_deleted' AND t.objects THEN
            EXECUTE pg_catalog.format('DELETE FROM %I.%I AS t' || c_mine, t.nspname, t.relname, t.attname) USING p_org_id, p_subject;
        END IF;
    END LOOP;
    IF p_state = 'backups_expired' AND COALESCE(pg_catalog.to_timestamp(v_due::DOUBLE PRECISION) > pg_catalog.statement_timestamp(), TRUE) THEN
        RAISE EXCEPTION 'the backups of this purge have not expired' USING ERRCODE = '55000';
    END IF;
    UPDATE kypost_tenancy.org_purges SET state = p_state WHERE org_id = p_org_id AND subject = p_subject;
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

-- #11 and #12 (PR 3): the two-stage 24-hour decisions retention (spec §2.3),
-- one tenant-wide sweep per cell. Weekly partitions are named
-- decisions_w<N> and hold at_unix in [N * 604800, (N + 1) * 604800).
--
-- #11 drops every weekly partition wholly older than 24 hours and creates the
-- weeks from the one holding the cutoff to four ahead. It is the one function
-- owned by kypost_owner, since only the table's owner may run partition DDL;
-- it reads no tenant row (the default-partition check is EXISTS only). A week
-- whose rows already sit in decisions_default (the sweep did not run for four
-- weeks) is not created: those rows stay there under #12's sweep.
-- ponytail: CREATE ... PARTITION OF and DROP take the parent's ACCESS
-- EXCLUSIVE lock for milliseconds once a week; lock_timeout makes a busy
-- moment fail the call instead of queueing writers, and the next run retries.
--
-- Before it drops a week, sys_keep_reported marks the deferrals whose failure a decision of it
-- reported (deferrals.reported). kypost_owner is under the row policies, so that is a function
-- of kypost_sysfn, which only kypost_owner may run.
CREATE OR REPLACE FUNCTION kypost_user_state.sys_keep_reported(p_before BIGINT)
RETURNS VOID
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    UPDATE kypost_user_state.deferrals AS f SET reported = TRUE
    WHERE NOT f.reported AND EXISTS (
        SELECT 1 FROM kypost_user_state.decisions AS d
        WHERE d.org_id = f.org_id AND d.scope_id = f.scope_id AND d.message_id = f.message_id
          AND d.status = 'failed' AND d.at_unix < p_before);
$fn$;

CREATE OR REPLACE FUNCTION kypost_user_state.sys_rotate_decision_partitions()
RETURNS TABLE (created INTEGER, dropped INTEGER)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
SET lock_timeout = '1s'
AS $fn$
DECLARE
    c_week  CONSTANT BIGINT := 604800;
    v_now   BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT;
    v_first BIGINT := (v_now - 86400) / c_week;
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
            IF dropped = 0 THEN
                -- DROP takes this lock too. A writer locks decisions first, then its deferral.
                LOCK TABLE ONLY kypost_user_state.decisions IN ACCESS EXCLUSIVE MODE;
                PERFORM kypost_user_state.sys_keep_reported(v_first * c_week);
            END IF;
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

-- #12 deletes at most p_limit (and never over 1,000) decisions older than 24 hours, tenant-wide:
-- first rows whose own at_unix is past the cutoff (in practice the one
-- weekly partition straddling it, #11 having dropped the older ones, plus
-- any dated rows in decisions_default), then decisions_default rows inserted
-- before it whose own time is missing or ahead of the clock. p_now only moves
-- the cutoff earlier: a caller cannot expire a row before its 24 hours. The
-- statement that deletes a failed decision also marks the message's deferral
-- as reported, so there is never one without the other.
CREATE OR REPLACE FUNCTION kypost_user_state.sys_expire_decisions(p_now BIGINT, p_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_cutoff BIGINT := LEAST(p_now,
        pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT) - 86400;
    v_limit INTEGER := LEAST(GREATEST(p_limit, 0), 1000);
    v_n BIGINT;
    v_m BIGINT;
BEGIN
    WITH gone AS (
        DELETE FROM kypost_user_state.decisions AS d
        WHERE (d.org_id, d.scope_id, d.at_unix, d.id) IN (
            SELECT x.org_id, x.scope_id, x.at_unix, x.id FROM kypost_user_state.decisions AS x
            WHERE x.at_unix > 0 AND x.at_unix < v_cutoff
            LIMIT v_limit)
        RETURNING d.org_id, d.scope_id, d.message_id, d.status
    ), kept AS (
        UPDATE kypost_user_state.deferrals AS f SET reported = TRUE FROM gone
        WHERE gone.status = 'failed' AND NOT f.reported
          AND f.org_id = gone.org_id AND f.scope_id = gone.scope_id AND f.message_id = gone.message_id
    )
    SELECT pg_catalog.count(*) INTO v_n FROM gone;
    WITH gone AS (
        DELETE FROM kypost_user_state.decisions_default AS d
        WHERE (d.org_id, d.scope_id, d.at_unix, d.id) IN (
            SELECT x.org_id, x.scope_id, x.at_unix, x.id FROM kypost_user_state.decisions_default AS x
            WHERE x.inserted_at < v_cutoff
            LIMIT v_limit - v_n)
        RETURNING d.org_id, d.scope_id, d.message_id, d.status
    ), kept AS (
        UPDATE kypost_user_state.deferrals AS f SET reported = TRUE FROM gone
        WHERE gone.status = 'failed' AND NOT f.reported
          AND f.org_id = gone.org_id AND f.scope_id = gone.scope_id AND f.message_id = gone.message_id
    )
    SELECT pg_catalog.count(*) INTO v_m FROM gone;
    RETURN v_n + v_m;
END
$fn$;
