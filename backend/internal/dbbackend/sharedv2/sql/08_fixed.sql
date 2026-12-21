-- Spec §1.2A and §4.1 Layer 2.1: fixed-schema inventory, privilege and
-- capability-RLS hardening. kypost_receipt keeps its own dedicated signer
-- credential and is left untouched.
--
-- Classes:
--   rls     per-tenant: SELECT/INSERT/UPDATE/DELETE for kypost under FORCE RLS
--   rls_ro  per-tenant: SELECT for kypost under FORCE RLS (writes via authority sync only)
--   rls_once per-tenant write-once bindings: SELECT/INSERT for kypost under FORCE RLS
--   ingress raw delivery/routing/counters: no kypost access; kypost_receiving only
--   select  governance/platform: SELECT only for kypost
--   dml     platform, no tenant content: SELECT/INSERT/UPDATE/DELETE for kypost
--   append  append-only for kypost: SELECT/INSERT
--   clone   unused per-user clone in root kypost_state: no kypost access
-- Predicates bind rows to the verified capability: ORG(c) to its org, USR(c) to
-- a scope capability's user, MBX(c) to a mailbox capability's mailbox; the rest
-- inherit another table's binding through a subquery that is itself under RLS.
CREATE TEMPORARY TABLE kypost_fixed_inventory (
    nsp TEXT NOT NULL, rel TEXT NOT NULL, class TEXT NOT NULL, pred TEXT,
    PRIMARY KEY (nsp, rel)
) ON COMMIT DROP;

INSERT INTO kypost_fixed_inventory (nsp, rel, class, pred)
SELECT v.nsp, v.rel, v.class,
       pg_catalog.replace(pg_catalog.replace(pg_catalog.replace(v.pred,
           'ORG(', '(SELECT v.org_id FROM kypost_rls.verified_org_cap() AS v) = ('),
           'USR(', '(SELECT v.scope_id FROM kypost_rls.verified_scope_cap() AS v) = ('),
           'MBX(', '(SELECT v.mailbox_id FROM kypost_rls.verified_mailbox_cap() AS v) = (')
FROM (VALUES
    ('kypost_catalog', 'stores', 'select', NULL),

    ('kypost_volumes', 'accounts', 'rls', 'USR(id)'),
    ('kypost_volumes', 'documents', 'rls', 'USR(owner)'),
    ('kypost_volumes', 'doc_keys', 'rls', 'ORG(org_id)'),

    ('kypost_ingress', 'deliveries', 'ingress', NULL),
    ('kypost_ingress', 'sealed', 'ingress', NULL),
    ('kypost_ingress', 'archived', 'ingress', NULL),
    ('kypost_ingress', 'delivery_orgs', 'ingress', NULL),
    ('kypost_ingress', 'bindings', 'ingress', NULL),
    ('kypost_ingress', 'routes', 'ingress', NULL),
    ('kypost_ingress', 'copy_receipts', 'ingress', NULL),
    ('kypost_ingress', 'copy_junk', 'ingress', NULL),
    ('kypost_ingress', 'limits', 'ingress', NULL),
    ('kypost_ingress', 'mail_block_rcpts', 'ingress', NULL),
    ('kypost_ingress', 'org_block_spends', 'ingress', NULL),
    ('kypost_ingress', 'mail_blocks', 'rls', 'ORG(org)'),
    ('kypost_ingress', 'mail_block_days', 'rls', 'ORG(org)'),
    ('kypost_ingress', 'org_block_requests', 'rls', 'ORG(org)'),
    ('kypost_ingress', 'org_block_audit', 'rls', 'ORG(org)'),
    ('kypost_ingress', 'forward_jobs', 'rls', 'ORG(org)'),
    ('kypost_ingress', 'forward_destinations', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_settings', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_audit', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_confirmation_admissions', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_attempts', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_arrivals', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_receipts', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_redirect_arrivals', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_redirect_grants', 'rls', 'USR(owner)'),

    ('kypost_state', 'sessions', 'rls', 'USR(user_id)'),
    ('kypost_state', 'session_revocations', 'rls', 'USR(user_id)'),
    ('kypost_state', 'auth_challenges', 'rls', 'USR(user_id)'),
    ('kypost_state', 'agent_tokens', 'rls', 'USR(user_id)'),
    ('kypost_state', 'scheduled_sends', 'rls', 'USR(user_id)'),
    ('kypost_state', 'send_ledger', 'rls', 'USR(user_id)'),
    ('kypost_state', 'ses_messages', 'rls', 'USR(user_id)'),
    ('kypost_state', 'ses_events', 'rls', 'USR(user_id)'),
    ('kypost_state', 'ses_suppressions', 'rls', 'USR(user_id)'),
    ('kypost_state', 'ses_pauses', 'rls', 'USR(user_id)'),
    ('kypost_state', 'direct_deliveries', 'rls', 'MBX(mailbox_id)'),
    ('kypost_state', 'ses_message_aliases', 'rls', 'canonical_id IN (SELECT m.message_id FROM kypost_state.ses_messages AS m)'),
    ('kypost_state', 'calendar_sealed_sends', 'rls', 'USR(user_id)'),
    ('kypost_state', 'import_jobs', 'rls', 'USR(user_id)'),
    ('kypost_state', 'revoked_native_devices', 'rls', 'USR(user_id)'),
    ('kypost_state', 'spam_report_intents', 'rls', 'USR(actor_account_id)'),
    ('kypost_state', 'spam_report_cancel_fences', 'rls', 'USR(actor_account_id)'),
    ('kypost_state', 'junk_senders', 'rls', 'USR(actor_account_id)'),
    ('kypost_state', 'junk_sender_links', 'rls', 'USR(actor_account_id)'),
    ('kypost_state', 'krotri_inflight_leases', 'rls', 'intent_id IN (SELECT i.intent_id FROM kypost_state.spam_report_intents AS i)'),
    ('kypost_state', 'actor_daily_report_meters', 'rls', 'USR(actor_account_id)'),
    ('kypost_state', 'processed', 'clone', NULL),
    ('kypost_state', 'decisions', 'clone', NULL),
    ('kypost_state', 'notifications', 'clone', NULL),
    ('kypost_state', 'native_devices', 'clone', NULL),
    ('kypost_state', 'pull_notifications', 'clone', NULL),
    ('kypost_state', 'deferrals', 'clone', NULL),
    ('kypost_state', 'sorter_predictions', 'clone', NULL),
    ('kypost_state', 'sorter_corrections', 'clone', NULL),
    ('kypost_state', 'snoozes', 'clone', NULL),
    ('kypost_state', 'ooo_messages', 'clone', NULL),
    ('kypost_state', 'ooo_senders', 'clone', NULL),
    ('kypost_state', 'meta', 'dml', NULL),
    ('kypost_state', 'backup_audit', 'append', NULL),
    ('kypost_state', 'external_cell_send_ledger', 'dml', NULL),
    ('kypost_state', 'ses_pending', 'dml', NULL),
    ('kypost_state', 'security_windows', 'dml', NULL),
    ('kypost_state', 'spent_challenges', 'dml', NULL),
    ('kypost_state', 'replay_ids', 'dml', NULL),
    ('kypost_state', 'replica_instances', 'dml', NULL),
    ('kypost_state', 'sso_native_flows', 'dml', NULL),
    ('kypost_state', 'peer_complaint_pins', 'dml', NULL),
    ('kypost_state', 'krotri_dest_circuits', 'dml', NULL),

    ('kypost_tenancy', 'user_orgs', 'rls_once', 'ORG(org_id)'),
    ('kypost_tenancy', 'subject_orgs', 'rls_once', 'ORG(org_id)'),
    ('kypost_tenancy', 'import_leases', 'rls', 'MBX(mailbox)'),
    ('kypost_tenancy', 'retired_bindings', 'rls', 'MBX(mailbox)'),
    ('kypost_tenancy', 'mailbox_members', 'rls', 'MBX(mailbox)'),
    ('kypost_tenancy', 'mailbox_report_grants', 'rls', 'MBX(mailbox)'),
    ('kypost_tenancy', 'shared_junk_moves', 'rls', 'MBX(mailbox)'),
    ('kypost_tenancy', 'org_purges', 'select', NULL),
    ('kypost_tenancy', 'org_purge_members', 'select', NULL),
    ('kypost_tenancy', 'purged_mailboxes', 'select', NULL),
    ('kypost_tenancy', 'address_tombstones', 'select', NULL),
    ('kypost_tenancy', 'restore_reads', 'select', NULL),
    ('kypost_tenancy', 'orgs', 'select', NULL),
    ('kypost_tenancy', 'foreign_orgs', 'select', NULL),
    ('kypost_tenancy', 'receiving_gateways', 'select', NULL),
    ('kypost_tenancy', 'sender_blocks', 'select', NULL),
    ('kypost_tenancy', 'sender_evidence', 'select', NULL),
    ('kypost_tenancy', 'send_domains', 'select', NULL),
    ('kypost_tenancy', 'org_storage', 'select', NULL),
    ('kypost_tenancy', 'masked_creations', 'select', NULL),

    ('kypost_native_authority', 'directory', 'rls_ro', '(issuer, subject) IN (SELECT s.issuer, s.subject FROM kypost_tenancy.subject_orgs AS s)'),
    ('kypost_native_authority', 'directory_primary_emails', 'rls_ro', '(issuer, subject) IN (SELECT s.issuer, s.subject FROM kypost_tenancy.subject_orgs AS s)'),
    ('kypost_native_authority', 'accounts', 'rls_ro', '(issuer, subject) IN (SELECT s.issuer, s.subject FROM kypost_tenancy.subject_orgs AS s)'),
    ('kypost_native_authority', 'mailboxes', 'rls_ro', '(issuer, subject) IN (SELECT s.issuer, s.subject FROM kypost_tenancy.subject_orgs AS s)'),
    ('kypost_native_authority', 'addresses', 'rls_ro', 'mailbox IN (SELECT m.id FROM kypost_native_authority.mailboxes AS m)'),
    ('kypost_native_authority', 'address_history', 'rls_ro', 'mailbox IN (SELECT m.id FROM kypost_native_authority.mailboxes AS m)'),
    ('kypost_native_authority', 'routes_pending', 'rls_ro', 'address IN (SELECT a.address FROM kypost_native_authority.addresses AS a)'),
    ('kypost_native_authority', 'meta', 'select', NULL),
    ('kypost_native_authority', 'directory_events', 'select', NULL),
    ('kypost_native_authority', 'logouts', 'select', NULL),
    ('kypost_native_authority', 'sign_ons', 'select', NULL),
    ('kypost_native_authority', 'release_floors', 'select', NULL),
    ('kypost_native_authority', 'recovery_floors', 'select', NULL),
    ('kypost_native_authority', 'recovery_barriers', 'select', NULL),
    ('kypost_native_authority', 'lifecycle_records', 'select', NULL),

    ('kypost_cloudflare', 'tables', 'dml', NULL),
    ('kypost_cloudflare', 'revisions', 'dml', NULL),
    ('kypost_cloudflare', 'ledger', 'dml', NULL),
    ('kypost_cloudflare', 'blocks', 'dml', NULL),
    ('kypost_cloudflare', 'status', 'dml', NULL)
) AS v(nsp, rel, class, pred);

DO $fixed$
DECLARE
    v_required CONSTANT TEXT[] := ARRAY['kypost_catalog', 'kypost_state', 'kypost_ingress', 'kypost_tenancy',
                                        'kypost_volumes', 'kypost_native_authority'];
    v_missing TEXT;
    t record;
BEGIN
    SELECT pg_catalog.string_agg(s, ', ') INTO v_missing
    FROM pg_catalog.unnest(v_required) AS s
    WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n WHERE n.nspname = s);
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION 'fixed schemas missing: %; start a multi-tenant release once before provisioning', v_missing;
    END IF;

    -- Every table of a fixed schema must be classified, and every classified
    -- table of a present schema must exist: a new table fails closed here.
    SELECT pg_catalog.string_agg(n.nspname || '.' || c.relname, ', ' ORDER BY 1) INTO v_missing
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname IN (SELECT DISTINCT nsp FROM kypost_fixed_inventory)
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition
      AND NOT EXISTS (SELECT 1 FROM kypost_fixed_inventory AS i WHERE i.nsp = n.nspname AND i.rel = c.relname);
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION 'unclassified fixed-schema tables: %', v_missing;
    END IF;
    SELECT pg_catalog.string_agg(i.nsp || '.' || i.rel, ', ' ORDER BY 1) INTO v_missing
    FROM kypost_fixed_inventory AS i
    WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n WHERE n.nspname = i.nsp)
      AND pg_catalog.to_regclass(pg_catalog.quote_ident(i.nsp) || '.' || pg_catalog.quote_ident(i.rel)) IS NULL;
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION 'classified fixed-schema tables missing: %', v_missing;
    END IF;

    FOR t IN SELECT DISTINCT i.nsp FROM kypost_fixed_inventory AS i
             WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n WHERE n.nspname = i.nsp) LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', t.nsp);
        EXECUTE pg_catalog.format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC, kypost, kypost_receiving, kypost_purge', t.nsp);
        EXECUTE pg_catalog.format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC, kypost, kypost_receiving, kypost_purge', t.nsp);
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO kypost', t.nsp);
    END LOOP;

    FOR t IN SELECT i.* FROM kypost_fixed_inventory AS i
             WHERE pg_catalog.to_regclass(pg_catalog.quote_ident(i.nsp) || '.' || pg_catalog.quote_ident(i.rel)) IS NOT NULL LOOP
        CASE t.class
        WHEN 'rls' THEN
            EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.%I TO kypost', t.nsp, t.rel);
        WHEN 'rls_once' THEN
            EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON %I.%I TO kypost', t.nsp, t.rel);
        WHEN 'rls_ro', 'select' THEN
            EXECUTE pg_catalog.format('GRANT SELECT ON %I.%I TO kypost', t.nsp, t.rel);
        WHEN 'dml' THEN
            EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.%I TO kypost', t.nsp, t.rel);
        WHEN 'append' THEN
            EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON %I.%I TO kypost', t.nsp, t.rel);
        WHEN 'ingress', 'clone' THEN
            NULL;
        ELSE
            RAISE EXCEPTION 'unknown class % for %.%', t.class, t.nsp, t.rel;
        END CASE;
        IF t.class IN ('rls', 'rls_once', 'rls_ro') THEN
            EXECUTE pg_catalog.format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', t.nsp, t.rel);
            EXECUTE pg_catalog.format('ALTER TABLE %I.%I FORCE ROW LEVEL SECURITY', t.nsp, t.rel);
            EXECUTE pg_catalog.format('DROP POLICY IF EXISTS tenant_iso ON %I.%I', t.nsp, t.rel);
            EXECUTE pg_catalog.format('CREATE POLICY tenant_iso ON %I.%I FOR ALL TO kypost USING (%s) WITH CHECK (%s)',
                t.nsp, t.rel, t.pred, t.pred);
            IF t.nsp = 'kypost_ingress' THEN
                -- The receiving workload owns ingress and keeps full access.
                EXECUTE pg_catalog.format('DROP POLICY IF EXISTS receiving_all ON %I.%I', t.nsp, t.rel);
                EXECUTE pg_catalog.format('CREATE POLICY receiving_all ON %I.%I FOR ALL TO kypost_receiving USING (true) WITH CHECK (true)',
                    t.nsp, t.rel);
            END IF;
        END IF;
    END LOOP;
END
$fixed$;

-- Platform documents (owner NULL: vol's P rows, such as the native domain set
-- and the restore hold) carry no tenant data. The runtime role may read them
-- under any capability, or none (the bootstrap transaction before it binds),
-- but never write them: this policy is SELECT only, and tenant_iso still
-- admits only the caller's own rows for INSERT, UPDATE and DELETE. A user,
-- mailbox or pickup path is never a platform document (vol.owner), so an
-- ownerless row there stays invisible.
DROP POLICY IF EXISTS platform_read ON kypost_volumes.documents;
CREATE POLICY platform_read ON kypost_volumes.documents FOR SELECT TO kypost
    USING (owner IS NULL AND pg_catalog.split_part(path, '/', 1) NOT IN ('users', 'mailboxes', 'pickup'));

-- Per-account rows in org-bound tables: any capability of the org reads
-- them, but only the owning account's scope capability writes them.
DO $owned$
DECLARE
    t record;
    v_own TEXT;
BEGIN
    FOR t IN SELECT * FROM (VALUES
        ('kypost_ingress', 'mail_blocks', 'account'),
        ('kypost_ingress', 'mail_block_days', 'account'),
        ('kypost_ingress', 'org_block_requests', 'account'),
        ('kypost_ingress', 'org_block_audit', 'account'),
        ('kypost_ingress', 'forward_jobs', 'owner')
    ) AS v(nsp, rel, col)
    WHERE pg_catalog.to_regclass(pg_catalog.quote_ident(v.nsp) || '.' || pg_catalog.quote_ident(v.rel)) IS NOT NULL LOOP
        v_own := pg_catalog.format('(SELECT v.scope_id FROM kypost_rls.verified_scope_cap() AS v) = %I', t.col);
        EXECUTE pg_catalog.format('DROP POLICY IF EXISTS owner_insert ON %I.%I', t.nsp, t.rel);
        EXECUTE pg_catalog.format('DROP POLICY IF EXISTS owner_update ON %I.%I', t.nsp, t.rel);
        EXECUTE pg_catalog.format('DROP POLICY IF EXISTS owner_delete ON %I.%I', t.nsp, t.rel);
        EXECUTE pg_catalog.format('CREATE POLICY owner_insert ON %I.%I AS RESTRICTIVE FOR INSERT TO kypost WITH CHECK (%s)',
            t.nsp, t.rel, v_own);
        EXECUTE pg_catalog.format('CREATE POLICY owner_update ON %I.%I AS RESTRICTIVE FOR UPDATE TO kypost USING (%s) WITH CHECK (%s)',
            t.nsp, t.rel, v_own, v_own);
        EXECUTE pg_catalog.format('CREATE POLICY owner_delete ON %I.%I AS RESTRICTIVE FOR DELETE TO kypost USING (%s)',
            t.nsp, t.rel, v_own);
    END LOOP;
END
$owned$;

-- Sequences behind kypost's writable fixed tables (identity / serial columns).
DO $seqs$
DECLARE
    t record;
BEGIN
    FOR t IN
        SELECT sn.nspname AS seq_nsp, s.relname AS seq_rel
        FROM pg_catalog.pg_depend AS d
        JOIN pg_catalog.pg_class AS s ON s.oid = d.objid AND s.relkind = 'S'
        JOIN pg_catalog.pg_namespace AS sn ON sn.oid = s.relnamespace
        JOIN pg_catalog.pg_class AS c ON c.oid = d.refobjid
        JOIN pg_catalog.pg_namespace AS cn ON cn.oid = c.relnamespace
        JOIN kypost_fixed_inventory AS i ON i.nsp = cn.nspname AND i.rel = c.relname
        WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.deptype IN ('a', 'i')
          AND i.class IN ('rls', 'rls_once', 'dml', 'append')
    LOOP
        EXECUTE pg_catalog.format('GRANT USAGE ON SEQUENCE %I.%I TO kypost', t.seq_nsp, t.seq_rel);
    END LOOP;
END
$seqs$;

-- Receiving workload: all of kypost_ingress, plus the capability verifiers.
GRANT USAGE ON SCHEMA kypost_ingress, kypost_rls TO kypost_receiving;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA kypost_ingress TO kypost_receiving;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA kypost_ingress TO kypost_receiving;

-- Purge workload: only the three purge functions (granted in 09).
GRANT USAGE ON SCHEMA kypost_tenancy, kypost_mail, kypost_user_state TO kypost_purge;

-- #13 and #14 (PR 3b): the bootstrap resolvers. A request that carries only a
-- session token, or only a sign-in identity, has no capability yet; each
-- returns the opaque (org, scope) to sign one for, and nothing else. An
-- unknown key, an expired session and an account without an org binding all
-- return no row. They are defined here, after the fixed tables are checked.
CREATE OR REPLACE FUNCTION kypost_state.sys_resolve_session(p_token_hash TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT o.org_id, s.user_id
    FROM kypost_state.sessions AS s
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = s.user_id
    WHERE s.token_hash = p_token_hash
      AND s.expires_at > pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()) * 1000)::BIGINT
$fn$;

-- A sign-in names (issuer, subject), or a username when the issuer is ''.
CREATE OR REPLACE FUNCTION kypost_volumes.sys_resolve_login(p_issuer TEXT, p_subject TEXT, p_username TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT o.org_id, a.id
    FROM kypost_volumes.accounts AS a
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = a.id
    WHERE p_issuer <> '' AND a.issuer = p_issuer AND a.subject = p_subject
    UNION ALL
    SELECT o.org_id, a.id
    FROM kypost_volumes.accounts AS a
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = a.id
    WHERE p_issuer = '' AND p_username <> '' AND a.username = p_username
$fn$;

-- #15 and #16 (PR 3c): the tenant-wide ingress prunes. Under a capability a
-- runtime DELETE would reach only the caller's own rows, so the expiry
-- sweeps run here. Neither takes an argument: the cutoffs are the
-- database clock and the stores' fixed retention, so no caller can prune
-- more than retention allows.
CREATE OR REPLACE FUNCTION kypost_ingress.sys_prune_mail_blocks()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_now BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT;
    v_days BIGINT;
    v_requests BIGINT;
BEGIN
    -- 30 days of block counts (ingress.PruneMailBlockDays), then expired
    -- org block requests (pruneOrgBlockRequests).
    DELETE FROM kypost_ingress.mail_block_days AS d WHERE d.day < v_now / 86400 - 29;
    GET DIAGNOSTICS v_days = ROW_COUNT;
    DELETE FROM kypost_ingress.org_block_requests AS r WHERE r.expires <= v_now;
    GET DIAGNOSTICS v_requests = ROW_COUNT;
    RETURN v_days + v_requests;
END
$fn$;

CREATE OR REPLACE FUNCTION kypost_ingress.sys_prune_forward_jobs()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_now BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT;
    v_jobs BIGINT;
BEGIN
    -- ingress.PruneForwardJobs: a job past its expiry, whose delivery is no
    -- longer pending, or whose attempt began over 40 s ago loses its
    -- ciphertext; such an attempt becomes uncertain; attempts and receipts
    -- older than 30 days go.
    DELETE FROM kypost_ingress.forward_jobs AS j
    WHERE j.expires <= v_now
       OR NOT EXISTS (SELECT 1 FROM kypost_ingress.deliveries AS d
                      WHERE d.gateway = j.gateway AND d.id = j.delivery AND d.state = 'pending')
       OR EXISTS (SELECT 1 FROM kypost_ingress.forward_attempts AS x
                  WHERE x.gateway = j.gateway AND x.delivery = j.delivery AND x.mailbox = j.mailbox
                    AND x.destination = j.destination AND x.outcome = 'begun' AND x.began <= v_now - 40);
    GET DIAGNOSTICS v_jobs = ROW_COUNT;
    UPDATE kypost_ingress.forward_attempts AS x SET outcome = 'uncertain'
    WHERE x.outcome = 'begun' AND x.began <= v_now - 40;
    DELETE FROM kypost_ingress.forward_attempts AS x WHERE x.began <= v_now - 2592000;
    DELETE FROM kypost_ingress.forward_receipts AS r WHERE r.arrived <= v_now - 2592000;
    RETURN v_jobs;
END
$fn$;

-- #17 and #18 (PR 3c): the dispatch resolvers. Local delivery and
-- out-of-office hold only an address, and relay feedback only the relay's
-- message ID; each returns the opaque (org, owner) to sign a capability for,
-- and nothing else. Unknown, inactive and unbound keys all return no row.
--
-- An address resolves as written when the ledger holds it, in any state (an
-- inactive one refuses rather than falling to its plus base); only then
-- p_base, the caller's sso.PlusBase of it. The address and its mailbox must
-- both be active.
CREATE OR REPLACE FUNCTION kypost_native_authority.sys_resolve_address(p_address TEXT, p_base TEXT)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT o.org_id, m.id
    FROM kypost_native_authority.addresses AS a
    JOIN kypost_native_authority.mailboxes AS m ON m.id = a.mailbox
    JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = m.issuer AND o.subject = m.subject
    WHERE a.address = COALESCE(
            (SELECT x.address FROM kypost_native_authority.addresses AS x WHERE x.address = p_address),
            (SELECT x.address FROM kypost_native_authority.addresses AS x WHERE x.address = p_base))
      AND a.state = 'active' AND m.state = 'active'
$fn$;

-- A relay message ID resolves as recorded, else through its alias
-- (state.resolveSESMessage); the owner's org is its binding, not the row's.
CREATE OR REPLACE FUNCTION kypost_state.sys_resolve_relay_message(p_message_id TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT o.org_id, m.user_id
    FROM kypost_state.ses_messages AS m
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = m.user_id
    WHERE m.message_id = COALESCE(
            (SELECT x.message_id FROM kypost_state.ses_messages AS x WHERE x.message_id = p_message_id),
            (SELECT a.canonical_id FROM kypost_state.ses_message_aliases AS a WHERE a.message_id = p_message_id))
$fn$;
