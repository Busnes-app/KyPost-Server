-- Spec §1.2A and §4.1 Layer 2.1: fixed-schema inventory, privilege and
-- capability-RLS hardening. kypost_receipt keeps its own dedicated signer
-- credential and is left untouched.
--
-- Classes:
--   rls     per-tenant: SELECT/INSERT/UPDATE/DELETE for kypost under FORCE RLS
--   rls_ro  per-tenant: SELECT for kypost under FORCE RLS (writes via authority sync only)
--   rls_once per-tenant write-once bindings and audits: SELECT/INSERT for kypost under FORCE RLS
--   ingress raw delivery/routing/counters: no kypost access; kypost_receiving only
--   select  governance/platform: SELECT only for kypost
--   dml     platform, no tenant content: SELECT/INSERT/UPDATE/DELETE for kypost
--   append  append-only for kypost: SELECT/INSERT
--   clone   unused per-user clone in root kypost_state: no kypost access
-- Predicates bind rows to the verified capability: ORG(c) to its org, USR(c) to
-- a scope capability's user, MBX(c) to a mailbox capability's mailbox; the rest
-- inherit another table's binding through a subquery that is itself under RLS.

-- The releases this database was provisioned with, by their number (sharedv2.Release,
-- release.txt): a server opens it only when its own is here. Changes are additive, so an
-- older one still works; a release that breaks older ones must delete their rows here.
CREATE TABLE IF NOT EXISTS kypost_catalog.releases (
    n BIGINT PRIMARY KEY,
    definitions TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);
-- What current_rights() gave at the end of that provisioning. Every start compares the row
-- with the highest number (dbbackend.checkRights).
ALTER TABLE kypost_catalog.releases ADD COLUMN IF NOT EXISTS rights TEXT[];

-- Who owns and may use what in KyPost's schemas, a line for each: owners, grants to others
-- (columns too), row security and its policies. Then the database itself, but for CONNECT,
-- and what lies elsewhere: whatever in it or in the cluster belongs or is granted to a role
-- of KyPost, or is granted to everybody and wasn't when PostgreSQL or an extension made it
-- (pg_init_privs). A function anybody made is everybody's to call by default, so only those
-- count that PostgreSQL or an extension restricts, or that run as their owner and aren't as
-- an extension made them. The views of information_schema have no row in pg_init_privs: those
-- PostgreSQL made (below 16384) are left out. Provisioning refuses what lies elsewhere.
-- kypost_receipt is not provisioning's either, but the stores verify receipts with its public
-- keys: kypost_system may use that schema and read receipt_verify_keys, and nothing more. An
-- owner could add a policy to the table, which would run with the reader's rights. So this
-- holds only while no row security is on, schema and table belong to a superuser or to a
-- role that nobody can sign in as or switch to and that has no session left, and nobody but a
-- superuser and provisioning's own roles owns anything in the database except schemas and
-- tables: a function (or a type, cast or trigger, which need one) made while the owner could
-- still sign in could run as the owner, or as whoever reads the table. The functions that
-- receipt/schema.sql makes are the exception, each by its schema, name and arguments: that
-- set-up is a superuser's, its owner role never signs in, and it writes their bodies anew.
-- Memberships are dbbackend.CheckRoleRights'. It is kept here, not in the servers, so that
-- one of the release before compares what this provisioning wrote in the same words. The
-- weekly partitions come and go (07_sysfn.sql #11): they count only once somebody else owns
-- or may use one. Which other table is part of which is here too: a detached part keeps its
-- owner and rights, but its rows are gone from every read.
CREATE OR REPLACE FUNCTION kypost_catalog.current_rights() RETURNS SETOF TEXT
LANGUAGE sql STABLE
SET search_path = pg_catalog
AS $fn$
    WITH ours AS (
        SELECT n.oid, n.nspname, n.nspowner, n.nspacl FROM pg_namespace AS n
        WHERE n.nspname IN ('kypost_rls', 'kypost_mail', 'kypost_user_state', 'kypost_catalog', 'kypost_state',
            'kypost_ingress', 'kypost_tenancy', 'kypost_volumes', 'kypost_native_authority', 'kypost_cloudflare')
    ), rels AS (
        SELECT c.oid, CASE c.relkind WHEN 'S' THEN 'sequence ' ELSE 'table ' END || o.nspname || '.' || c.relname AS what,
               c.relkind, c.relowner, c.relacl, c.relrowsecurity, c.relforcerowsecurity,
               o.nspname = 'kypost_user_state' AND c.relname ~ '^decisions_w[0-9]{1,12}$' AS weekly
        FROM pg_class AS c JOIN ours AS o ON o.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    ), fns AS (
        SELECT 'function ' || o.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS what,
               p.proowner, p.proacl, p.prosecdef
        FROM pg_proc AS p JOIN ours AS o ON o.oid = p.pronamespace
    ), db AS (
        SELECT oid, datdba, COALESCE(datacl, acldefault('d', datdba)) AS acl FROM pg_database WHERE datname = current_database()
    ), receipt AS (
        SELECT 'pg_namespace'::regclass::oid AS classid, n.oid AS objid, n.nspacl AS acl, n.nspowner AS owner FROM pg_namespace AS n WHERE n.nspname = 'kypost_receipt'
        UNION ALL SELECT 'pg_class'::regclass, c.oid, c.relacl, c.relowner FROM pg_class AS c JOIN pg_namespace AS n ON n.oid = c.relnamespace
            WHERE n.nspname = 'kypost_receipt' AND c.relname = 'receipt_verify_keys' AND c.relkind = 'r' AND NOT c.relrowsecurity
    ), outside AS (
        SELECT 'pg_class'::regclass AS classid, c.oid AS objid, 0 AS sub, c.relacl AS acl FROM pg_class AS c
            WHERE c.oid NOT IN (SELECT oid FROM rels) AND NOT (c.relnamespace = 'information_schema'::regnamespace AND c.oid < 16384)
        UNION ALL SELECT 'pg_class'::regclass, a.attrelid, a.attnum, a.attacl FROM pg_attribute AS a
            WHERE a.attacl IS NOT NULL AND NOT a.attisdropped AND a.attrelid NOT IN (SELECT oid FROM rels)
        UNION ALL SELECT 'pg_proc'::regclass, p.oid, 0, COALESCE(p.proacl, acldefault('f', p.proowner)) FROM pg_proc AS p
            WHERE EXISTS (SELECT 1 FROM pg_init_privs AS i WHERE i.classoid = 'pg_proc'::regclass AND i.objoid = p.oid)
                OR p.prosecdef AND p.pronamespace NOT IN (SELECT oid FROM ours) AND NOT (p.proacl IS NULL AND EXISTS (
                    SELECT 1 FROM pg_depend AS e WHERE e.classid = 'pg_proc'::regclass AND e.objid = p.oid AND e.deptype = 'e'))
        UNION ALL SELECT 'pg_namespace'::regclass, n.oid, 0, n.nspacl FROM pg_namespace AS n WHERE n.oid NOT IN (SELECT oid FROM ours)
        UNION ALL SELECT 'pg_parameter_acl'::regclass, oid, 0, paracl FROM pg_parameter_acl
        UNION ALL SELECT 'pg_tablespace'::regclass, oid, 0, spcacl FROM pg_tablespace
        UNION ALL SELECT 'pg_foreign_server'::regclass, oid, 0, srvacl FROM pg_foreign_server
        UNION ALL SELECT 'pg_foreign_data_wrapper'::regclass, oid, 0, fdwacl FROM pg_foreign_data_wrapper
        UNION ALL SELECT 'pg_largeobject'::regclass, oid, 0, lomacl FROM pg_largeobject_metadata
    ), acls AS (
        SELECT 'schema ' || nspname AS what, nspowner AS owner, COALESCE(nspacl, acldefault('n', nspowner)) AS acl FROM ours
        UNION ALL SELECT 'the database', datdba, acl FROM db
        UNION ALL SELECT what, relowner, COALESCE(relacl, acldefault(CASE relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", relowner)) FROM rels
        UNION ALL SELECT r.what || ' column ' || a.attname, r.relowner, a.attacl
            FROM pg_attribute AS a JOIN rels AS r ON r.oid = a.attrelid WHERE a.attacl IS NOT NULL AND NOT a.attisdropped
        UNION ALL SELECT what, proowner, COALESCE(proacl, acldefault('f', proowner)) FROM fns
    )
    SELECT 'schema ' || nspname || ' belongs to ' || pg_get_userbyid(nspowner) FROM ours
    UNION ALL SELECT what || ' belongs to ' || pg_get_userbyid(relowner)
        || CASE WHEN relrowsecurity THEN ', row security' ELSE '' END || CASE WHEN relforcerowsecurity THEN ', forced' ELSE '' END
        FROM rels WHERE NOT (weekly AND pg_get_userbyid(relowner) = 'kypost_owner')
    UNION ALL SELECT r.what || ' is part of ' || p.what || ', ' || pg_get_expr(c.relpartbound, c.oid)
        FROM pg_inherits AS i JOIN rels AS r ON r.oid = i.inhrelid JOIN rels AS p ON p.oid = i.inhparent JOIN pg_class AS c ON c.oid = i.inhrelid
        WHERE NOT r.weekly AND NOT i.inhdetachpending
    UNION ALL SELECT what || ' belongs to ' || pg_get_userbyid(proowner) || CASE WHEN prosecdef THEN ', runs as its owner' ELSE '' END FROM fns
    UNION ALL SELECT a.what || ' gives ' || CASE x.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END || ' ' || x.privilege_type
        || CASE WHEN x.is_grantable THEN ' with the right to pass it on' ELSE '' END
        FROM acls AS a, aclexplode(a.acl) AS x WHERE x.grantee <> a.owner AND x.privilege_type <> 'CONNECT'
    UNION ALL SELECT 'the database belongs to ' || pg_get_userbyid(datdba) FROM db
    UNION ALL SELECT 'elsewhere: ' || COALESCE(pg_describe_object(o.classid, o.objid, o.sub), 'something dropped just now') || ' gives PUBLIC ' || x.privilege_type
        FROM outside AS o, aclexplode(o.acl) AS x
        WHERE x.grantee = 0 AND NOT (o.classid = 'pg_namespace'::regclass AND x.privilege_type = 'USAGE'
                AND o.objid NOT IN (SELECT objid FROM receipt WHERE classid = 'pg_namespace'::regclass))
            AND NOT EXISTS (SELECT 1 FROM pg_init_privs AS i, aclexplode(i.initprivs) AS y
                WHERE i.classoid = o.classid AND i.objoid = o.objid AND i.objsubid = o.sub AND y.grantee = 0 AND y.privilege_type = x.privilege_type)
    UNION ALL SELECT 'elsewhere: ' || COALESCE(pg_describe_object(d.classid, d.objid, d.objsubid), 'something dropped just now')
        || CASE d.deptype WHEN 'o' THEN ' belongs to ' ELSE ' is granted to ' END || pg_get_userbyid(d.refobjid)
        FROM pg_shdepend AS d
        WHERE d.refclassid = 'pg_authid'::regclass AND d.dbid IN (0, (SELECT oid FROM db)) AND d.deptype IN ('o', 'a')
            AND d.refobjid IN (SELECT r.oid FROM pg_roles AS r
                WHERE r.rolname IN ('kypost_owner', 'kypost_sysfn', 'kypost', 'kypost_system', 'kypost_receiving', 'kypost_purge'))
            AND d.classid NOT IN ('pg_database'::regclass, 'pg_auth_members'::regclass)
            AND NOT (d.classid = 'pg_namespace'::regclass AND d.objid IN (SELECT oid FROM ours))
            AND NOT (d.classid = 'pg_class'::regclass AND d.objid IN (SELECT oid FROM rels))
            AND NOT (d.classid = 'pg_proc'::regclass AND d.objid IN (SELECT p.oid FROM pg_proc AS p JOIN ours AS o ON o.oid = p.pronamespace))
            AND NOT (d.deptype = 'a' AND d.objsubid = 0 AND pg_get_userbyid(d.refobjid) = 'kypost_system' AND 'read' = ALL (
                SELECT CASE WHEN x.privilege_type IN ('USAGE', 'SELECT') AND NOT x.is_grantable THEN 'read' ELSE 'more' END
                FROM receipt AS t, aclexplode(t.acl) AS x WHERE t.classid = d.classid AND t.objid = d.objid AND x.grantee = d.refobjid)
                AND (d.classid, d.objid) IN (SELECT classid, objid FROM receipt)
                AND NOT EXISTS (SELECT 1 FROM receipt AS t JOIN pg_roles AS r ON r.oid = t.owner WHERE NOT r.rolsuper
                    AND (r.rolcanlogin OR EXISTS (SELECT 1 FROM pg_auth_members AS m WHERE m.roleid = r.oid)
                        OR EXISTS (SELECT 1 FROM pg_stat_activity AS s WHERE s.usesysid = r.oid)))
                AND NOT EXISTS (SELECT 1 FROM pg_shdepend AS p JOIN pg_roles AS r ON r.oid = p.refobjid
                    WHERE p.refclassid = 'pg_authid'::regclass AND p.dbid = (SELECT oid FROM db) AND p.deptype = 'o'
                        AND p.classid NOT IN ('pg_class'::regclass, 'pg_namespace'::regclass)
                        AND NOT (p.classid = 'pg_proc'::regclass AND EXISTS (SELECT 1 FROM pg_proc AS f JOIN pg_namespace AS n ON n.oid = f.pronamespace
                            WHERE f.oid = p.objid AND n.nspname = 'kypost_receipt' AND f.proowner = n.nspowner
                                AND f.proname || '(' || oidvectortypes(f.proargtypes) || ')' IN ('lock_keys(boolean)', 'key_lock_id(text)',
                                    'maintain_keys()', 'register_key(text, bytea)', 'lease_key(text, bytea, boolean)', 'revoke_key(text)',
                                    'contain_signers(text, timestamp with time zone)')))
                        AND NOT r.rolsuper AND r.rolname NOT IN ('kypost_owner', 'kypost_sysfn')))
    UNION ALL SELECT 'policy ' || p.polname || ' on ' || r.what || CASE WHEN p.polpermissive THEN '' ELSE ', restrictive' END
        || ', for ' || p.polcmd::text || ' to ' || (SELECT string_agg(CASE m WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(m) END, ', ' ORDER BY m) FROM unnest(p.polroles) AS m)
        || ': ' || md5(concat_ws(' check ', pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid)))
        FROM pg_policy AS p JOIN rels AS r ON r.oid = p.polrelid
$fn$;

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
    ('kypost_catalog', 'releases', 'select', NULL),
    ('kypost_catalog', 'commit_marks', 'dml', NULL),
    ('kypost_catalog', 'devices', 'select', NULL),
    ('kypost_catalog', 'devices_unlisted', 'select', NULL),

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
    ('kypost_ingress', 'org_block_audit', 'rls_once', 'ORG(org)'),
    ('kypost_ingress', 'forward_jobs', 'rls', 'ORG(org)'),
    ('kypost_ingress', 'forward_destinations', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_settings', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_audit', 'rls_once', 'USR(owner)'),
    ('kypost_ingress', 'forward_confirmation_admissions', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_attempts', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_arrivals', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_receipts', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_redirect_arrivals', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'forward_redirect_grants', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'calendar_keys', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'calendar_parts', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'calendar_invitations', 'rls', 'USR(owner)'),
    ('kypost_ingress', 'calendar_missed', 'rls', 'USR(owner)'),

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
    ('kypost_state', 'domain_messages', 'rls', 'message_id IN (SELECT m.message_id FROM kypost_state.ses_messages AS m)'),
    ('kypost_state', 'calendar_sealed_sends', 'rls', 'USR(user_id)'),
    ('kypost_state', 'calendar_open_invites', 'rls', 'USR(user_id)'),
    ('kypost_state', 'calendar_invite_counts', 'rls', 'USR(user_id)'),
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
    ('kypost_state', 'domain_send_ledger', 'dml', NULL),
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
    ('kypost_tenancy', 'org_poll', 'select', NULL),
    ('kypost_tenancy', 'foreign_orgs', 'select', NULL),
    ('kypost_tenancy', 'receiving_gateways', 'select', NULL),
    ('kypost_tenancy', 'sender_blocks', 'select', NULL),
    ('kypost_tenancy', 'sender_evidence', 'select', NULL),
    ('kypost_tenancy', 'send_domains', 'select', NULL),
    ('kypost_tenancy', 'mail_domains', 'rls_ro', 'ORG(org_id)'),
    ('kypost_tenancy', 'mail_domain_poll', 'select', NULL),
    ('kypost_tenancy', 'mail_domain_labels', 'rls_ro', 'ORG(org_id)'),
    ('kypost_tenancy', 'mail_domain_keys', 'rls_ro', 'ORG(org_id)'),
    ('kypost_tenancy', 'mail_domain_holds', 'rls_ro', 'domain IN (SELECT d.domain FROM kypost_tenancy.mail_domains AS d)'),
    ('kypost_tenancy', 'org_storage', 'select', NULL),
    ('kypost_tenancy', 'masked_creations', 'select', NULL),
    ('kypost_tenancy', 'key_lookups', 'rls', 'ORG(org_id)'),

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
                                        'kypost_volumes', 'kypost_native_authority', 'kypost_cloudflare'];
    v_missing TEXT;
    t record;
BEGIN
    SELECT pg_catalog.string_agg(s, ', ') INTO v_missing
    FROM pg_catalog.unnest(v_required) AS s
    WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n WHERE n.nspname = s);
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION 'fixed schemas missing: %', v_missing;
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
        EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA %I FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn', t.nsp);
        EXECUTE pg_catalog.format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn', t.nsp);
        EXECUTE pg_catalog.format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn', t.nsp);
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
            EXECUTE pg_catalog.format('CREATE POLICY tenant_iso ON %I.%I FOR ALL TO kypost USING (%s) WITH CHECK (%s)',
                t.nsp, t.rel, t.pred, t.pred);
            IF t.nsp = 'kypost_ingress' THEN
                -- The receiving workload owns ingress and keeps full access.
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
CREATE POLICY platform_read ON kypost_volumes.documents FOR SELECT TO kypost
    USING (owner IS NULL AND pg_catalog.lower(pg_catalog.split_part(path, '/', 1)) NOT IN ('users', 'mailboxes', 'pickup'));
-- The table's own CHECK already refuses an empty, absolute or trailing-slash
-- path, an empty segment and a . or .. segment. This one limits the first
-- segment to ASCII letters, digits and ._@+=,~- (no percent or other
-- encoding, no look-alike characters) and refuses a case variant of a
-- reserved one, so the policy's spelling is the only one stored.
DO $docpath$
BEGIN
    ALTER TABLE kypost_volumes.documents DROP CONSTRAINT IF EXISTS documents_reserved_segment;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                   WHERE conrelid = 'kypost_volumes.documents'::pg_catalog.regclass AND conname = 'documents_first_segment') THEN
        ALTER TABLE kypost_volumes.documents ADD CONSTRAINT documents_first_segment
            CHECK (pg_catalog.split_part(path, '/', 1) ~ '^[A-Za-z0-9._@+=,~-]+$'
                   AND (pg_catalog.lower(pg_catalog.split_part(path, '/', 1)) NOT IN ('users', 'mailboxes', 'pickup')
                        OR pg_catalog.split_part(path, '/', 1) IN ('users', 'mailboxes', 'pickup')));
    END IF;
END
$docpath$;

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
-- The audits are only added to: #26 to #28 delete from them.
REVOKE UPDATE, DELETE ON kypost_ingress.org_block_audit, kypost_ingress.forward_audit FROM kypost_receiving;
-- An erasure takes a person's records in batches (#28); org_block_audit's key begins with its own.
CREATE INDEX IF NOT EXISTS forward_audit_owner ON kypost_ingress.forward_audit (owner);
GRANT USAGE ON ALL SEQUENCES IN SCHEMA kypost_ingress TO kypost_receiving;
-- The mark an accepted message's transaction leaves (pgdialect.Settled).
GRANT USAGE ON SCHEMA kypost_catalog TO kypost_receiving;
GRANT INSERT ON kypost_catalog.commit_marks TO kypost_receiving;

-- Purge workload: only the three purge functions (granted in 09).
GRANT USAGE ON SCHEMA kypost_tenancy, kypost_mail, kypost_user_state TO kypost_purge;

-- #13 and #14 (PR 3b): the bootstrap resolvers. A request that carries only a
-- session token, or only a sign-in identity, has no capability yet. Each
-- resolver first checks a proof (verify_proof below) that the caller holds
-- the scope key, which the runtime holds and the kypost role cannot read,
-- so SQL run as kypost alone cannot name an identity and bind it. It then
-- looks the key up, and only when exactly one org-bound row matches does it
-- bind the transaction to that row's scope (bind_capability below) and
-- return the opaque (org, scope), nothing else. A missing, wrong or expired
-- proof, an unknown key, an expired session, an account without an org
-- binding and a key matching more than one row all return no row and bind
-- nothing. They are defined here, after the fixed tables are checked.

-- Each lookup key is unique, so a resolver's single row is the only one; a
-- database missing one of these keys is refused.
DO $uniq$
DECLARE
    t record;
BEGIN
    FOR t IN SELECT * FROM (VALUES
        ('kypost_state', 'sessions', ARRAY['token_hash']),
        ('kypost_volumes', 'accounts', ARRAY['username']),
        ('kypost_volumes', 'accounts', ARRAY['issuer', 'subject']),
        ('kypost_tenancy', 'user_orgs', ARRAY['user_id']),
        -- The dispatch resolvers (#17, #18, PR 3c).
        ('kypost_native_authority', 'addresses', ARRAY['address']),
        ('kypost_native_authority', 'mailboxes', ARRAY['id']),
        ('kypost_tenancy', 'subject_orgs', ARRAY['issuer', 'subject']),
        ('kypost_state', 'ses_messages', ARRAY['message_id']),
        ('kypost_state', 'ses_message_aliases', ARRAY['message_id'])
    ) AS v(nsp, rel, cols) LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_index AS i
            WHERE i.indrelid = (pg_catalog.quote_ident(t.nsp) || '.' || pg_catalog.quote_ident(t.rel))::pg_catalog.regclass
              AND i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL
              AND (SELECT pg_catalog.array_agg(a.attname::TEXT ORDER BY k.ord)
                   FROM pg_catalog.unnest(i.indkey::SMALLINT[]) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute AS a ON a.attrelid = i.indrelid AND a.attnum = k.attnum) = t.cols) THEN
            RAISE EXCEPTION 'shared_v2: %.% needs a unique key on (%)', t.nsp, t.rel, pg_catalog.array_to_string(t.cols, ', ');
        END IF;
    END LOOP;
END
$uniq$;

-- bind_capability signs (kind, org, entity) with the newest usable scope key
-- and sets the transaction-local capability, exactly as the Go signer does
-- (dbbackend.bindSQL; same MAC input as kypost_rls.capability, 55 s expiry).
-- It is SECURITY INVOKER and executable only by kypost_sysfn, so only the
-- bootstrap resolvers reach it, each for the one row it resolved. A
-- transaction that already holds a capability for another (org, entity),
-- or one that no longer verifies, is refused.
CREATE OR REPLACE FUNCTION kypost_rls.bind_capability(p_kind TEXT, p_org TEXT, p_entity TEXT)
RETURNS VOID
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_exp    BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.transaction_timestamp()))::BIGINT + 55;
    v_kid    SMALLINT;
    v_ipad   BYTEA;
    v_opad   BYTEA;
    v_kb     BYTEA := pg_catalog.convert_to(p_kind, 'UTF8');
    v_ob     BYTEA := pg_catalog.convert_to(p_org, 'UTF8');
    v_eb     BYTEA := pg_catalog.convert_to(p_entity, 'UTF8');
    v_org    TEXT;
    v_entity TEXT;
BEGIN
    IF p_kind IS NULL OR p_kind NOT IN ('scope', 'mailbox')
       OR pg_catalog.length(v_ob) NOT BETWEEN 1 AND 255 OR pg_catalog.length(v_eb) NOT BETWEEN 1 AND 255 THEN
        RAISE EXCEPTION 'shared_v2: invalid capability' USING ERRCODE = '22023';
    END IF;
    IF COALESCE(pg_catalog.current_setting('kypost.cap_sig', true), '') <> '' THEN
        SELECT c.org_id, c.entity_id INTO v_org, v_entity
        FROM kypost_rls.capability(ARRAY['org', 'scope', 'mailbox']) AS c;
        IF v_org IS DISTINCT FROM p_org OR v_entity IS DISTINCT FROM p_entity THEN
            RAISE EXCEPTION 'shared_v2: the transaction holds another capability' USING ERRCODE = '42501';
        END IF;
    END IF;
    SELECT k.key_id, k.ipad, k.opad INTO v_kid, v_ipad, v_opad
    FROM kypost_rls.scope_keys AS k
    WHERE k.active
      AND (k.expires_at = 0 OR pg_catalog.to_timestamp(k.expires_at::DOUBLE PRECISION) > pg_catalog.statement_timestamp())
    ORDER BY k.key_id DESC
    LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'shared_v2: no usable scope key' USING ERRCODE = '55000';
    END IF;
    PERFORM pg_catalog.set_config('kypost.cap_kind', p_kind, true),
        pg_catalog.set_config('kypost.org_id', p_org, true),
        pg_catalog.set_config('kypost.entity_id', p_entity, true),
        pg_catalog.set_config('kypost.cap_exp', v_exp::TEXT, true),
        pg_catalog.set_config('kypost.cap_sig', v_kid::TEXT || '.' || pg_catalog.encode(pg_catalog.sha256(v_opad || pg_catalog.sha256(v_ipad
            || '\x7631'::BYTEA
            || pg_catalog.int4send(pg_catalog.length(v_kb)) || v_kb
            || pg_catalog.int4send(pg_catalog.length(v_ob)) || v_ob
            || pg_catalog.int4send(pg_catalog.length(v_eb)) || v_eb
            || pg_catalog.int8send(v_exp)
            || pg_catalog.int2send(v_kid))), 'hex'), true);
END
$fn$;

-- verify_proof checks a resolver proof "<kid>.<hex mac>": HMAC-SHA-256
-- under scope key kid, active and unexpired, of
--   int4_be(len(label)) || label || for each field int4_be(len) || field
--   || int8_be(exp) || int2_be(kid)
-- (dbbackend.proofInput; the 4-byte length prefix keeps it apart from a
-- capability's 'v1' MAC input). exp, unix seconds, must lie within
-- [now, now + 30 s]: the statement's time, so an open transaction does not
-- keep an old proof alive. The comparison is constant time. SECURITY INVOKER and executable only by kypost_sysfn, so only the
-- resolvers reach it. Anything malformed is false.
CREATE OR REPLACE FUNCTION kypost_rls.verify_proof(p_label TEXT, p_fields TEXT[], p_exp BIGINT, p_proof TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_now  TIMESTAMPTZ := pg_catalog.statement_timestamp();
    v_kid  INTEGER;
    v_ipad BYTEA;
    v_opad BYTEA;
    v_b    BYTEA;
    v_msg  BYTEA;
    v_want BYTEA;
    v_mac  BYTEA;
    v_f    TEXT;
    v_diff INTEGER := 0;
BEGIN
    IF p_label IS NULL OR p_fields IS NULL OR pg_catalog.array_position(p_fields, NULL) IS NOT NULL
       OR p_exp IS NULL OR p_proof IS NULL OR p_proof !~ '^[0-9]{1,5}\.[0-9a-f]{64}$'
       OR p_exp < 0 OR p_exp > 999999999999 THEN
        RETURN false;
    END IF;
    IF pg_catalog.to_timestamp(p_exp::DOUBLE PRECISION) < v_now
       OR pg_catalog.to_timestamp(p_exp::DOUBLE PRECISION) > v_now + INTERVAL '30 seconds' THEN
        RETURN false;
    END IF;
    v_kid := pg_catalog.split_part(p_proof, '.', 1)::INTEGER;
    IF v_kid < 1 OR v_kid > 32767 THEN
        RETURN false;
    END IF;
    SELECT k.ipad, k.opad INTO v_ipad, v_opad
    FROM kypost_rls.scope_keys AS k
    WHERE k.key_id = v_kid::SMALLINT
      AND k.active
      AND (k.expires_at = 0 OR pg_catalog.to_timestamp(k.expires_at::DOUBLE PRECISION) > pg_catalog.statement_timestamp());
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    v_b := pg_catalog.convert_to(p_label, 'UTF8');
    v_msg := pg_catalog.int4send(pg_catalog.length(v_b)) || v_b;
    FOREACH v_f IN ARRAY p_fields LOOP
        v_b := pg_catalog.convert_to(v_f, 'UTF8');
        v_msg := v_msg || pg_catalog.int4send(pg_catalog.length(v_b)) || v_b;
    END LOOP;
    v_msg := v_msg || pg_catalog.int8send(p_exp) || pg_catalog.int2send(v_kid::SMALLINT);
    v_want := pg_catalog.sha256(v_opad || pg_catalog.sha256(v_ipad || v_msg));
    v_mac := pg_catalog.decode(pg_catalog.split_part(p_proof, '.', 2), 'hex');
    FOR i IN 0..31 LOOP
        v_diff := v_diff | (pg_catalog.get_byte(v_want, i) # pg_catalog.get_byte(v_mac, i));
    END LOOP;
    RETURN v_diff = 0;
END
$fn$;

DROP FUNCTION IF EXISTS kypost_state.sys_resolve_session(TEXT);
CREATE OR REPLACE FUNCTION kypost_state.sys_resolve_session(p_token_hash TEXT, p_exp BIGINT, p_proof TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_n BIGINT;
BEGIN
    IF NOT COALESCE(kypost_rls.verify_proof('session-v1', ARRAY[p_token_hash], p_exp, p_proof), false) THEN
        RETURN;
    END IF;
    SELECT pg_catalog.count(*), pg_catalog.min(o.org_id), pg_catalog.min(s.user_id) INTO v_n, org_id, scope_id
    FROM kypost_state.sessions AS s
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = s.user_id
    WHERE s.token_hash = p_token_hash
      AND s.expires_at > pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()) * 1000)::BIGINT;
    IF v_n <> 1 THEN
        RETURN;
    END IF;
    PERFORM kypost_rls.bind_capability('scope', org_id, scope_id);
    RETURN NEXT;
END
$fn$;

-- A sign-in names (issuer, subject), or a username when the issuer is ''.
-- p_kind is the capability to bind: 'scope' for the account, or 'mailbox'
-- for its primary mailbox, whose ID is the account's.
DROP FUNCTION IF EXISTS kypost_volumes.sys_resolve_login(TEXT, TEXT, TEXT);
DROP FUNCTION IF EXISTS kypost_volumes.sys_resolve_login(TEXT, TEXT, TEXT, TEXT);
CREATE OR REPLACE FUNCTION kypost_volumes.sys_resolve_login(p_issuer TEXT, p_subject TEXT, p_username TEXT, p_kind TEXT,
    p_exp BIGINT, p_proof TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_n BIGINT;
BEGIN
    IF NOT COALESCE(kypost_rls.verify_proof('login-v1', ARRAY[p_issuer, p_subject, p_username, p_kind], p_exp, p_proof), false) THEN
        RETURN;
    END IF;
    SELECT pg_catalog.count(*), pg_catalog.min(o.org_id), pg_catalog.min(a.id) INTO v_n, org_id, scope_id
    FROM kypost_volumes.accounts AS a
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = a.id
    WHERE (p_issuer <> '' AND a.issuer = p_issuer AND a.subject = p_subject)
       OR (p_issuer = '' AND p_username <> '' AND a.username = p_username);
    IF v_n <> 1 THEN
        RETURN;
    END IF;
    PERFORM kypost_rls.bind_capability(p_kind, org_id, scope_id);
    RETURN NEXT;
END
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

-- #25 to #27: the retention of records of who did what, across tenants, at most
-- p_limit rows a call and never over 1,000. One table each, so that a lock on one
-- can't keep the others. The cutoffs are fixed and the clock is the
-- database's, so no caller can expire a row early.
--
-- #25: the administrators' audit (kypost_state.backup_audit), 24 hours. "at" is
-- UTC RFC 3339 text of one length, so it compares as text; anything else in it
-- has no usable age and goes.
CREATE OR REPLACE FUNCTION kypost_state.sys_expire_backup_audit(p_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_cutoff TEXT := pg_catalog.to_char((pg_catalog.statement_timestamp() - INTERVAL '24 hours') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
    v_n BIGINT;
BEGIN
    DELETE FROM kypost_state.backup_audit AS a WHERE a.id IN (
        SELECT x.id FROM kypost_state.backup_audit AS x
        WHERE x.at COLLATE "C" < v_cutoff COLLATE "C"
           OR x.at !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
        ORDER BY x.id LIMIT LEAST(GREATEST(p_limit, 0), 1000));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n;
END
$fn$;

-- #26: the organizations' sender-block audit, 24 hours.
CREATE OR REPLACE FUNCTION kypost_ingress.sys_expire_org_block_audit(p_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_cutoff BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT - 86400;
    v_n BIGINT;
BEGIN
    DELETE FROM kypost_ingress.org_block_audit AS a WHERE a.ctid = ANY (ARRAY(
        SELECT x.ctid FROM kypost_ingress.org_block_audit AS x WHERE x.at < v_cutoff
        LIMIT LEAST(GREATEST(p_limit, 0), 1000)));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n;
END
$fn$;

-- #27: the forwarding audit, 30 days.
CREATE OR REPLACE FUNCTION kypost_ingress.sys_expire_forward_audit(p_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_cutoff BIGINT := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT - 2592000;
    v_n BIGINT;
BEGIN
    DELETE FROM kypost_ingress.forward_audit AS a WHERE a.ctid = ANY (ARRAY(
        SELECT x.ctid FROM kypost_ingress.forward_audit AS x WHERE x.changed < v_cutoff
        LIMIT LEAST(GREATEST(p_limit, 0), 1000)));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n;
END
$fn$;

-- #28: what the two ingress audits hold on the people of a signed erasure, and of an
-- organization's all that names it. Only the order's own entries count. One call takes at most
-- p_limit rows, never over 1,000, and returns how many it found: the caller commits each and goes
-- on until one finds none. A row that another server deletes meanwhile counts as found, so
-- neither of two stops early.
CREATE OR REPLACE FUNCTION kypost_ingress.sys_purge_audits(p_org_id TEXT, p_subject TEXT, p_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_limit INTEGER := LEAST(GREATEST(p_limit, 0), 1000);
    v_users TEXT[];
    v_rows  TID[];
    v_n     BIGINT;
BEGIN
    PERFORM 1 FROM kypost_tenancy.org_purges AS p
    WHERE p.org_id = p_org_id AND p.subject = p_subject AND p.auth_order_hash IS NOT NULL
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no authorized purge for this scope' USING ERRCODE = '42501';
    END IF;
    SELECT COALESCE(pg_catalog.array_agg(m.id), '{}') INTO v_users FROM kypost_tenancy.org_purge_members AS m
    WHERE m.org_id = p_org_id AND m.subject = p_subject AND m.kind = 'user';
    v_rows := ARRAY(SELECT x.ctid FROM kypost_ingress.org_block_audit AS x
        WHERE x.org = p_org_id AND (p_subject = '' OR x.account = ANY (v_users)) LIMIT v_limit);
    DELETE FROM kypost_ingress.org_block_audit AS a WHERE a.ctid = ANY (v_rows);
    v_n := pg_catalog.cardinality(v_rows);
    v_rows := ARRAY(SELECT x.ctid FROM kypost_ingress.forward_audit AS x
        WHERE x.owner = ANY (v_users) LIMIT v_limit - v_n);
    DELETE FROM kypost_ingress.forward_audit AS a WHERE a.ctid = ANY (v_rows);
    RETURN v_n + pg_catalog.cardinality(v_rows);
END
$fn$;

-- #17 and #18 (PR 3c): the dispatch resolvers. Local delivery and
-- out-of-office hold only an address, and relay feedback only the relay's
-- message ID; each returns the opaque (org, owner) to sign a capability for,
-- and nothing else. Unknown, inactive and unbound keys all return no row, as
-- does a key matching more than one (the keys are unique: $uniq$ above).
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
    SELECT pg_catalog.min(o.org_id), pg_catalog.min(m.id)
    FROM kypost_native_authority.addresses AS a
    JOIN kypost_native_authority.mailboxes AS m ON m.id = a.mailbox
    JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = m.issuer AND o.subject = m.subject
    WHERE a.address = COALESCE(
            (SELECT x.address FROM kypost_native_authority.addresses AS x WHERE x.address = p_address),
            (SELECT x.address FROM kypost_native_authority.addresses AS x WHERE x.address = p_base))
      AND a.state = 'active' AND m.state = 'active'
    HAVING pg_catalog.count(*) = 1
$fn$;

-- A relay message ID resolves as recorded, else through its alias
-- (state.resolveSESMessage); the owner's org is its binding, not the row's.
CREATE OR REPLACE FUNCTION kypost_state.sys_resolve_relay_message(p_message_id TEXT)
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT pg_catalog.min(o.org_id), pg_catalog.min(m.user_id)
    FROM kypost_state.ses_messages AS m
    JOIN kypost_tenancy.user_orgs AS o ON o.user_id = m.user_id
    WHERE m.message_id = COALESCE(
            (SELECT x.message_id FROM kypost_state.ses_messages AS x WHERE x.message_id = p_message_id),
            (SELECT a.canonical_id FROM kypost_state.ses_message_aliases AS a WHERE a.message_id = p_message_id))
    HAVING pg_catalog.count(*) = 1
$fn$;

-- #19 (PR 4b): the active mailboxes whose rows may sit below their active
-- threading-token version, as a keyset page on (org, mailbox) after
-- (p_after_org, p_after_mailbox), like #4. It returns only the pair, at most
-- 1,000 per call whatever p_limit asks; the backfill itself runs under each
-- mailbox's own capability. It spans orgs as the other sweep discovery
-- functions do: the runtime role runs the sweep for every org it serves, and
-- learns nothing from a pair but that the mailbox has rows to rewrite.
CREATE OR REPLACE FUNCTION kypost_mail.sys_thread_backfill_mailboxes(p_after_org TEXT, p_after_mailbox TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT b.org_id, b.mailbox_id
    FROM kypost_mail.mailboxes AS b
    WHERE b.thread_ver_done < b.active_thread_key_ver AND b.status = 'active'
      AND (b.org_id, b.mailbox_id) > (p_after_org, p_after_mailbox)
    ORDER BY 1, 2
    LIMIT LEAST(GREATEST(p_limit, 0), 1000)
$fn$;

-- #20 (Part B, spec §3.2): the unsettled mailboxes (dirty_seq > settled_seq)
-- with the dirty_seq to settle at, oldest first, as a keyset page on
-- (dirty_seq, org, mailbox) over the partial index mailbox_dirty_unsettled.
-- It returns only the pair and the sequence, at most 1,000 rows a call
-- whatever p_limit asks; the pass and the settle run under each mailbox's own
-- capability. It spans orgs as the other sweep discovery functions do: the
-- runtime role's poller serves every org of its cell.
CREATE OR REPLACE FUNCTION kypost_mail.sys_unsettled_mailboxes(p_after_seq BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INTEGER)
RETURNS TABLE (org_id TEXT, mailbox_id TEXT, dirty_seq BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT d.org_id, d.mailbox_id, d.dirty_seq
    FROM kypost_mail.mailbox_dirty AS d
    WHERE d.dirty_seq > d.settled_seq
      AND (d.dirty_seq, d.org_id, d.mailbox_id) > (p_after_seq, p_after_org, p_after_mailbox)
    ORDER BY d.dirty_seq, d.org_id, d.mailbox_id
    LIMIT LEAST(GREATEST(p_limit, 0), 1000)
$fn$;

-- What releasing a restored cell needs to know of every mailbox: that its
-- message references are the ones the restore left it with, and that nothing
-- of the backup is still waiting to be sent. Purged ones have no storage.
CREATE OR REPLACE FUNCTION kypost_mail.sys_restored_mailboxes()
RETURNS TABLE (mailbox_id TEXT, ref_gen_token TEXT, waiting BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT b.mailbox_id, b.ref_gen_token,
           (SELECT pg_catalog.count(*) FROM kypost_mail.outbox_deliveries AS d
            WHERE d.org_id = b.org_id AND d.mailbox_id = b.mailbox_id AND d.state IN ('queued', 'retryable'))
    FROM kypost_mail.mailboxes AS b
    WHERE b.status <> 'purged'
$fn$;

-- And of every account's state: how many paired devices and notification
-- targets are from before the restore (p_before, RFC 3339 in UTC).
CREATE OR REPLACE FUNCTION kypost_user_state.sys_restored_left(p_before TEXT)
RETURNS TABLE (devices BIGINT, targets BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
    SELECT (SELECT pg_catalog.count(*) FROM kypost_user_state.native_devices AS d WHERE d.registered_at < p_before),
           (SELECT pg_catalog.count(*) FROM kypost_user_state.notifications AS n WHERE n.updated_at < p_before)
$fn$;
