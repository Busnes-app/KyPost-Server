-- Ownership and function ACLs, normalized last so every run converges.
-- kypost_owner owns every schema, table, sequence and trigger function;
-- kypost_sysfn owns only the capability verifiers, binder and proof check,
-- the signature checks and the SECURITY DEFINER functions (system, purge,
-- bootstrap resolvers) but one: kypost_owner owns
-- sys_rotate_decision_partitions.
-- EXECUTE is revoked from PUBLIC on every function and granted back only
-- where the spec allows it.
DO $own$
DECLARE
    v_schemas CONSTANT TEXT[] := ARRAY['kypost_rls', 'kypost_mail', 'kypost_user_state', 'kypost_catalog',
        'kypost_state', 'kypost_ingress', 'kypost_tenancy', 'kypost_volumes', 'kypost_native_authority',
        'kypost_cloudflare'];
    t record;
BEGIN
    FOR t IN SELECT n.nspname FROM pg_catalog.pg_namespace AS n WHERE n.nspname = ANY (v_schemas) LOOP
        EXECUTE pg_catalog.format('ALTER SCHEMA %I OWNER TO kypost_owner', t.nspname);
        EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', t.nspname);
    END LOOP;
    FOR t IN
        SELECT n.nspname, c.relname, c.relkind
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY (v_schemas) AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
          AND pg_catalog.pg_get_userbyid(c.relowner) <> 'kypost_owner'
          -- Sequences owned by a column move with their table.
          AND NOT (c.relkind = 'S' AND EXISTS (
              SELECT 1 FROM pg_catalog.pg_depend AS d
              WHERE d.objid = c.oid AND d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.deptype IN ('a', 'i')))
        ORDER BY c.relkind = 'S', 1, 2
    LOOP
        IF t.relkind = 'S' THEN
            EXECUTE pg_catalog.format('ALTER SEQUENCE %I.%I OWNER TO kypost_owner', t.nspname, t.relname);
        ELSE
            EXECUTE pg_catalog.format('ALTER TABLE %I.%I OWNER TO kypost_owner', t.nspname, t.relname);
        END IF;
    END LOOP;
    FOR t IN
        SELECT p.oid::pg_catalog.regprocedure AS fn, p.prosecdef, p.proname, n.nspname
        FROM pg_catalog.pg_proc AS p
        JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
        WHERE n.nspname = ANY (v_schemas)
    LOOP
        IF t.nspname = 'kypost_user_state' AND t.proname = 'sys_rotate_decision_partitions' THEN
            -- Partition DDL needs the table's owner (07_sysfn.sql #11).
            EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO kypost_owner', t.fn);
        ELSIF t.prosecdef OR (t.nspname = 'kypost_rls' AND (t.proname IN ('capability', 'bind_capability', 'verify_proof') OR t.proname LIKE 'ed\_%' OR t.proname IN ('ed25519_verify', 'slhdsa_verify_internal'))) THEN
            EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO kypost_sysfn', t.fn);
        ELSE
            EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO kypost_owner', t.fn);
            EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM kypost_sysfn', t.fn);
        END IF;
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge', t.fn);
    END LOOP;
    EXECUTE pg_catalog.format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn', pg_catalog.current_database());
    EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO kypost, kypost_system, kypost_receiving, kypost_purge', pg_catalog.current_database());
END
$own$;

-- kypost_sysfn: explicit minimal DML for its functions. No CREATE, ALTER,
-- DROP or TRUNCATE anywhere; no SELECT on messages.subject or
-- message_bodies.raw (column-level grants on the two body-bearing tables).
GRANT USAGE ON SCHEMA kypost_rls, kypost_mail, kypost_user_state, kypost_tenancy TO kypost_sysfn;
GRANT SELECT ON kypost_rls.scope_keys, kypost_rls.purge_verify_keys, kypost_rls.database_id TO kypost_sysfn;
GRANT SELECT, INSERT ON kypost_rls.purge_nonces TO kypost_sysfn;
GRANT SELECT, INSERT ON kypost_tenancy.org_purges, kypost_tenancy.org_purge_members TO kypost_sysfn;
-- sys_purge_* lock the authorizing row FOR SHARE, which PostgreSQL gates on
-- UPDATE. forbid_purge_regression lets state move forward and
-- auth_order_hash be set once (sys_authorize_purge adopting a legacy row).
GRANT UPDATE (state, auth_order_hash) ON kypost_tenancy.org_purges TO kypost_sysfn;
-- sys_purge_list lists what an erasure covers from these rows.
GRANT USAGE ON SCHEMA kypost_volumes TO kypost_sysfn;
GRANT SELECT ON kypost_tenancy.subject_orgs TO kypost_sysfn;
-- sys_purge_ledger looks up the tombstone of every address itself.
GRANT SELECT ON kypost_tenancy.address_tombstones TO kypost_sysfn;
GRANT SELECT (id, issuer, subject) ON kypost_volumes.accounts TO kypost_sysfn;
GRANT SELECT (org_id, mailbox_id, id, body_state, expunged_at), DELETE ON kypost_mail.messages TO kypost_sysfn;
GRANT SELECT (org_id, mailbox_id, message_id), DELETE ON kypost_mail.message_bodies TO kypost_sysfn;
GRANT SELECT, DELETE ON
    kypost_mail.mailbox_dirty, kypost_mail.folders, kypost_mail.labels, kypost_mail.changes,
    kypost_mail.incoming_replacements, kypost_mail.shared_reads, kypost_mail.imported, kypost_mail.import_verdicts,
    kypost_mail.receipts, kypost_mail.outbox, kypost_mail.outbox_independent, kypost_mail.outbox_deliveries,
    kypost_mail.outbox_feedback, kypost_mail.bodies, kypost_mail.message_junk_links, kypost_mail.message_junk_fences,
    kypost_mail.mailboxes,
    kypost_user_state.scopes, kypost_user_state.scope_meta, kypost_user_state.decisions, kypost_user_state.processed,
    kypost_user_state.notifications, kypost_user_state.native_devices, kypost_user_state.pull_notifications,
    kypost_user_state.pending_notifications,
    kypost_user_state.deferrals, kypost_user_state.sorter_predictions, kypost_user_state.sorter_corrections,
    kypost_user_state.snoozes, kypost_user_state.ooo_messages, kypost_user_state.ooo_senders,
    kypost_user_state.address_keys, kypost_user_state.masked_addresses
TO kypost_sysfn;
GRANT SELECT, INSERT, DELETE ON kypost_mail.body_tombstones TO kypost_sysfn;
GRANT SELECT, DELETE ON kypost_mail.body_orphans TO kypost_sysfn;
GRANT UPDATE (status, purged_at) ON kypost_mail.mailboxes, kypost_user_state.scopes TO kypost_sysfn;
-- sys_purge_mailbox's deletes fire the shared usage and mailbox_dirty triggers.
GRANT UPDATE (records, payload_bytes) ON kypost_mail.mailboxes TO kypost_sysfn;
GRANT INSERT, UPDATE ON kypost_mail.mailbox_dirty TO kypost_sysfn;
GRANT USAGE ON SEQUENCE kypost_mail.mailbox_dirty_seq TO kypost_sysfn;
-- sys_retire_mailbox_rows keeps a retired message's receipt as its bare
-- delivery key and its change events without the folder; sys_forget_messages
-- leaves its sorting history and queued notifications without who and what.
GRANT UPDATE (envelope, digest, message_id) ON kypost_mail.receipts TO kypost_sysfn;
GRANT UPDATE (folder) ON kypost_mail.changes TO kypost_sysfn;
GRANT UPDATE (sender, sent_to, subject, detail) ON kypost_user_state.decisions TO kypost_sysfn;
GRANT UPDATE (title, body, data) ON kypost_user_state.pull_notifications TO kypost_sysfn;
-- sys_expire_decisions sweeps the default partition by inserted_at.
GRANT SELECT, DELETE ON kypost_user_state.decisions_default TO kypost_sysfn;
-- A decision that goes leaves its mark on the message's deferral (07_sysfn.sql #11, #12).
GRANT UPDATE (reported) ON kypost_user_state.deferrals TO kypost_sysfn;
GRANT EXECUTE ON FUNCTION kypost_user_state.sys_keep_reported(BIGINT) TO kypost_owner;
-- The bootstrap resolvers (#13, #14) read only the columns that map a key to
-- its (org, scope): never session data or an account record.
GRANT USAGE ON SCHEMA kypost_state TO kypost_sysfn;
GRANT SELECT (token_hash, user_id, expires_at) ON kypost_state.sessions TO kypost_sysfn;
GRANT SELECT (username) ON kypost_volumes.accounts TO kypost_sysfn;
GRANT SELECT ON kypost_tenancy.user_orgs TO kypost_sysfn;
-- The ingress prunes (#15, #16) read and delete only expired rows.
GRANT USAGE ON SCHEMA kypost_ingress TO kypost_sysfn;
GRANT SELECT (day), DELETE ON kypost_ingress.mail_block_days TO kypost_sysfn;
GRANT SELECT (expires), DELETE ON kypost_ingress.org_block_requests TO kypost_sysfn;
GRANT SELECT (gateway, delivery, mailbox, destination, expires), DELETE ON kypost_ingress.forward_jobs TO kypost_sysfn;
GRANT SELECT (gateway, id, state) ON kypost_ingress.deliveries TO kypost_sysfn;
GRANT SELECT (gateway, delivery, mailbox, destination, outcome, began), UPDATE (outcome), DELETE ON kypost_ingress.forward_attempts TO kypost_sysfn;
GRANT SELECT (arrived), DELETE ON kypost_ingress.forward_receipts TO kypost_sysfn;
-- The audit sweeps (#25 to #27) read a row's age, and an erasure (#28) whose it is. The two
-- without an ID are swept by ctid, a system column, so theirs is a grant on the table.
GRANT SELECT (id, at), DELETE ON kypost_state.backup_audit TO kypost_sysfn;
GRANT SELECT, DELETE ON kypost_ingress.org_block_audit TO kypost_sysfn;
GRANT SELECT, DELETE ON kypost_ingress.forward_audit TO kypost_sysfn;
-- The dispatch resolvers (#17, #18) read only the columns that map a key to
-- its owner.
GRANT USAGE ON SCHEMA kypost_native_authority TO kypost_sysfn;
GRANT SELECT (address, mailbox, state), DELETE ON kypost_native_authority.addresses TO kypost_sysfn;
GRANT SELECT (id, issuer, subject, state, kind), UPDATE (state), DELETE ON kypost_native_authority.mailboxes TO kypost_sysfn;
GRANT SELECT (key, value), DELETE ON kypost_native_authority.meta TO kypost_sysfn;
-- sys_purge_ledger scrubs the rest of a person's ledger rows.
GRANT SELECT (address, mailbox), DELETE ON kypost_native_authority.address_history TO kypost_sysfn;
GRANT SELECT (address), DELETE ON kypost_native_authority.routes_pending TO kypost_sysfn;
GRANT SELECT (issuer, subject), DELETE ON kypost_native_authority.directory_primary_emails TO kypost_sysfn;
GRANT SELECT (issuer, subject), UPDATE (desired_active) ON kypost_native_authority.accounts TO kypost_sysfn;
GRANT SELECT (issuer, subject), UPDATE (resource, active) ON kypost_native_authority.directory TO kypost_sysfn;
GRANT SELECT (message_id, user_id) ON kypost_state.ses_messages TO kypost_sysfn;
GRANT SELECT (message_id, canonical_id) ON kypost_state.ses_message_aliases TO kypost_sysfn;

-- Verifier helpers stay sysfn-only; the three verifiers go to the roles that
-- run under RLS.
GRANT EXECUTE ON FUNCTION
    kypost_rls.verified_mailbox_cap(), kypost_rls.verified_scope_cap(), kypost_rls.verified_org_cap()
TO kypost, kypost_receiving;
GRANT EXECUTE ON FUNCTION
    kypost_mail.sys_org_usage_totals(TEXT[]),
    kypost_mail.sys_pending_outbox_mailboxes(BIGINT, TEXT, TEXT, INTEGER),
    kypost_mail.sys_due_body_tombstones(BIGINT, TEXT, TEXT, INTEGER),
    kypost_mail.sys_missing_bodies(TEXT, TEXT, INTEGER),
    kypost_mail.sys_unfinished_outbox_mailboxes(BIGINT, TEXT, TEXT, INTEGER),
    kypost_user_state.sys_sealed_push_auth(),
    kypost_mail.sys_retire_mailbox_rows(INTEGER),
    kypost_mail.sys_forget_messages(BIGINT[]),
    kypost_user_state.sys_due_snoozes(BIGINT, TEXT, TEXT, INTEGER),
    kypost_user_state.sys_lookup_routing_owner(TEXT, TEXT),
    kypost_user_state.sys_rotate_decision_partitions(),
    kypost_user_state.sys_expire_decisions(BIGINT, INTEGER),
    kypost_state.sys_expire_backup_audit(INTEGER),
    kypost_ingress.sys_expire_org_block_audit(INTEGER),
    kypost_ingress.sys_expire_forward_audit(INTEGER),
    kypost_state.sys_resolve_session(TEXT, BIGINT, TEXT),
    kypost_volumes.sys_resolve_login(TEXT, TEXT, TEXT, TEXT, BIGINT, TEXT),
    kypost_native_authority.sys_resolve_address(TEXT, TEXT),
    kypost_state.sys_resolve_relay_message(TEXT),
    kypost_mail.sys_thread_backfill_mailboxes(TEXT, TEXT, INTEGER),
    kypost_mail.sys_unsettled_mailboxes(BIGINT, TEXT, TEXT, INTEGER),
    kypost_mail.sys_restored_mailboxes(),
    kypost_user_state.sys_restored_left(TEXT),
    kypost_catalog.current_rights()
TO kypost;
-- The ingress prunes run from whichever workload drives receiving.
GRANT EXECUTE ON FUNCTION
    kypost_ingress.sys_prune_mail_blocks(),
    kypost_ingress.sys_prune_forward_jobs()
TO kypost, kypost_receiving;
GRANT EXECUTE ON FUNCTION
    kypost_tenancy.sys_purge_list(TEXT, TEXT, TEXT),
    kypost_tenancy.sys_authorize_purge(BYTEA, SMALLINT, BYTEA, BYTEA),
    kypost_mail.sys_purge_mailbox(TEXT, TEXT),
    kypost_user_state.sys_purge_scope(TEXT, TEXT),
    kypost_native_authority.sys_purge_ledger(TEXT, TEXT, BYTEA, BYTEA),
    kypost_tenancy.sys_advance_purge(TEXT, TEXT, TEXT)
TO kypost_purge;
-- The purge runner asks before it removes the accounts, and has the audits erased.
GRANT EXECUTE ON FUNCTION
    kypost_tenancy.sys_other_orgs(TEXT, TEXT[]),
    kypost_ingress.sys_purge_audits(TEXT, TEXT, INTEGER)
TO kypost_system;
-- An erasure's request names the database it is for.
GRANT USAGE ON SCHEMA kypost_rls, kypost_native_authority TO kypost_purge;
GRANT SELECT ON kypost_rls.database_id TO kypost_purge;
