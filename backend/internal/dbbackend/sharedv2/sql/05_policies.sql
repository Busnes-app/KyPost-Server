-- Spec §4.1 Layer 1 triggers and Layer 2 capability-bound FORCE RLS on the two
-- shared schemas.

-- Layer 1: no UPDATE may move a row to another tenant. Applies to every role,
-- kypost_sysfn (BYPASSRLS) included.
CREATE OR REPLACE FUNCTION kypost_mail.forbid_tenant_rebind()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
    RAISE EXCEPTION 'tenant keys of %.% are immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = '42501';
END
$fn$;

-- One-way lifecycle: pending -> active; into 'purged' only with a live
-- authorized org_purges row naming the entity; 'purged' is terminal.
-- TG_ARGV[0] names the entity column (mailbox_id or scope_id); TG_ARGV[1]
-- is the purge member kind that names it, or absent to use the row's
-- scope_kind. The kind must match: a primary mailbox shares its user's ID.
CREATE OR REPLACE FUNCTION kypost_mail.forbid_status_regression()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_entity TEXT := pg_catalog.to_jsonb(NEW) ->> TG_ARGV[0];
    v_kind   TEXT := COALESCE(TG_ARGV[1], pg_catalog.to_jsonb(NEW) ->> 'scope_kind');
BEGIN
    IF OLD.status = 'purged' THEN
        RAISE EXCEPTION '%.% % is purged; purged is terminal', TG_TABLE_SCHEMA, TG_TABLE_NAME, v_entity
            USING ERRCODE = '42501';
    END IF;
    IF NEW.status = 'pending' THEN
        RAISE EXCEPTION '%.% % cannot return to pending', TG_TABLE_SCHEMA, TG_TABLE_NAME, v_entity
            USING ERRCODE = '42501';
    END IF;
    IF NEW.status = 'purged' AND NOT EXISTS (
        SELECT 1
        FROM kypost_tenancy.org_purges AS p
        JOIN kypost_tenancy.org_purge_members AS m
          ON m.org_id = p.org_id AND m.subject = p.subject
        WHERE p.org_id = NEW.org_id
          AND p.state = 'admission_blocked'
          AND p.auth_order_hash IS NOT NULL
          AND m.kind = v_kind AND m.id = v_entity
    ) THEN
        RAISE EXCEPTION '%.% % has no authorized purge', TG_TABLE_SCHEMA, TG_TABLE_NAME, v_entity
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$fn$;

DO $policies$
DECLARE
    t record;
    v_mbx TEXT := '(org_id, mailbox_id) = (SELECT v.org_id, v.mailbox_id FROM kypost_rls.verified_mailbox_cap() AS v)';
    v_scope TEXT := '(org_id, scope_id) = (SELECT v.org_id, v.scope_id FROM kypost_rls.verified_scope_cap() AS v)';
    v_pred TEXT;
    v_entity TEXT;
BEGIN
    FOR t IN
        SELECT n.nspname, c.relname
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname IN ('kypost_mail', 'kypost_user_state')
          AND c.relkind IN ('r', 'p')
          AND NOT c.relispartition
        ORDER BY 1, 2
    LOOP
        IF t.nspname = 'kypost_mail' THEN
            v_pred := v_mbx;
            v_entity := 'mailbox_id';
        ELSE
            v_pred := v_scope;
            v_entity := 'scope_id';
        END IF;
        EXECUTE pg_catalog.format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', t.nspname, t.relname);
        EXECUTE pg_catalog.format('ALTER TABLE %I.%I FORCE ROW LEVEL SECURITY', t.nspname, t.relname);
        EXECUTE pg_catalog.format('CREATE POLICY tenant_iso ON %I.%I FOR ALL TO kypost USING (%s) WITH CHECK (%s)',
            t.nspname, t.relname, v_pred, v_pred);
        EXECUTE pg_catalog.format(
            'CREATE OR REPLACE TRIGGER forbid_tenant_rebind BEFORE UPDATE OF org_id, %1$I ON %2$I.%3$I FOR EACH ROW
                 WHEN (OLD.org_id IS DISTINCT FROM NEW.org_id OR OLD.%1$I IS DISTINCT FROM NEW.%1$I)
                 EXECUTE FUNCTION kypost_mail.forbid_tenant_rebind()',
            v_entity, t.nspname, t.relname);
    END LOOP;
END
$policies$;

CREATE OR REPLACE TRIGGER forbid_status_regression
    BEFORE UPDATE OF status ON kypost_mail.mailboxes
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION kypost_mail.forbid_status_regression('mailbox_id', 'mailbox');
CREATE OR REPLACE TRIGGER forbid_status_regression
    BEFORE UPDATE OF status ON kypost_user_state.scopes
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION kypost_mail.forbid_status_regression('scope_id');

-- Erasure is final: no role may insert a parent row a recorded purge covers
-- (the whole org, or a member naming the row by kind and ID; signed or
-- legacy). An insert takes the org's purge-admission lock shared and
-- sys_authorize_purge takes it exclusively before its completeness check, so
-- of an insert and an authorization racing on one org, the later one sees the
-- other's commit. Seeing it needs a fresh snapshot per statement, so both
-- sides require READ COMMITTED (ScopedTx always begins at it).
-- ponytail: one lock per org serializes parent inserts against an
-- authorization only; parent inserts never block each other.
CREATE OR REPLACE FUNCTION kypost_mail.forbid_purged_admission()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_entity TEXT := pg_catalog.to_jsonb(NEW) ->> TG_ARGV[0];
    v_kind   TEXT := COALESCE(TG_ARGV[1], pg_catalog.to_jsonb(NEW) ->> 'scope_kind');
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '%.% rows are admitted only at READ COMMITTED', TG_TABLE_SCHEMA, TG_TABLE_NAME
            USING ERRCODE = '42501';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(
        pg_catalog.hashtextextended('kypost-purge-admission/' || NEW.org_id, 0));
    IF EXISTS (
        SELECT 1 FROM kypost_tenancy.org_purges AS p
        WHERE p.org_id = NEW.org_id
          AND (p.subject = '' OR EXISTS (
              SELECT 1 FROM kypost_tenancy.org_purge_members AS m
              WHERE m.org_id = p.org_id AND m.subject = p.subject AND m.kind = v_kind AND m.id = v_entity))
    ) THEN
        RAISE EXCEPTION '%.% % is covered by a recorded purge', TG_TABLE_SCHEMA, TG_TABLE_NAME, v_entity
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$fn$;
CREATE OR REPLACE TRIGGER forbid_purged_admission
    BEFORE INSERT ON kypost_mail.mailboxes
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.forbid_purged_admission('mailbox_id', 'mailbox');
CREATE OR REPLACE TRIGGER forbid_purged_admission
    BEFORE INSERT ON kypost_user_state.scopes
    FOR EACH ROW EXECUTE FUNCTION kypost_mail.forbid_purged_admission('scope_id');

-- Least-privilege runtime DML. Parent / lifecycle-gated tables get no DELETE:
-- their rows leave only through sys_purge_mailbox / sys_purge_scope.
GRANT USAGE ON SCHEMA kypost_mail, kypost_user_state, kypost_rls TO kypost;
GRANT SELECT, INSERT, UPDATE ON
    kypost_mail.mailboxes, kypost_mail.messages, kypost_mail.outbox, kypost_mail.outbox_deliveries,
    kypost_user_state.scopes
TO kypost;
-- Decisions leave only through their retention and an erasure, so their time never changes.
GRANT SELECT, INSERT, UPDATE (subject) ON kypost_user_state.decisions TO kypost;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    kypost_mail.message_bodies, kypost_mail.bodies, kypost_mail.body_tombstones, kypost_mail.body_orphans,
    kypost_mail.folders, kypost_mail.labels, kypost_mail.shared_reads, kypost_mail.import_verdicts,
    kypost_mail.outbox_feedback, kypost_mail.outbox_independent,
    kypost_user_state.scope_meta, kypost_user_state.processed,
    kypost_user_state.notifications, kypost_user_state.native_devices, kypost_user_state.pull_notifications,
    kypost_user_state.pending_notifications, kypost_user_state.deferrals, kypost_user_state.sorter_predictions, kypost_user_state.sorter_corrections,
    kypost_user_state.snoozes, kypost_user_state.ooo_messages, kypost_user_state.ooo_senders
TO kypost;
-- A record of an address key never changes, only whether it is published.
GRANT SELECT, INSERT, DELETE, UPDATE (published) ON kypost_user_state.address_keys TO kypost;
-- Only a masked address's note and state change. DELETE is for one the ledger refused.
GRANT SELECT, INSERT, DELETE, UPDATE (note, state, changed_at) ON kypost_user_state.masked_addresses TO kypost;
GRANT SELECT, INSERT, UPDATE ON
    kypost_mail.mailbox_dirty, kypost_mail.incoming_replacements, kypost_mail.imported, kypost_mail.receipts,
    kypost_mail.message_junk_links, kypost_mail.message_junk_fences
TO kypost;
GRANT SELECT, INSERT ON kypost_mail.changes TO kypost;
GRANT USAGE ON SEQUENCE kypost_mail.mailbox_dirty_seq TO kypost;
