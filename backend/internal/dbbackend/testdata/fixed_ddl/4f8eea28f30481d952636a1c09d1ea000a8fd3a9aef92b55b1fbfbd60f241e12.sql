
CREATE TABLE IF NOT EXISTS orgs (
 id TEXT PRIMARY KEY,
 status TEXT NOT NULL CHECK(status IN ('active','suspended','deletion_scheduled','deleted')),
 revision BIGINT NOT NULL, enabled BIGINT NOT NULL CHECK(enabled IN (0,1)),
 quotas_json TEXT NOT NULL, polled_at BIGINT NOT NULL, home_region TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS foreign_orgs (id TEXT PRIMARY KEY, home_region TEXT NOT NULL, revision BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS org_poll (id BIGINT PRIMARY KEY CHECK(id = 1), polled_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS user_orgs (user_id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''));
CREATE INDEX IF NOT EXISTS user_orgs_org ON user_orgs(org_id);
CREATE TABLE IF NOT EXISTS subject_orgs (
 issuer TEXT NOT NULL, subject TEXT NOT NULL, org_id TEXT NOT NULL CHECK(org_id <> ''),
 PRIMARY KEY(issuer, subject));
CREATE INDEX IF NOT EXISTS subject_orgs_org ON subject_orgs(org_id);
CREATE OR REPLACE FUNCTION org_binding_write_once() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'org bindings are write-once'; END $$;
CREATE OR REPLACE TRIGGER user_orgs_write_once BEFORE UPDATE ON user_orgs FOR EACH ROW EXECUTE FUNCTION org_binding_write_once();
CREATE OR REPLACE TRIGGER subject_orgs_write_once BEFORE UPDATE ON subject_orgs FOR EACH ROW EXECUTE FUNCTION org_binding_write_once();
CREATE TABLE IF NOT EXISTS receiving_gateways (
 id TEXT NOT NULL, spki_sha256 TEXT NOT NULL UNIQUE,
 created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, revoked_at BIGINT, retired_at BIGINT,
 PRIMARY KEY(id, spki_sha256));
CREATE OR REPLACE FUNCTION receiving_gateway_final() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'gateway pins are never deleted'; END IF;
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.spki_sha256 IS DISTINCT FROM OLD.spki_sha256 OR NEW.created_at IS DISTINCT FROM OLD.created_at
  OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at) THEN
  RAISE EXCEPTION 'a gateway pin only ever gains revoked_at and retired_at'; END IF;
 RETURN NEW; END $$;
CREATE OR REPLACE TRIGGER receiving_gateways_final BEFORE UPDATE OR DELETE ON receiving_gateways FOR EACH ROW EXECUTE FUNCTION receiving_gateway_final();
CREATE TABLE IF NOT EXISTS sender_blocks (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('address','domain')), value TEXT NOT NULL, until BIGINT,
 source TEXT NOT NULL CHECK(source IN ('manual','automatic')), level BIGINT NOT NULL, created_at BIGINT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sender_evidence (
 kind TEXT NOT NULL CHECK(kind IN ('address','domain','good','unblocked')), id TEXT NOT NULL, ref TEXT NOT NULL,
 hits TEXT NOT NULL, level BIGINT NOT NULL, last BIGINT NOT NULL, blocked BIGINT NOT NULL, PRIMARY KEY(kind, id));
CREATE INDEX IF NOT EXISTS sender_evidence_ref ON sender_evidence(kind, ref, blocked);
CREATE INDEX IF NOT EXISTS sender_evidence_last ON sender_evidence(kind, last);
CREATE TABLE IF NOT EXISTS org_purges (
 org_id TEXT NOT NULL, subject TEXT NOT NULL, step BIGINT NOT NULL, started_at BIGINT NOT NULL, done_at BIGINT,
 PRIMARY KEY(org_id, subject));
CREATE TABLE IF NOT EXISTS org_purge_members (
 org_id TEXT NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('user','mailbox','subject')),
 issuer TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(org_id, subject, kind, issuer, id));
CREATE TABLE IF NOT EXISTS address_tombstones (hmac TEXT PRIMARY KEY);
CREATE OR REPLACE FUNCTION address_tombstone_kept() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'address tombstones are never deleted or changed'; END $$;
CREATE OR REPLACE TRIGGER address_tombstones_kept BEFORE UPDATE OR DELETE ON address_tombstones FOR EACH ROW EXECUTE FUNCTION address_tombstone_kept();
CREATE TABLE IF NOT EXISTS restore_reads (epoch TEXT PRIMARY KEY, read_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS purged_mailboxes (mailbox TEXT PRIMARY KEY, org_id TEXT NOT NULL, subject TEXT NOT NULL, purged_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS import_leases (mailbox TEXT PRIMARY KEY, holder TEXT NOT NULL, lease_until BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS retired_bindings (gateway TEXT NOT NULL, id TEXT NOT NULL, mailbox TEXT NOT NULL, at BIGINT NOT NULL, PRIMARY KEY(gateway, id, mailbox));
CREATE TABLE IF NOT EXISTS mailbox_report_grants (mailbox TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY(mailbox,actor));
CREATE TABLE IF NOT EXISTS mailbox_members (mailbox TEXT PRIMARY KEY, members TEXT NOT NULL);
-- org_storage is new in this unreleased series; multi startup is gated, so it has no prior shape.
CREATE TABLE IF NOT EXISTS org_storage (org_id TEXT PRIMARY KEY, seq BIGINT NOT NULL, used_bytes BIGINT NOT NULL, admitted_bytes BIGINT NOT NULL DEFAULT 0, reported_bytes BIGINT NOT NULL DEFAULT 0, grant_revision BIGINT NOT NULL DEFAULT 0, ceiling_bytes BIGINT NOT NULL, expires_at BIGINT NOT NULL,
 pool_bytes BIGINT NOT NULL DEFAULT 0, org_used_bytes BIGINT NOT NULL DEFAULT 0, over_since BIGINT NOT NULL DEFAULT 0, first_over BIGINT NOT NULL DEFAULT 0, grace_end BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS masked_creations (org_id TEXT NOT NULL, at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS masked_creations_org ON masked_creations(org_id, at);
CREATE TABLE IF NOT EXISTS key_lookups (org_id TEXT NOT NULL, user_id TEXT NOT NULL, address_mac TEXT NOT NULL, miss BIGINT NOT NULL, at BIGINT NOT NULL, PRIMARY KEY(user_id, address_mac));
CREATE INDEX IF NOT EXISTS key_lookups_org ON key_lookups(org_id, at);
CREATE INDEX IF NOT EXISTS key_lookups_at ON key_lookups(at);


CREATE TABLE IF NOT EXISTS shared_junk_moves (
 token TEXT PRIMARY KEY, mailbox TEXT NOT NULL, actor TEXT NOT NULL, owner_id TEXT NOT NULL,
 message_id BIGINT NOT NULL, reference_generation TEXT NOT NULL, revision BIGINT NOT NULL,
 undo BIGINT NOT NULL, next_attempt_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS shared_junk_due ON shared_junk_moves(next_attempt_at);

CREATE TABLE IF NOT EXISTS mail_domains (
 id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''), domain TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','verified','lapsed','releasing','removed')),
 revision BIGINT NOT NULL, proof_name TEXT NOT NULL, proof TEXT NOT NULL,
 lapsed_at BIGINT NOT NULL, release_at BIGINT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS mail_domains_bound ON mail_domains(domain) WHERE state IN ('verified','lapsed','releasing');
CREATE INDEX IF NOT EXISTS mail_domains_domain ON mail_domains(domain);
CREATE INDEX IF NOT EXISTS mail_domains_org ON mail_domains(org_id);
CREATE TABLE IF NOT EXISTS mail_domain_poll (id BIGINT PRIMARY KEY CHECK(id = 1), polled_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS mail_domain_labels (
 binding_id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''),
 label TEXT NOT NULL UNIQUE, suffix TEXT NOT NULL, created_at BIGINT NOT NULL,
 told BIGINT NOT NULL CHECK(told IN (0,1)), held TEXT NOT NULL CHECK(held IN ('','restored','conflict')),
 put_at BIGINT NOT NULL, cleared_at BIGINT NOT NULL,
 checked_at BIGINT NOT NULL, proof_ok_at BIGINT NOT NULL, proof_missed_at BIGINT NOT NULL,
 report_seq BIGINT NOT NULL CHECK(report_seq >= 0));
CREATE INDEX IF NOT EXISTS mail_domain_labels_org ON mail_domain_labels(org_id);
CREATE TABLE IF NOT EXISTS mail_domain_keys (
 binding_id TEXT NOT NULL, selector TEXT NOT NULL CHECK(selector IN ('k1','k2','k3')),
 org_id TEXT NOT NULL CHECK(org_id <> ''), generation BIGINT NOT NULL CHECK(generation >= 0),
 state TEXT NOT NULL CHECK(state IN ('active','next','retiring','removable')), sealed TEXT NOT NULL,
 published_at BIGINT NOT NULL, delegation TEXT NOT NULL, key_check TEXT NOT NULL, checked_at BIGINT NOT NULL,
 ok_at BIGINT NOT NULL, seen_at BIGINT NOT NULL, cache_seconds BIGINT NOT NULL, ready_at BIGINT NOT NULL,
 created_at BIGINT NOT NULL, activated_at BIGINT NOT NULL, keep_until BIGINT NOT NULL, idle_from BIGINT NOT NULL,
 request_id TEXT NOT NULL,
 PRIMARY KEY(binding_id, selector), CHECK((state = 'removable') = (sealed = '')));
CREATE UNIQUE INDEX IF NOT EXISTS mail_domain_keys_state ON mail_domain_keys(binding_id, state) WHERE state <> 'removable';
CREATE UNIQUE INDEX IF NOT EXISTS mail_domain_keys_generation ON mail_domain_keys(binding_id, generation) WHERE generation > 0;
CREATE INDEX IF NOT EXISTS mail_domain_keys_org ON mail_domain_keys(org_id);
ALTER TABLE org_purges ADD COLUMN IF NOT EXISTS storage_erasure_due_at BIGINT;ALTER TABLE orgs
 ADD COLUMN IF NOT EXISTS member_send_revision BIGINT NOT NULL DEFAULT -1,
 ADD COLUMN IF NOT EXISTS member_send_per_hour BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS member_recipients_per_day BIGINT NOT NULL DEFAULT 0;ALTER TABLE orgs
 ADD COLUMN IF NOT EXISTS external_send_revision BIGINT NOT NULL DEFAULT -1,
 ADD COLUMN IF NOT EXISTS external_send TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS external_send_since BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS external_send_per_hour BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS external_recipients_per_day BIGINT NOT NULL DEFAULT 0;
 CREATE TABLE IF NOT EXISTS send_domains(id BIGINT PRIMARY KEY CHECK(id=1), domains_json TEXT NOT NULL, polled_at BIGINT NOT NULL);ALTER TABLE orgs ADD COLUMN IF NOT EXISTS export_revision BIGINT NOT NULL DEFAULT -1;ALTER TABLE org_storage
 ADD COLUMN IF NOT EXISTS dirty_gen BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS scanned_gen BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS clean_gen BIGINT NOT NULL DEFAULT 0;ALTER TABLE mail_domains
 ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS removed_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE orgs
 ADD COLUMN IF NOT EXISTS holder TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS holder_revision BIGINT NOT NULL DEFAULT -1;CREATE TABLE IF NOT EXISTS mail_domain_holds (domain TEXT PRIMARY KEY);
ALTER TABLE mail_domain_labels
 ADD COLUMN IF NOT EXISTS send_since BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS dmarc_at BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS dmarc_ok_at BIGINT NOT NULL DEFAULT 0;