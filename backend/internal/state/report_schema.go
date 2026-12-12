package state

// Seconds are UTC database time. One bounded meter row serializes first
// use and owns the rolling window of at most 50 generation debits.
const reportsSchema = `
CREATE TABLE IF NOT EXISTS actor_daily_report_meters (
 cell_id TEXT NOT NULL, actor_account_id TEXT NOT NULL, debits TEXT NOT NULL DEFAULT '[]',
 PRIMARY KEY(cell_id,actor_account_id));
CREATE TABLE IF NOT EXISTS spam_report_intents (
 cell_id TEXT NOT NULL, actor_account_id TEXT NOT NULL, nonce TEXT NOT NULL,
 mailbox_id TEXT NOT NULL, message_id BIGINT NOT NULL, receipt_owner_account_id TEXT NOT NULL,
 intent_id TEXT NOT NULL UNIQUE, intent_generation BIGINT NOT NULL, last_active_generation BIGINT NOT NULL,
 intent_status TEXT NOT NULL, reactivation_count BIGINT NOT NULL DEFAULT 0,
 move_state TEXT NOT NULL, undo_move_state TEXT NOT NULL DEFAULT 'none', undo_move_folder BIGINT NOT NULL DEFAULT 0,
 junk_sender_id TEXT, junk_state TEXT NOT NULL, arf_state TEXT NOT NULL DEFAULT 'skipped',
 krotri_state TEXT NOT NULL DEFAULT 'skipped', krotri_input_ciphertext TEXT,
 krotri_dest_cell TEXT, krotri_attempts BIGINT NOT NULL DEFAULT 0, krotri_next_attempt_at BIGINT,
 krotri_claim_token TEXT, krotri_lease_until BIGINT, krotri_created_at BIGINT,
 PRIMARY KEY(cell_id,actor_account_id,nonce));
CREATE INDEX IF NOT EXISTS report_due ON spam_report_intents(krotri_state,krotri_next_attempt_at);
CREATE INDEX IF NOT EXISTS report_move ON spam_report_intents(move_state,undo_move_state);
CREATE INDEX IF NOT EXISTS report_undo ON spam_report_intents(undo_move_state);
CREATE TABLE IF NOT EXISTS spam_report_cancel_fences (
 cell_id TEXT NOT NULL, actor_account_id TEXT NOT NULL, nonce TEXT NOT NULL,
 mailbox_id TEXT NOT NULL, message_id BIGINT NOT NULL, receipt_owner_account_id TEXT NOT NULL,
 fenced_generation BIGINT NOT NULL, canceled_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
 undo_move_state TEXT NOT NULL, PRIMARY KEY(cell_id,actor_account_id,nonce));
CREATE INDEX IF NOT EXISTS report_expiry ON spam_report_cancel_fences(undo_move_state,expires_at);
CREATE TABLE IF NOT EXISTS junk_senders (
 actor_account_id TEXT NOT NULL, sender TEXT NOT NULL, id TEXT UNIQUE NOT NULL,
 PRIMARY KEY(actor_account_id,sender));
CREATE TABLE IF NOT EXISTS junk_sender_links (
 actor_account_id TEXT NOT NULL, junk_sender_id TEXT NOT NULL REFERENCES junk_senders(id) ON DELETE CASCADE,
 intent_id TEXT PRIMARY KEY REFERENCES spam_report_intents(intent_id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS junk_links_by_sender ON junk_sender_links(junk_sender_id);
CREATE TABLE IF NOT EXISTS peer_complaint_pins (
 cell TEXT PRIMARY KEY, endpoint TEXT NOT NULL, spki TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS krotri_inflight_leases (
 token TEXT PRIMARY KEY, dest_cell TEXT NOT NULL, lease_until BIGINT NOT NULL,
 intent_id TEXT NOT NULL UNIQUE REFERENCES spam_report_intents(intent_id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS krotri_dest_circuits (
 dest_cell TEXT PRIMARY KEY, consecutive_failures BIGINT NOT NULL DEFAULT 0,
 open_until BIGINT NOT NULL DEFAULT 0, half_open_probe_token TEXT, half_open_probe_until BIGINT);
`
