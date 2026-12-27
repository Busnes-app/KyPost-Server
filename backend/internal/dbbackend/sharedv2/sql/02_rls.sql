-- Spec §4.1 Layer 2.1 schema lock-down and Layer 2.2 capability verifiers.
REVOKE CREATE ON SCHEMA public FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn;

CREATE SCHEMA IF NOT EXISTS kypost_rls AUTHORIZATION kypost_owner;
CREATE SCHEMA IF NOT EXISTS kypost_mail AUTHORIZATION kypost_owner;
CREATE SCHEMA IF NOT EXISTS kypost_user_state AUTHORIZATION kypost_owner;

-- What an earlier release granted on them goes first; the files below grant what this one
-- needs. 08_fixed.sql does the same for the fixed schemas, 09_ownership.sql for functions.
REVOKE ALL ON SCHEMA kypost_rls, kypost_mail, kypost_user_state
    FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn;
REVOKE ALL ON ALL TABLES IN SCHEMA kypost_rls, kypost_mail, kypost_user_state
    FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA kypost_rls, kypost_mail, kypost_user_state
    FROM PUBLIC, kypost, kypost_system, kypost_receiving, kypost_purge, kypost_sysfn;
-- So do its row policies, on the fixed tables too: permissive ones add up, so one
-- that is left would open what 05_policies.sql and 08_fixed.sql close.
DO $stale$
DECLARE
    t record;
BEGIN
    FOR t IN
        SELECT n.nspname, c.relname, p.polname
        FROM pg_catalog.pg_policy AS p
        JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname IN ('kypost_rls', 'kypost_mail', 'kypost_user_state', 'kypost_catalog', 'kypost_state',
                            'kypost_ingress', 'kypost_tenancy', 'kypost_volumes', 'kypost_native_authority', 'kypost_cloudflare')
    LOOP
        EXECUTE pg_catalog.format('DROP POLICY %I ON %I.%I', t.polname, t.nspname, t.relname);
    END LOOP;
END
$stale$;

-- Overlapping 256-bit HMAC keys shared only with the Go ScopedTx signer.
-- ipad/opad are the RFC 2104 padded keys, precomputed by the loader so the
-- verifier hashes without a per-call XOR loop. Readable only by kypost_sysfn.
CREATE TABLE IF NOT EXISTS kypost_rls.scope_keys (
    key_id     SMALLINT PRIMARY KEY CHECK (key_id > 0),
    secret     BYTEA    NOT NULL CHECK (pg_catalog.length(secret) = 32),
    ipad       BYTEA    NOT NULL CHECK (pg_catalog.length(ipad) = 64),
    opad       BYTEA    NOT NULL CHECK (pg_catalog.length(opad) = 64),
    active     BOOLEAN  NOT NULL,
    expires_at BIGINT   NOT NULL -- unix seconds; 0 = no scheduled expiry
);

-- Pinned Ed25519 public keys of the KyIdentity / staff purge authority.
CREATE TABLE IF NOT EXISTS kypost_rls.purge_verify_keys (
    key_id     SMALLINT PRIMARY KEY CHECK (key_id > 0),
    cell       TEXT     NOT NULL CHECK (cell <> ''),
    public_key BYTEA    NOT NULL CHECK (pg_catalog.length(public_key) = 32),
    active     BOOLEAN  NOT NULL,
    expires_at BIGINT   NOT NULL
);
-- The authority's second, post-quantum key: an order needs both signatures. A
-- key without it verifies nothing.
ALTER TABLE kypost_rls.purge_verify_keys
    ADD COLUMN IF NOT EXISTS slhdsa_public_key BYTEA CHECK (pg_catalog.length(slhdsa_public_key) = 48);

-- Replay ledger for signed purge orders (sys_authorize_purge).
CREATE TABLE IF NOT EXISTS kypost_rls.purge_nonces (
    nonce   TEXT   PRIMARY KEY,
    used_at BIGINT NOT NULL
);

-- This database's own random name. A purge order names it, so an order for one
-- database works in no other: provisioning makes it once, and
-- fence-restored-database replaces it, because a restored copy has forgotten
-- the numbers spent after its backup. cell is the one whose keys the first
-- provisioning pinned: a database takes orders for no other cell, ever.
CREATE TABLE IF NOT EXISTS kypost_rls.database_id (
    one BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    id  TEXT    NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    cell TEXT   CHECK (cell <> '')
);
INSERT INTO kypost_rls.database_id (id)
VALUES (pg_catalog.replace(pg_catalog.gen_random_uuid()::TEXT, '-', '')) ON CONFLICT DO NOTHING;

-- capability verifies the transaction-local capability GUCs. It is SECURITY
-- INVOKER and executable only by kypost_sysfn, so it runs solely inside the
-- three SECURITY DEFINER verifiers below. Any failure yields (NULL, NULL).
--
-- MAC input (length-prefixed, unambiguous):
--   'v1' || int4_be(len(kind)) || kind || int4_be(len(org)) || org
--        || int4_be(len(entity)) || entity || int8_be(exp) || int2_be(kid)
-- Bounds (exact timestamptz, no floor() slack):
--   1. statement_timestamp() <= exp
--   2. statement_timestamp() - transaction_timestamp() <= 60 s
--   3. exp <= transaction_timestamp() + 60 s AND exp <= statement_timestamp() + 60 s
CREATE OR REPLACE FUNCTION kypost_rls.capability(p_kinds TEXT[])
RETURNS TABLE (org_id TEXT, entity_id TEXT)
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog
AS $fn$
DECLARE
    v_kind   TEXT := pg_catalog.current_setting('kypost.cap_kind', true);
    v_org    TEXT := pg_catalog.current_setting('kypost.org_id', true);
    v_entity TEXT := pg_catalog.current_setting('kypost.entity_id', true);
    v_exp_s  TEXT := pg_catalog.current_setting('kypost.cap_exp', true);
    v_sig    TEXT := pg_catalog.current_setting('kypost.cap_sig', true);
    v_exp    BIGINT;
    v_kid    INTEGER;
    v_mac    BYTEA;
    v_ipad   BYTEA;
    v_opad   BYTEA;
    v_msg    BYTEA;
    v_want   BYTEA;
    v_tx     TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_stmt   TIMESTAMPTZ := pg_catalog.statement_timestamp();
    v_expts  TIMESTAMPTZ;
    v_diff   INTEGER := 0;
    v_kb     BYTEA;
    v_ob     BYTEA;
    v_eb     BYTEA;
BEGIN
    org_id := NULL;
    entity_id := NULL;
    IF v_kind IS NULL OR v_org IS NULL OR v_entity IS NULL OR v_exp_s IS NULL OR v_sig IS NULL
       OR v_org = '' OR v_entity = '' OR NOT (v_kind = ANY (p_kinds))
       OR v_exp_s !~ '^[0-9]{1,12}$' OR v_sig !~ '^[0-9]{1,5}\.[0-9a-f]{64}$' THEN
        RETURN NEXT;
        RETURN;
    END IF;
    v_exp := v_exp_s::BIGINT;
    v_kid := pg_catalog.split_part(v_sig, '.', 1)::INTEGER;
    IF v_kid < 1 OR v_kid > 32767 THEN
        RETURN NEXT;
        RETURN;
    END IF;
    v_expts := pg_catalog.to_timestamp(v_exp::DOUBLE PRECISION);
    IF NOT (v_stmt <= v_expts
            AND v_stmt - v_tx <= INTERVAL '60 seconds'
            AND v_expts <= v_tx + INTERVAL '60 seconds'
            AND v_expts <= v_stmt + INTERVAL '60 seconds') THEN
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT k.ipad, k.opad INTO v_ipad, v_opad
    FROM kypost_rls.scope_keys AS k
    WHERE k.key_id = v_kid::SMALLINT
      AND k.active
      AND (k.expires_at = 0 OR pg_catalog.to_timestamp(k.expires_at::DOUBLE PRECISION) > v_stmt);
    IF NOT FOUND THEN
        RETURN NEXT;
        RETURN;
    END IF;
    v_kb := pg_catalog.convert_to(v_kind, 'UTF8');
    v_ob := pg_catalog.convert_to(v_org, 'UTF8');
    v_eb := pg_catalog.convert_to(v_entity, 'UTF8');
    v_msg := '\x7631'::BYTEA
        || pg_catalog.int4send(pg_catalog.length(v_kb)) || v_kb
        || pg_catalog.int4send(pg_catalog.length(v_ob)) || v_ob
        || pg_catalog.int4send(pg_catalog.length(v_eb)) || v_eb
        || pg_catalog.int8send(v_exp)
        || pg_catalog.int2send(v_kid::SMALLINT);
    v_want := pg_catalog.sha256(v_opad || pg_catalog.sha256(v_ipad || v_msg));
    v_mac := pg_catalog.decode(pg_catalog.split_part(v_sig, '.', 2), 'hex');
    -- Constant-time comparison: fold every byte's XOR before deciding.
    FOR i IN 0..31 LOOP
        v_diff := v_diff | (pg_catalog.get_byte(v_want, i) # pg_catalog.get_byte(v_mac, i));
    END LOOP;
    IF v_diff <> 0 THEN
        RETURN NEXT;
        RETURN;
    END IF;
    org_id := v_org;
    entity_id := v_entity;
    RETURN NEXT;
END
$fn$;

-- The three verifiers policies call: one composite-returning call per policy
-- clause, compiled to a single uncorrelated InitPlan.
CREATE OR REPLACE FUNCTION kypost_rls.verified_mailbox_cap()
RETURNS TABLE (org_id TEXT, mailbox_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$ SELECT c.org_id, c.entity_id FROM kypost_rls.capability(ARRAY['mailbox']) AS c $fn$;

CREATE OR REPLACE FUNCTION kypost_rls.verified_scope_cap()
RETURNS TABLE (org_id TEXT, scope_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$ SELECT c.org_id, c.entity_id FROM kypost_rls.capability(ARRAY['scope']) AS c $fn$;

-- Every capability is bound to one org, so any valid kind proves its org.
CREATE OR REPLACE FUNCTION kypost_rls.verified_org_cap()
RETURNS TABLE (org_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$ SELECT c.org_id FROM kypost_rls.capability(ARRAY['org', 'scope', 'mailbox']) AS c $fn$;
