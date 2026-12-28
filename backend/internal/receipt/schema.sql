-- The receipt keys of a hosted cell: tables, functions and rights. Run as PostgreSQL superuser in one transaction
-- with receipt.api and receipt.signer set to the two role names (`receiving receipt-keys setup` prints it so).
-- Safe to repeat: keys and leases stay. A repeat also lets signers register again after contain_signers.
--
-- A receiving server may be taken over. Its role therefore has no right on any table and owns nothing. It may only
-- call register_key, lease_key and maintain_keys, which run as the owner and each do one narrow thing.
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL synchronous_commit = on;
SELECT pg_advisory_xact_lock(5438468620439349616);

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION 'receipt key setup requires a PostgreSQL superuser';
    END IF;
    IF current_setting('receipt.api') = current_setting('receipt.signer') THEN
        RAISE EXCEPTION 'the API and the receipt signer need two roles';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kypost_receipt_owner') THEN
        BEGIN
            CREATE ROLE kypost_receipt_owner NOLOGIN;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; -- made for another database just now
        END;
    END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS kypost_receipt;
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_verify_keys (
    kid text PRIMARY KEY CHECK (length(kid) BETWEEN 1 AND 32),
    public_key bytea NOT NULL CHECK (length(public_key) = 32),
    state text NOT NULL CHECK (state IN ('published','active','verify_only','retired','revoked')),
    published_at timestamptz NOT NULL,
    activated_at timestamptz,
    last_signed_t timestamptz
);
-- seed_destroyed_at and receipt_target belong to the time when all signers shared one seed file. Nothing uses
-- them now. They stay because existing cells have them and a restored database is compared with this list.
ALTER TABLE kypost_receipt.receipt_verify_keys ADD COLUMN IF NOT EXISTS seed_destroyed_at timestamptz;
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_target (
    id integer PRIMARY KEY CHECK (id = 1),
    target_active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid)
);
-- One row per live key: signer_id is the key's own ID, so no server can take or replace another's lease.
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_signers (
    signer_id text PRIMARY KEY,
    active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid),
    lease_until timestamptz NOT NULL
);
DELETE FROM kypost_receipt.receipt_target;
-- Older versions did not record the last signature, so their keys may have signed until now.
UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t = clock_timestamp()
WHERE state = 'active' AND last_signed_t IS NULL;

-- lock_keys takes the rotation lock until the transaction ends: shared for one server's own key, exclusive to end
-- keys. Statements after it must see what others committed before, and no change may be lost in a crash.
CREATE OR REPLACE FUNCTION kypost_receipt.lock_keys(p_exclusive boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'receipt keys need READ COMMITTED';
    END IF;
    PERFORM set_config('synchronous_commit', 'on', true);
    IF p_exclusive THEN
        PERFORM pg_advisory_xact_lock(5438468620439349616);
    ELSE
        PERFORM pg_advisory_xact_lock_shared(5438468620439349616);
    END IF;
END $$;

-- The lock a verifier of this key holds (keyLockID in keys.go).
CREATE OR REPLACE FUNCTION kypost_receipt.key_lock_id(p_kid text) RETURNS bigint
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT ('x' || encode(substr(sha256(convert_to('kypost-receipt-key', 'UTF8') || '\x00'::bytea || convert_to(p_kid, 'UTF8')), 1, 8), 'hex'))::bit(64)::bigint
$$;

-- maintain_keys ends the keys of servers that are gone, and deletes a key once no receipt it signed can count.
-- It touches no key with a live lease. One that never signed is deleted at once.
CREATE OR REPLACE FUNCTION kypost_receipt.maintain_keys(OUT ended bigint, OUT deleted bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    old text;
BEGIN
    PERFORM kypost_receipt.lock_keys(true);
    DELETE FROM kypost_receipt.receipt_signers WHERE lease_until <= clock_timestamp();
    DELETE FROM kypost_receipt.receipt_verify_keys k WHERE k.state = 'active' AND k.last_signed_t IS NULL
        AND NOT EXISTS (SELECT FROM kypost_receipt.receipt_signers s WHERE s.active_kid = k.kid);
    GET DIAGNOSTICS deleted = ROW_COUNT;
    UPDATE kypost_receipt.receipt_verify_keys k SET state = 'verify_only' WHERE k.state = 'active'
        AND NOT EXISTS (SELECT FROM kypost_receipt.receipt_signers s WHERE s.active_kid = k.kid);
    GET DIAGNOSTICS ended = ROW_COUNT;
    -- 30 days, and 5 minutes of clock difference.
    FOR old IN SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE state IN ('verify_only', 'revoked')
        AND coalesce(last_signed_t, published_at) + interval '2592300 seconds' <= clock_timestamp() ORDER BY kid
    LOOP
        -- One that a verifier is using waits for the next run; never hold up signing for it.
        IF pg_try_advisory_xact_lock(kypost_receipt.key_lock_id(old)) THEN
            DELETE FROM kypost_receipt.receipt_verify_keys WHERE kid = old;
            deleted := deleted + 1;
        END IF;
    END LOOP;
END $$;

-- register_key publishes the caller's new key together with its lease. It never changes a key that exists.
CREATE OR REPLACE FUNCTION kypost_receipt.register_key(p_kid text, p_public_key bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    surplus text[];
    at timestamptz;
BEGIN
    IF p_kid IS NULL OR p_kid !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid receipt key ID';
    END IF;
    PERFORM kypost_receipt.maintain_keys();
    -- PostgreSQL checked the caller's right before this call waited for the lock. contain_signers may have taken it
    -- back meanwhile, so read it again. Only a direct grant counts.
    IF NOT EXISTS (SELECT FROM pg_proc f CROSS JOIN LATERAL aclexplode(f.proacl) a JOIN pg_roles r ON r.oid = a.grantee
                   WHERE f.oid = 'kypost_receipt.register_key(text,bytea)'::regprocedure
                     AND r.rolname = session_user AND a.privilege_type = 'EXECUTE') THEN
        RAISE EXCEPTION 'registering receipt keys is blocked' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- A server that starts again and again must not fill the table, and must not keep the others out either: the
    -- oldest keys go, never the new one. At most 64 have never signed; losing such a key costs its server only a
    -- new registration. At most 50,000 in all, more than a month of restarts once a minute.
    SELECT array_agg(kid) INTO surplus FROM (
        (SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE state = 'active' AND last_signed_t IS NULL
         ORDER BY published_at DESC, kid OFFSET 63)
        UNION
        (SELECT kid FROM kypost_receipt.receipt_verify_keys
         ORDER BY state = 'active' DESC, coalesce(last_signed_t, published_at) DESC, kid OFFSET 49999)
    ) x;
    DELETE FROM kypost_receipt.receipt_signers WHERE active_kid = ANY (surplus);
    DELETE FROM kypost_receipt.receipt_verify_keys WHERE kid = ANY (surplus);
    at := clock_timestamp();
    INSERT INTO kypost_receipt.receipt_verify_keys (kid, public_key, state, published_at, activated_at)
    VALUES (p_kid, p_public_key, 'active', at, at);
    INSERT INTO kypost_receipt.receipt_signers (signer_id, active_kid, lease_until)
    VALUES (p_kid, p_kid, at + interval '10 minutes');
END $$;

-- lease_key renews the lease of the caller's own live key and returns the time to sign with, or null when the key
-- has ended: the caller then needs a new one. A lease that ran out is never revived. The key keeps the time of its
-- last signature, so it can end at any later moment without losing a receipt or allowing one more.
CREATE OR REPLACE FUNCTION kypost_receipt.lease_key(p_kid text, p_public_key bytea, p_sign boolean) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    at timestamptz;
BEGIN
    PERFORM kypost_receipt.lock_keys(false);
    at := clock_timestamp();
    -- After a clock step back of more than 5 minutes the verifier would refuse this key's receipts.
    UPDATE kypost_receipt.receipt_signers s SET lease_until = at + interval '10 minutes'
    FROM kypost_receipt.receipt_verify_keys k
    WHERE s.signer_id = p_kid AND s.active_kid = p_kid AND s.lease_until > at
      AND k.kid = p_kid AND k.public_key = p_public_key AND k.state = 'active'
      AND k.activated_at <= at + interval '5 minutes';
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF p_sign THEN
        UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t = greatest(last_signed_t, at) WHERE kid = p_kid;
    END IF;
    RETURN at;
END $$;

-- For the operator only. revoke_key waits for all verifiers of the key; after the commit none of its receipts counts.
CREATE OR REPLACE FUNCTION kypost_receipt.revoke_key(p_kid text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM kypost_receipt.lock_keys(true);
    PERFORM pg_advisory_xact_lock(kypost_receipt.key_lock_id(p_kid));
    UPDATE kypost_receipt.receipt_verify_keys SET state = 'revoked' WHERE kid = p_kid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown receipt key';
    END IF;
    DELETE FROM kypost_receipt.receipt_signers WHERE active_kid = p_kid;
END $$;

-- For the operator only, against a receiving server that was taken over. Revoking its key alone stops nothing: it
-- would register another. This blocks registering for every signer, and revokes every active key but p_trusted and
-- every other key that signed since p_since. The trusted server goes on with the key it has.
CREATE OR REPLACE FUNCTION kypost_receipt.contain_signers(p_trusted text, p_since timestamptz) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    name text;
    revoked bigint := 0;
BEGIN
    PERFORM kypost_receipt.lock_keys(true);
    IF p_since IS NULL OR NOT EXISTS (SELECT FROM kypost_receipt.receipt_signers s
            JOIN kypost_receipt.receipt_verify_keys k ON k.kid = s.active_kid
            WHERE k.kid = p_trusted AND k.state = 'active' AND s.lease_until > clock_timestamp()) THEN
        RAISE EXCEPTION 'name the active key of the trusted server and a time';
    END IF;
    FOR name IN SELECT r.rolname FROM pg_proc f CROSS JOIN LATERAL aclexplode(f.proacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE f.oid = 'kypost_receipt.register_key(text,bytea)'::regprocedure AND a.grantee <> f.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kypost_receipt.register_key(text, bytea) FROM %I', name);
    END LOOP;
    FOR name IN SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE kid <> p_trusted
        AND (state = 'active' OR state = 'verify_only' AND last_signed_t >= p_since) ORDER BY kid
    LOOP
        PERFORM kypost_receipt.revoke_key(name);
        revoked := revoked + 1;
    END LOOP;
    RETURN revoked;
END $$;

-- The whole list of rights. Everything is taken back first, so a repeat leaves exactly these.
DO $$
DECLARE
    api text := current_setting('receipt.api');
    signer text := current_setting('receipt.signer');
    f regprocedure;
    t regclass;
BEGIN
    ALTER SCHEMA kypost_receipt OWNER TO kypost_receipt_owner;
    EXECUTE format('REVOKE ALL ON SCHEMA kypost_receipt FROM PUBLIC, %I, %I', api, signer);
    FOR t IN SELECT oid FROM pg_class WHERE relnamespace = 'kypost_receipt'::regnamespace AND relkind = 'r' LOOP
        EXECUTE format('ALTER TABLE %s OWNER TO kypost_receipt_owner', t);
        EXECUTE format('REVOKE ALL ON %s FROM PUBLIC, %I, %I', t, api, signer);
    END LOOP;
    FOR f IN SELECT oid FROM pg_proc WHERE pronamespace = 'kypost_receipt'::regnamespace LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO kypost_receipt_owner', f);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, %I, %I', f, api, signer);
    END LOOP;
    EXECUTE format('GRANT USAGE ON SCHEMA kypost_receipt TO %I, %I', api, signer);
    EXECUTE format('GRANT SELECT ON kypost_receipt.receipt_verify_keys TO %I', api);
    EXECUTE format('GRANT EXECUTE ON FUNCTION kypost_receipt.register_key(text, bytea),
        kypost_receipt.lease_key(text, bytea, boolean), kypost_receipt.maintain_keys() TO %I', signer);
END $$;
