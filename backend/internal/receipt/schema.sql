-- The receipt keys of a hosted cell: tables, functions and rights. Run as PostgreSQL superuser in one transaction
-- with receipt.api and receipt.signer set to the two role names (`receiving receipt-keys setup` prints it so).
-- Safe to repeat: keys and leases stay. A repeat also lets signers register again after contain_signers.
--
-- A receiving server may be taken over. Its role therefore has no right on any table and owns nothing. It may only
-- call register_key, lease_key and maintain_keys, which run as the owner and each do one narrow thing.
--
-- A function that is added, renamed or gets other arguments also goes on the list in sharedv2/sql/08_fixed.sql.
-- Servers on the shared-table layout refuse to start with one that isn't there.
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

-- Only what kypost_receipt_owner owns already is ours. Anything else came from a role a server logs in with: the
-- signer of the first version, or whoever created the schema before this set-up. Such an owner can attach code that
-- would run with a superuser's rights, so no statement changes or keeps its tables. They move aside here.
SET LOCAL constraint_exclusion = off; -- a plan must not evaluate a foreign table's constraints
DO $$
DECLARE
    owner oid := 'kypost_receipt_owner'::regrole;
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE oid = owner AND (rolcanlogin OR rolsuper))
        OR EXISTS (SELECT FROM pg_auth_members WHERE roleid = owner)
        OR EXISTS (SELECT FROM pg_stat_activity WHERE usesysid = owner) THEN
        RAISE EXCEPTION 'kypost_receipt_owner must have no login, no superuser right, no members and no open session';
    END IF;
    PERFORM set_config('receipt.moved', 'no', true);
    IF EXISTS (SELECT FROM pg_namespace WHERE nspname = 'kypost_receipt' AND nspowner <> owner)
        OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE n.nspname = 'kypost_receipt' AND c.relowner <> owner)
        OR EXISTS (SELECT FROM pg_proc f JOIN pg_namespace n ON n.oid = f.pronamespace
                   WHERE n.nspname = 'kypost_receipt' AND f.proowner <> owner) THEN
        ALTER SCHEMA kypost_receipt RENAME TO kypost_receipt_old;
        PERFORM set_config('receipt.moved', 'yes', true);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'kypost_receipt') THEN
        CREATE SCHEMA kypost_receipt AUTHORIZATION kypost_receipt_owner;
    END IF;
END $$;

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
-- The target is made anew, so that no old row keeps its key from being deleted. Unlike DELETE, DROP runs no trigger.
DROP TABLE IF EXISTS kypost_receipt.receipt_target;
CREATE TABLE kypost_receipt.receipt_target (
    id integer PRIMARY KEY CHECK (id = 1),
    target_active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid)
);
-- One row per live key: signer_id is the key's own ID, so no server can take or replace another's lease.
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_signers (
    signer_id text PRIMARY KEY,
    active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid),
    lease_until timestamptz NOT NULL
);
-- Without it, deleting many keys reads all leases once for each.
CREATE INDEX IF NOT EXISTS receipt_signers_active_kid ON kypost_receipt.receipt_signers (active_kid);

-- From tables that moved aside, only the public keys come along, so that older receipts still verify. Their signers
-- are gone: a key that was active ends now. The lock keeps the old owner from changing the table after the check.
DO $$
DECLARE
    old oid;
    at timestamptz;
BEGIN
    IF current_setting('receipt.moved') <> 'yes' THEN
        RETURN;
    END IF;
    IF to_regclass('kypost_receipt_old.receipt_verify_keys') IS NOT NULL THEN
        LOCK TABLE ONLY kypost_receipt_old.receipt_verify_keys IN ACCESS EXCLUSIVE MODE;
        old := 'kypost_receipt_old.receipt_verify_keys'::regclass;
        -- Reading and planning a plain table with these columns runs no code of its owner: triggers, rules and
        -- defaults act on writes only, policies don't bind a superuser. Index and statistics expressions would.
        IF NOT EXISTS (SELECT FROM pg_class WHERE oid = old AND relkind = 'r')
            OR 6 <> (SELECT count(*) FROM pg_attribute WHERE attrelid = old AND NOT attisdropped AND attgenerated = ''
                     AND (attname, atttypid) IN (('kid', 'text'::regtype), ('public_key', 'bytea'::regtype),
                         ('state', 'text'::regtype), ('published_at', 'timestamptz'::regtype),
                         ('activated_at', 'timestamptz'::regtype), ('last_signed_t', 'timestamptz'::regtype)))
            OR EXISTS (SELECT FROM pg_index WHERE indrelid = old AND (indexprs IS NOT NULL OR indpred IS NOT NULL))
            OR EXISTS (SELECT FROM pg_statistic_ext WHERE stxrelid = old) THEN
            RAISE EXCEPTION 'the old receipt key table has an unexpected form';
        END IF;
        at := clock_timestamp();
        INSERT INTO kypost_receipt.receipt_verify_keys (kid, public_key, state, published_at, activated_at, last_signed_t)
        SELECT kid, public_key, CASE state WHEN 'active' THEN 'verify_only' ELSE state END, least(published_at, at),
            activated_at, CASE WHEN state = 'active' OR last_signed_t > at THEN at ELSE last_signed_t END
        FROM ONLY kypost_receipt_old.receipt_verify_keys WHERE state IN ('active', 'verify_only', 'revoked');
    END IF;
    -- Without CASCADE: anything unexpected in the old schema, or built on it, stops the whole set-up.
    DROP TABLE IF EXISTS kypost_receipt_old.receipt_signers, kypost_receipt_old.receipt_target, kypost_receipt_old.receipt_verify_keys;
    DROP SCHEMA kypost_receipt_old;
END $$;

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
-- It touches no key with a live lease. One that never signed is deleted at once. At most 1,000 keys a run: each takes
-- a lock from the table that all sessions share, and everyone who signs or registers waits for the end of the run.
CREATE OR REPLACE FUNCTION kypost_receipt.maintain_keys(OUT ended bigint, OUT deleted bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    old text;
BEGIN
    PERFORM kypost_receipt.lock_keys(true);
    deleted := 0;
    ended := 0;
    FOR old IN SELECT k.kid FROM kypost_receipt.receipt_verify_keys k WHERE k.state = 'active' AND NOT EXISTS (
        SELECT FROM kypost_receipt.receipt_signers s WHERE s.active_kid = k.kid AND s.lease_until > clock_timestamp()) ORDER BY k.kid
    LOOP
        EXIT WHEN ended + deleted >= 1000;
        -- One that a verifier is using waits for a later run, so that nothing it accepted is recorded after the key
        -- ended. Not for longer than 10 minutes: holding the lock must not keep a key alive. It signs no more either way.
        CONTINUE WHEN NOT pg_try_advisory_xact_lock(kypost_receipt.key_lock_id(old)) AND EXISTS (
            SELECT FROM kypost_receipt.receipt_signers WHERE active_kid = old AND lease_until > clock_timestamp() - interval '10 minutes');
        DELETE FROM kypost_receipt.receipt_signers WHERE active_kid = old;
        DELETE FROM kypost_receipt.receipt_verify_keys WHERE kid = old AND last_signed_t IS NULL;
        IF FOUND THEN
            deleted := deleted + 1;
        ELSE
            UPDATE kypost_receipt.receipt_verify_keys SET state = 'verify_only' WHERE kid = old;
            ended := ended + 1;
        END IF;
    END LOOP;
    -- 30 days, and 5 minutes of clock difference.
    FOR old IN SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE state IN ('verify_only', 'revoked')
        AND coalesce(last_signed_t, published_at) + interval '2592300 seconds' <= clock_timestamp() ORDER BY kid
    LOOP
        EXIT WHEN ended + deleted >= 1000;
        -- One that a verifier is using waits for the next run; never hold up signing for it.
        IF pg_try_advisory_xact_lock(kypost_receipt.key_lock_id(old)) THEN
            DELETE FROM kypost_receipt.receipt_signers WHERE active_kid = old; -- only the first version left any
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
    -- A server that starts again and again must not fill the table, and must not keep the others out either: so
    -- others go, never the new one. At most 64 have never signed: the oldest go, which costs their servers only a
    -- new registration. At most 50,000 in all, more than a month of restarts once a minute: revoked keys go first,
    -- then those that signed for the shortest time. A server that was taken over can make many keys quickly, but it
    -- can't make them look long in use, so the keys of the other servers and their receipts stay.
    SELECT array_agg(kid) INTO surplus FROM (
        (SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE state = 'active' AND last_signed_t IS NULL
         ORDER BY published_at DESC, kid OFFSET 63)
        UNION
        (SELECT kid FROM kypost_receipt.receipt_verify_keys
         ORDER BY state = 'revoked', coalesce(last_signed_t, published_at) - published_at DESC, kid OFFSET 49999)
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
-- All servers may share one login, and key IDs and public keys are no secrets. So the caller shows the secret that,
-- hashed together with the public key, gives the key ID (keyID in keys.go). Only the key's own process knows it.
CREATE OR REPLACE FUNCTION kypost_receipt.lease_key(p_kid text, p_secret bytea, p_sign boolean) RETURNS timestamptz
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
      AND k.kid = p_kid AND k.kid = encode(substr(sha256(p_secret || k.public_key), 1, 16), 'hex') AND k.state = 'active'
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
-- every other key that signed since p_since. The trusted server goes on with the key it has. All other leases end
-- with the first call, so nobody else signs. It revokes at most 1,000 keys and returns how many (see maintain_keys):
-- repeat it until it returns 0.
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
    DELETE FROM kypost_receipt.receipt_signers WHERE active_kid <> p_trusted;
    FOR name IN SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE kid <> p_trusted
        AND (state = 'active' OR state = 'verify_only' AND last_signed_t >= p_since) ORDER BY kid LIMIT 1000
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
