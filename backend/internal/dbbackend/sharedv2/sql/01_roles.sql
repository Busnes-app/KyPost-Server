-- Spec §4.1 Layer 2.1: five non-superuser roles split by trust boundary.
-- Roles are cluster-wide; creation tolerates a concurrent creator, and every
-- run re-asserts the attributes so a drifted role is corrected, not trusted.
DO $roles$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('kypost_owner',     'NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'),
        ('kypost_sysfn',     'NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS'),
        ('kypost',           'LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'),
        ('kypost_receiving', 'LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'),
        ('kypost_purge',     'LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS')
    ) AS t(name, attrs)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r.name) THEN
            BEGIN
                EXECUTE pg_catalog.format('CREATE ROLE %I %s', r.name, r.attrs);
            EXCEPTION WHEN duplicate_object OR unique_violation THEN
                NULL;
            END;
        END IF;
        EXECUTE pg_catalog.format('ALTER ROLE %I %s', r.name, r.attrs);
    END LOOP;

    -- No runtime or workload role may reach a privileged role through
    -- membership (INHERIT or SET ROLE): kypost has no path into kypost_purge,
    -- kypost_receiving, kypost_sysfn or kypost_owner.
    FOR r IN
        SELECT w.rolname AS workload, x.rolname AS target
        FROM pg_catalog.pg_roles w
        JOIN pg_catalog.pg_roles x ON x.oid <> w.oid
        WHERE w.rolname IN ('kypost', 'kypost_receiving', 'kypost_purge')
          AND pg_catalog.pg_has_role(w.oid, x.oid, 'MEMBER')
          AND (x.rolsuper OR x.rolbypassrls OR x.rolcreaterole OR x.rolcreatedb
               OR x.rolname IN ('kypost_owner', 'kypost_sysfn', 'kypost', 'kypost_receiving', 'kypost_purge'))
    LOOP
        RAISE EXCEPTION 'role % can reach privileged role % through membership; revoke it before provisioning', r.workload, r.target
            USING ERRCODE = '42501';
    END LOOP;
END
$roles$;

-- PG18 lifetime bounds with strict ordering idle_in_tx (15 s) < statement
-- (30 s) < transaction (60 s), so transaction_timeout never masks the others.
ALTER ROLE kypost SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE kypost SET statement_timeout = '30s';
ALTER ROLE kypost SET transaction_timeout = '60s';
