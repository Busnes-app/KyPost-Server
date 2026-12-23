-- Spec §4.1 Layer 2.1: six non-superuser roles split by trust boundary. kypost_system is
-- for the install-wide tables of the areas in system_areas.txt, until each has moved to kypost.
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
        ('kypost_system',    'LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'),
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

    -- Membership, direct or through other roles, inherited or by SET ROLE: these
    -- roles are members of nothing (not of each other, nor of pg_read_all_data),
    -- and nobody but a superuser is a member of one. A member of kypost_sysfn
    -- reads the capability keys. Roles are cluster-wide, so a new, empty database
    -- can meet old memberships.
    FOR r IN
        SELECT m.rolname AS member, x.rolname AS target
        FROM pg_catalog.pg_roles AS m
        JOIN pg_catalog.pg_roles AS x ON x.oid <> m.oid
        WHERE NOT m.rolsuper AND x.rolname <> 'pg_database_owner'
          AND (m.rolname IN ('kypost_owner', 'kypost_sysfn', 'kypost', 'kypost_system', 'kypost_receiving', 'kypost_purge')
               OR x.rolname IN ('kypost_owner', 'kypost_sysfn', 'kypost', 'kypost_system', 'kypost_receiving', 'kypost_purge'))
          AND pg_catalog.pg_has_role(m.oid, x.oid, 'MEMBER')
        ORDER BY 1, 2
    LOOP
        RAISE EXCEPTION 'role % is a member of % (perhaps through another role); revoke that before provisioning', r.member, r.target
            USING ERRCODE = '42501';
    END LOOP;
END
$roles$;

-- PG18 lifetime bounds with strict ordering idle_in_tx (15 s) < statement
-- (30 s) < transaction (60 s), so transaction_timeout never masks the others.
ALTER ROLE kypost SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE kypost SET statement_timeout = '30s';
ALTER ROLE kypost SET transaction_timeout = '60s';
-- Today's bounds for the same work: a sweep over an install-wide table is one long
-- transaction, so this role has no transaction_timeout.
ALTER ROLE kypost_system SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE kypost_system SET statement_timeout = '60s';
-- One mailbox is erased in one statement, however large it is.
ALTER ROLE kypost_purge SET idle_in_transaction_session_timeout = '30s';
-- A slow statement is logged without its values: they hold addresses, token hashes and
-- the proofs of the resolvers (08_fixed.sql). Only a superuser may change this.
ALTER ROLE kypost SET log_parameter_max_length = 0;
ALTER ROLE kypost_system SET log_parameter_max_length = 0;
