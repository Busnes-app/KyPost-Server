-- RFC 8032 Ed25519 verification over numeric arithmetic, for sys_authorize_purge.
-- PostgreSQL ships no Ed25519 (pgcrypto has none), and the spec pins only the
-- purge authority's public keys in the database. Verification handles public
-- data only, so it need not be constant time. Owned by kypost_sysfn and
-- executable by no other role. Mirrors Go's crypto/ed25519.Verify: S must be
-- canonical (S < L), the signature's R bytes must equal the encoding of
-- [S]B - [k]A, and A must decode (here also canonically: y < p).

CREATE OR REPLACE FUNCTION kypost_rls.ed_le(p_b BYTEA)
RETURNS NUMERIC LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $fn$
DECLARE
    v NUMERIC := 0;
BEGIN
    FOR i IN REVERSE pg_catalog.length(p_b) - 1..0 LOOP
        v := v * 256 + pg_catalog.get_byte(p_b, i);
    END LOOP;
    RETURN v;
END
$fn$;

CREATE OR REPLACE FUNCTION kypost_rls.ed_pow(p_b NUMERIC, p_e NUMERIC, p_m NUMERIC)
RETURNS NUMERIC LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $fn$
DECLARE
    r NUMERIC := 1;
    b NUMERIC := pg_catalog.mod(p_b, p_m);
    e NUMERIC := p_e;
BEGIN
    WHILE e > 0 LOOP
        IF pg_catalog.mod(e, 2) = 1 THEN
            r := pg_catalog.mod(r * b, p_m);
        END IF;
        b := pg_catalog.mod(b * b, p_m);
        e := pg_catalog.div(e, 2);
    END LOOP;
    RETURN r;
END
$fn$;

-- Unified extended-coordinate addition for a = -1 (complete for Ed25519).
CREATE OR REPLACE FUNCTION kypost_rls.ed_add(p NUMERIC[], q NUMERIC[])
RETURNS NUMERIC[] LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $fn$
DECLARE
    m  CONSTANT NUMERIC := 57896044618658097711785492504343953926634992332820282019728792003956564819949;
    d2 CONSTANT NUMERIC := 16295367250680780974490674513165176452449235426866156013048779062215315747161;
    a NUMERIC; b NUMERIC; c NUMERIC; dd NUMERIC; e NUMERIC; f NUMERIC; g NUMERIC; h NUMERIC;
BEGIN
    a := pg_catalog.mod((p[2] - p[1] + m) * (q[2] - q[1] + m), m);
    b := pg_catalog.mod((p[2] + p[1]) * (q[2] + q[1]), m);
    c := pg_catalog.mod(pg_catalog.mod(p[4] * d2, m) * q[4], m);
    dd := pg_catalog.mod(2 * p[3] * q[3], m);
    e := pg_catalog.mod(b - a + m, m);
    f := pg_catalog.mod(dd - c + m, m);
    g := pg_catalog.mod(dd + c, m);
    h := pg_catalog.mod(b + a, m);
    RETURN ARRAY[pg_catalog.mod(e * f, m), pg_catalog.mod(g * h, m), pg_catalog.mod(f * g, m), pg_catalog.mod(e * h, m)];
END
$fn$;

CREATE OR REPLACE FUNCTION kypost_rls.ed_mul(p_s NUMERIC, p NUMERIC[])
RETURNS NUMERIC[] LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $fn$
DECLARE
    r NUMERIC[] := ARRAY[0, 1, 1, 0]::NUMERIC[];
    q NUMERIC[] := p;
    s NUMERIC := p_s;
BEGIN
    WHILE s > 0 LOOP
        IF pg_catalog.mod(s, 2) = 1 THEN
            r := kypost_rls.ed_add(r, q);
        END IF;
        q := kypost_rls.ed_add(q, q);
        s := pg_catalog.div(s, 2);
    END LOOP;
    RETURN r;
END
$fn$;

-- Decodes a 32-byte point (RFC 8032 §5.1.3); NULL when invalid.
CREATE OR REPLACE FUNCTION kypost_rls.ed_decode(p_b BYTEA)
RETURNS NUMERIC[] LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $fn$
DECLARE
    m    CONSTANT NUMERIC := 57896044618658097711785492504343953926634992332820282019728792003956564819949;
    d    CONSTANT NUMERIC := 37095705934669439343138083508754565189542113879843219016388785533085940283555;
    sqm1 CONSTANT NUMERIC := 19681161376707505956807079304988542015446066515923890162744021073123829784752;
    v_sign INTEGER;
    y NUMERIC; u NUMERIC; v NUMERIC; x NUMERIC; vx2 NUMERIC;
BEGIN
    IF pg_catalog.length(p_b) <> 32 THEN
        RETURN NULL;
    END IF;
    v_sign := pg_catalog.get_byte(p_b, 31) >> 7;
    y := kypost_rls.ed_le(pg_catalog.set_byte(p_b, 31, pg_catalog.get_byte(p_b, 31) & 127));
    IF y >= m THEN
        RETURN NULL;
    END IF;
    u := pg_catalog.mod(y * y - 1 + m, m);
    v := pg_catalog.mod(d * y * y + 1, m);
    x := pg_catalog.mod(u * kypost_rls.ed_pow(v, 3, m), m);
    x := pg_catalog.mod(x * kypost_rls.ed_pow(pg_catalog.mod(u * kypost_rls.ed_pow(v, 7, m), m), (m - 5) / 8, m), m);
    vx2 := pg_catalog.mod(v * x * x, m);
    IF vx2 = u THEN
        NULL;
    ELSIF vx2 = pg_catalog.mod(m - u, m) THEN
        x := pg_catalog.mod(x * sqm1, m);
    ELSE
        RETURN NULL;
    END IF;
    IF x = 0 AND v_sign = 1 THEN
        RETURN NULL;
    END IF;
    IF pg_catalog.mod(x, 2) <> v_sign THEN
        x := m - x;
    END IF;
    RETURN ARRAY[x, y, 1, pg_catalog.mod(x * y, m)];
END
$fn$;

CREATE OR REPLACE FUNCTION kypost_rls.ed_encode(p NUMERIC[])
RETURNS BYTEA LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $fn$
DECLARE
    m CONSTANT NUMERIC := 57896044618658097711785492504343953926634992332820282019728792003956564819949;
    zi NUMERIC := kypost_rls.ed_pow(p[3], m - 2, m);
    x NUMERIC := pg_catalog.mod(p[1] * zi, m);
    y NUMERIC := pg_catalog.mod(p[2] * zi, m);
    v_out BYTEA := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
    FOR i IN 0..31 LOOP
        v_out := pg_catalog.set_byte(v_out, i, pg_catalog.mod(y, 256)::INTEGER);
        y := pg_catalog.div(y, 256);
    END LOOP;
    IF pg_catalog.mod(x, 2) = 1 THEN
        v_out := pg_catalog.set_byte(v_out, 31, pg_catalog.get_byte(v_out, 31) | 128);
    END IF;
    RETURN v_out;
END
$fn$;

CREATE OR REPLACE FUNCTION kypost_rls.ed25519_verify(p_pub BYTEA, p_msg BYTEA, p_sig BYTEA)
RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog AS $fn$
DECLARE
    m  CONSTANT NUMERIC := 57896044618658097711785492504343953926634992332820282019728792003956564819949;
    l  CONSTANT NUMERIC := 7237005577332262213973186563042994240857116359379907606001950938285454250989;
    b_x CONSTANT NUMERIC := 15112221349535400772501151409588531511454012693041857206046113283949847762202;
    b_y CONSTANT NUMERIC := 46316835694926478169428394003475163141307993866256225615783033603165251855960;
    a NUMERIC[];
    s NUMERIC;
    k NUMERIC;
    r NUMERIC[];
BEGIN
    IF p_pub IS NULL OR p_msg IS NULL OR p_sig IS NULL
       OR pg_catalog.length(p_pub) <> 32 OR pg_catalog.length(p_sig) <> 64 THEN
        RETURN FALSE;
    END IF;
    s := kypost_rls.ed_le(pg_catalog.substr(p_sig, 33, 32));
    IF s >= l THEN
        RETURN FALSE;
    END IF;
    a := kypost_rls.ed_decode(p_pub);
    IF a IS NULL THEN
        RETURN FALSE;
    END IF;
    k := pg_catalog.mod(kypost_rls.ed_le(pg_catalog.sha512(pg_catalog.substr(p_sig, 1, 32) || p_pub || p_msg)), l);
    -- R' = [S]B + [k](-A)
    r := kypost_rls.ed_add(
        kypost_rls.ed_mul(s, ARRAY[b_x, b_y, 1, pg_catalog.mod(b_x * b_y, m)]),
        kypost_rls.ed_mul(k, ARRAY[pg_catalog.mod(m - a[1], m), a[2], a[3], pg_catalog.mod(m - a[4], m)]));
    RETURN kypost_rls.ed_encode(r) = pg_catalog.substr(p_sig, 1, 32);
END
$fn$;
