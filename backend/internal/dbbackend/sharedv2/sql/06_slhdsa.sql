-- FIPS 205 SLH-DSA-SHA2-192s verification, for sys_authorize_purge: the
-- post-quantum half of a purge order's two signatures. It needs only SHA-256 and
-- SHA-512, which PostgreSQL has built in (ML-DSA would need SHAKE). Verification
-- handles public data only, so it need not be constant time. Owned by
-- kypost_sysfn and executable by no other role.
--
-- Parameters (table 2): n = 24, h = 63, d = 7, h' = 9, a = 14, k = 17, w = 16,
-- m = 39; public key 48 bytes (PK.seed, PK.root), signature 16224 bytes.
-- Hash functions of security category 3 (section 11.2.2), with the 22-byte
-- compressed address layer(1) || tree(8) || type(1) || 12 more bytes:
--   F   = first 24 bytes of SHA-256(PK.seed || 40 zero bytes  || address || M)
--   H,T = first 24 bytes of SHA-512(PK.seed || 104 zero bytes || address || M)
--
-- p_m is M', what slh_verify_internal takes: for the pure external interface,
-- 0x00 || length of the context || context || message (algorithm 24).
CREATE OR REPLACE FUNCTION kypost_rls.slhdsa_verify_internal(p_pub BYTEA, p_m BYTEA, p_sig BYTEA)
RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog AS $fn$
DECLARE
    v_seed  BYTEA;
    v_f     BYTEA;         -- the constant start of F's input
    v_h     BYTEA;         -- the constant start of H's and T's input
    v_md    BYTEA;         -- H_msg's 39 bytes: 30 for FORS, 7 tree index, 2 leaf index
    v_bits  BIT VARYING;
    v_tree  BIGINT := 0;
    v_leaf  INTEGER;
    v_at    INTEGER := 25; -- the next unread signature byte (R came first)
    v_adrs  BYTEA;
    v_keep  BYTEA;
    v_pre   BYTEA;
    v_node  BYTEA;
    v_next  BYTEA;
    v_acc   BYTEA := ''::BYTEA;
    v_idx   INTEGER;
    v_pos   INTEGER;
    v_digit INTEGER;
    v_sum   INTEGER;
BEGIN
    IF p_pub IS NULL OR p_m IS NULL OR p_sig IS NULL
       OR pg_catalog.length(p_pub) <> 48 OR pg_catalog.length(p_sig) <> 16224 THEN
        RETURN FALSE;
    END IF;
    v_seed := pg_catalog.substr(p_pub, 1, 24);
    v_f := v_seed || pg_catalog.decode(pg_catalog.repeat('00', 40), 'hex');
    v_h := v_seed || pg_catalog.decode(pg_catalog.repeat('00', 104), 'hex');

    -- H_msg = MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M'), 39).
    v_md := pg_catalog.substr(pg_catalog.sha512(
        pg_catalog.substr(p_sig, 1, 24) || v_seed
        || pg_catalog.sha512(pg_catalog.substr(p_sig, 1, 24) || p_pub || p_m)
        || pg_catalog.int4send(0)), 1, 39);
    v_bits := ('x' || pg_catalog.encode(pg_catalog.substr(v_md, 1, 30), 'hex'))::BIT(240);
    FOR i IN 30..36 LOOP
        v_tree := (v_tree << 8) | pg_catalog.get_byte(v_md, i);
    END LOOP;
    v_tree := v_tree & ((1::BIGINT << 54) - 1);
    v_leaf := ((pg_catalog.get_byte(v_md, 37) << 8) | pg_catalog.get_byte(v_md, 38)) & 511;

    -- FORS (algorithm 17): 17 trees of height 14, address type 3.
    v_adrs := '\x00'::BYTEA || pg_catalog.int8send(v_tree) || '\x03'::BYTEA || pg_catalog.int4send(v_leaf);
    FOR i IN 0..16 LOOP
        v_idx := pg_catalog.substring(v_bits, i * 14 + 1, 14)::BIT(14)::INTEGER;
        v_pos := (i << 14) + v_idx;
        v_node := pg_catalog.substr(pg_catalog.sha256(v_f || v_adrs || pg_catalog.int4send(0) || pg_catalog.int4send(v_pos)
            || pg_catalog.substr(p_sig, v_at, 24)), 1, 24);
        v_at := v_at + 24;
        FOR j IN 1..14 LOOP
            v_next := pg_catalog.substr(p_sig, v_at, 24);
            v_at := v_at + 24;
            v_pos := v_pos >> 1;
            v_node := pg_catalog.substr(pg_catalog.sha512(v_h || v_adrs || pg_catalog.int4send(j) || pg_catalog.int4send(v_pos)
                || CASE WHEN v_idx & 1 = 0 THEN v_node || v_next ELSE v_next || v_node END), 1, 24);
            v_idx := v_idx >> 1;
        END LOOP;
        v_acc := v_acc || v_node;
    END LOOP;
    -- The FORS public key, address type 4.
    v_node := pg_catalog.substr(pg_catalog.sha512(v_h || '\x00'::BYTEA || pg_catalog.int8send(v_tree) || '\x04'::BYTEA
        || pg_catalog.int4send(v_leaf) || pg_catalog.int8send(0) || v_acc), 1, 24);

    -- The hypertree (algorithm 13): on each of the 7 layers a WOTS+ public key
    -- from the signature, then the path of 9 to that XMSS tree's root.
    FOR l IN 0..6 LOOP
        v_adrs := pg_catalog.set_byte('\x00'::BYTEA, 0, l) || pg_catalog.int8send(v_tree);
        v_keep := pg_catalog.int4send(v_leaf);
        v_acc := ''::BYTEA;
        v_sum := 0;
        FOR i IN 0..50 LOOP
            IF i < 48 THEN
                v_digit := pg_catalog.get_byte(v_node, i >> 1);
                v_digit := CASE WHEN i & 1 = 0 THEN v_digit >> 4 ELSE v_digit & 15 END;
                v_sum := v_sum + 15 - v_digit;
            ELSE
                v_digit := (v_sum >> (4 * (50 - i))) & 15;
            END IF;
            v_next := pg_catalog.substr(p_sig, v_at, 24);
            v_at := v_at + 24;
            v_pre := v_f || v_adrs || '\x00'::BYTEA || v_keep || pg_catalog.int4send(i);
            FOR j IN v_digit..14 LOOP
                v_next := pg_catalog.substr(pg_catalog.sha256(v_pre || pg_catalog.int4send(j) || v_next), 1, 24);
            END LOOP;
            v_acc := v_acc || v_next;
        END LOOP;
        v_node := pg_catalog.substr(pg_catalog.sha512(v_h || v_adrs || '\x01'::BYTEA || v_keep || pg_catalog.int8send(0) || v_acc), 1, 24);
        v_idx := v_leaf;
        FOR j IN 1..9 LOOP
            v_next := pg_catalog.substr(p_sig, v_at, 24);
            v_at := v_at + 24;
            v_node := pg_catalog.substr(pg_catalog.sha512(v_h || v_adrs || '\x02'::BYTEA || pg_catalog.int4send(0)
                || pg_catalog.int4send(j) || pg_catalog.int4send(v_idx >> 1)
                || CASE WHEN v_idx & 1 = 0 THEN v_node || v_next ELSE v_next || v_node END), 1, 24);
            v_idx := v_idx >> 1;
        END LOOP;
        v_leaf := (v_tree & 511)::INTEGER;
        v_tree := v_tree >> 9;
    END LOOP;
    RETURN v_node = pg_catalog.substr(p_pub, 25, 24);
END
$fn$;
