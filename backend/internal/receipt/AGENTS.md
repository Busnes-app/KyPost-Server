# Receiving receipts

## Purpose

Sign one arrival receipt per mailbox copy and verify it transactionally for native spam reporting.

## Ownership

This package owns the receipt header and binary payload, stripping, copy IDs, signer custody, key states and PostgreSQL advisory locks. Receiving supplies the frozen mailbox, recipient and authenticated transport data. Mailbox admission and actor authorization belong to callers.

## Local Contracts

- P2 callers use `Inspect` only for lock selection, then `LockKey` before the nonce and capability locks. `Authenticate` checks the binding, key state, key interval and signature before returning any generation. Apply `Fresh` on the live database clock after stale-generation checks so a signed, expired request can still resolve to a cancellation fence.

- The physical header is canonical unpadded base64url with a 2,048-byte cap. The signed bytes bind the receiving cell, owner, mailbox, copy ID, frozen recipient and generation, timestamp, authenticated sender and provenance, stripped MIME digest and length, and per-copy nonce.
- The PostgreSQL signer role can write the `kypost_receipt` schema. The API logs in directly with a SELECT-only receipt role. `CheckAPI` refuses sessions using a switched role.
- Every hosted receiving process signs with its own key. The private half exists only in its memory: never write it to a disk, the database or a log. `renew` publishes the public half and the process's lease in one durable transaction, and the key is used only after that commit is confirmed.
- A signing transaction holds the shared rotation lock and renews the lease only while its key is `active`, so `Maintain` and `Revoke`, which take the exclusive lock, never overlap a signature. A process whose key was revoked or ended with its lease makes a new one.
- `Maintain` gives an active key without a live lease its verification cutoff (`last_signed_t`) and deletes the key 30 days and 5 minutes later. An unknown key ID verifies nothing. Its statements, `renew` and `use` need only SELECT, INSERT, UPDATE and DELETE on `receipt_verify_keys` and `receipt_signers`; keep it so, because a cell's signer role gets no more.
- `Verify` takes the shared per-key advisory lock before reading the current key row on the caller's READ COMMITTED transaction. Hold that transaction through the intent commit. Revocation and key-state transitions take the exclusive lock and use database time. The verifier keeps no cross-request cache.
- Single-container `VerifyLocal` reads the existing owner-only `local.key` and checks the key ID, authorized binding, signature and 30-day/5-minute clock window. Stop signing and verification before removing or replacing the key. The next stamp creates a missing seed, and old receipts cease to verify.

## Work Guidance

- Never log receipts, addresses, seed bytes or database credentials. Key IDs and state transitions may be logged.
- Keep verification and authorized binding checks in the same transaction in the report phase.

## Verification

- `go test -race ./internal/receipt` checks grammar, content binding, size, stripping and nonces. With `KYPOST_TEST_DATABASE_URL` pointed at a disposable PostgreSQL 18 server it also tests role grants, time windows, keys per server, lease expiry and revocation interleavings.
- `go test -run='^$' -fuzz='^FuzzParse$' -fuzztime=20s ./internal/receipt` exercises the untrusted header parser.

## Child DOX Index

None.
