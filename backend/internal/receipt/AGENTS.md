# Receiving receipts

## Purpose

Sign one arrival receipt per mailbox copy and verify it transactionally for native spam reporting.

## Ownership

This package owns the receipt header and binary payload, stripping, copy IDs, signer custody, key states and PostgreSQL advisory locks. Receiving supplies the frozen mailbox, recipient and authenticated transport data. Mailbox admission and actor authorization belong to callers.

## Local Contracts

- P2 callers use `Inspect` only for lock selection, then `LockKey` before the nonce and capability locks. `Authenticate` checks the binding, key state, key interval and signature before returning any generation. Apply `Fresh` on the live database clock after stale-generation checks so a signed, expired request can still resolve to a cancellation fence.

- The physical header is canonical unpadded base64url with a 2,048-byte cap. The signed bytes bind the receiving cell, owner, mailbox, copy ID, frozen recipient and generation, timestamp, authenticated sender and provenance, stripped MIME digest and length, and per-copy nonce.
- `schema.sql` is the whole database side: tables, functions and rights. Only the database administrator runs it (`SetupSQL`), never a KyPost process. A cell gets it from the pinned image (`receiving receipt-keys setup`), so ky-kubernetes keeps no copy. A change here needs a repeat of the set-up on every cell with receiving servers; say so in the changelog.
- The signer role has no right on any table and may call only `register_key`, `lease_key` and `maintain_keys`: assume that a receiving server can be taken over. Every function is `SECURITY DEFINER` with a fixed `search_path`, starts with `lock_keys`, and never lets a caller change or revive another server's key. `CheckAPIView` refuses a signer with more rights. The API logs in directly with a SELECT-only receipt role. `CheckAPI` refuses sessions using a switched role.
- Every hosted receiving process signs with its own key. The private half exists only in its memory: never write it to a disk, the database or a log. `register_key` publishes the public half and the process's lease in one durable transaction, and the key is used only after that commit is confirmed.
- The servers may share the signer login, and key IDs and public keys are public. So the key ID is a hash of a secret from the process's memory and the public key, and `lease_key` asks for that secret. Never log it, store it or send it as part of a statement's text (`OpenSigner` refuses the simple protocol).
- A signing transaction holds the shared rotation lock until its commit and records the signature's time as `last_signed_t`. Functions that end keys take the exclusive lock, so they never overlap a signature and that time is the exact cutoff. The lease only tells which keys to clean up. A process whose key was revoked or ended makes a new one.
- `maintain_keys` ends an active key without a live lease (up to 10 minutes later while a verifier uses it) and deletes the key 30 days and 5 minutes after its last signature. An unknown key ID verifies nothing. It and `contain_signers` handle at most 1,000 keys a call, because every key takes a lock from the table that all database sessions share.
- `revoke_key` and `contain_signers` are for the administrator. Revoking alone doesn't stop a server that was taken over, because it registers a new key; `contain_signers` blocks that and leaves the trusted server's key alone. `register_key` reads its own grant again after it has the lock, because PostgreSQL checked it before the wait.
- `Verify` takes the shared per-key advisory lock before reading the current key row on the caller's READ COMMITTED transaction. Hold that transaction through the intent commit. Revocation and key-state transitions take the exclusive lock and use database time. The verifier keeps no cross-request cache.
- Single-container `VerifyLocal` reads the existing owner-only `local.key` and checks the key ID, authorized binding, signature and 30-day/5-minute clock window. Stop signing and verification before removing or replacing the key. The next stamp creates a missing seed, and old receipts cease to verify.

## Work Guidance

- Never log receipts, addresses, seed bytes or database credentials. Key IDs and state transitions may be logged.
- Keep verification and authorized binding checks in the same transaction in the report phase.

## Verification

- `go test -race ./internal/receipt` checks grammar, content binding, size, stripping and nonces. With `KYPOST_TEST_DATABASE_URL` pointed at a disposable PostgreSQL 18 server it also tests the set-up, role grants, time windows, keys per server, lease expiry, containment, limits, restores and revocation interleavings.
- `go test -run='^$' -fuzz='^FuzzParse$' -fuzztime=20s ./internal/receipt` exercises the untrusted header parser.

## Child DOX Index

None.
