# Receiving receipts

## Purpose

Sign one arrival receipt per mailbox copy and verify it transactionally for future reporting.

## Ownership

This package owns the receipt header and binary payload, stripping, copy IDs, signer custody, key states and PostgreSQL advisory locks. Receiving supplies the frozen mailbox, recipient and authenticated transport data. Mailbox admission and actor authorization belong to callers.

## Local Contracts

- The physical header is canonical unpadded base64url with a 2,048-byte cap. The signed bytes bind the receiving cell, owner, mailbox, copy ID, frozen recipient and generation, timestamp, authenticated sender and provenance, stripped MIME digest and length, and per-copy nonce.
- The PostgreSQL signer role owns the `kypost_receipt` schema and the receiver-only private volume. The API role can select the public verification table. Single-container receiving uses an owner-only local seed.
- Under the rotation lock, publish the key before targeting it. Each live signer loads and checks the target seed before acknowledging it. A signing transaction clears its key bytes before releasing the shared rotation lock. The controller removes old private material only when all live leases have moved, under the exclusive per-key lock. Expired leases cannot authorize signing.
- `Verify` takes the shared per-key advisory lock before reading the current key row on the caller's READ COMMITTED transaction. Hold that transaction through the intent commit. Revocation and key-state transitions take the exclusive lock and use database time. The verifier keeps no cross-request cache.

## Work Guidance

- Never log receipts, addresses, seed bytes or database credentials. Key IDs and state transitions may be logged.
- Keep verification and authorized binding checks in the same transaction in the report phase.

## Verification

- `go test -race ./internal/receipt` checks grammar, content binding, size, stripping and nonces. With `KYPOST_TEST_DATABASE_URL` pointed at a disposable PostgreSQL 18 server it also tests role grants, time windows, signer fencing and revocation interleavings.
- `go test -run='^$' -fuzz='^FuzzParse$' -fuzztime=20s ./internal/receipt` exercises the untrusted header parser.

## Child DOX Index

None.
