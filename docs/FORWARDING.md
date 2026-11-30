# Automatic forwarding on a dedicated KyPost install

Automatic forwarding is off by default. It is separate from the manual **Forward** action. It requires the local native SMTP receiver with strict Rspamd scanning and an operator-qualified SMTP relay. It is not available to hosted cells, shared mailboxes, Cloudflare pickup, or external IMAP accounts. Only new mail arriving after the applicable consent can forward. KyPost does not decrypt previously sealed mail or sender-encrypted messages to forward them.

## Qualify the relay before enabling it

Use an operator-controlled relay that preserves the submitted visible MIME and original DKIM signature, accepts KyPost's SRS envelope sender unchanged, and produces authenticated feedback. Verify each property from the receiving server, not just from the submission reply. SRS gives the forwarding envelope its own SPF identity; it does not make that domain align with the original From under DMARC. Configure SPF and return routing for a dedicated return domain, and verify that a recipient rejecting the message or reporting abuse can be mapped to the actual attempt. Do not feed unauthenticated inbound SMTP reports to the feedback endpoint just because they address a valid SRS return path. A provider that changes signed headers or replaces the return path is not qualified.

With the receiver, API and daemon stopped, provision `forwarding.json` in `SECRET_DIR` as a regular mode-0600 file, readable by KyPost. The operator supplies these fields:

- `Qualified`: set `true` only after the checks above pass.
- `Relay`: fixed TLS relay `hostname:port` with STARTTLS and a certificate trusted by the system trust store. The destination never supplies the relay host.
- `From`: operator-owned address for verification mail. `ReturnDomain`: the dedicated DNS return domain for SRS.
- `Username` and `Password`: both empty or both configured. If present, KyPost submits them only after verifying TLS and the relay identity.
- `Key` and `FeedbackToken`: independently generated 32-byte random values, each hex-encoded. Keep both out of version control, logs and shared files. The relay needs the feedback token, not the queue key.

Set `SERVER_BASE_URL` to the public HTTPS origin and use the [strict Rspamd overlay](RECEIVING_SETUP.md#optional-rspamd-sidecar). Restart the processes together. The pinned Maddy and Rspamd fixtures qualify the test path only; they do not qualify an operator's internet-facing relay. No relay profile is provided for hosted or table-mode installs.

The trusted relay posts to `POST /api/forwarding/feedback` over HTTPS with `Authorization: Bearer <FeedbackToken>` and JSON fields `from` (envelope sender; empty for a bounce), `to` (SRS return path), `recipient` (actual envelope destination from the relay), and `report` (base64-encoded MIME, at most 256 KiB decoded). A `204` means the authenticated submission was processed without a retryable error, not that it matched an attempt. KyPost checks the authenticated, expiring return path, the attempted recipient and matching report fields. It handles hard failure and abuse, does not retransmit the report, and stores neither report MIME nor SMTP diagnostics. Suppression and pause checks use the existing sending reputation state; forwarding has its own attempt budget.

## Member controls and local retention

In Settings → Mail → Forwarding, request verification of the destination and confirm from that inbox. Verification does not enable forwarding. In KyPost, use the separate activation control and acknowledge that the destination mail service can read the forwarded message and attachments. The local copy follows the normal mailbox encryption policy. Keep a copy is on by default. A scan that did not finish with a clean decision, a rule that routes to Junk or Trash, or a message still requiring classifier work does not forward. The receiver does not start new classifier calls for forwarding.

A no-copy forward requires one frozen recipient mailbox and an original that KyPost can seal to its owner's key. Otherwise KyPost keeps a local copy. In no-copy mode the sealed original remains in the quota-charged buffer until a definitive SMTP acceptance; revocation, expiry, rejection or an ambiguous reply take the local path. A later bounce cannot reconstruct an original already settled without a local copy. Only definite pre-DATA failures retry, within the same 15-minute delivery limit and three-attempt ceiling.

To disable forwarding for the install, stop all three processes, remove the profile from `SECRET_DIR`, and restart. Pending originals file locally when ordinary import resumes. Verify the spool has drained before rolling back to a binary that does not understand the sealed fallback. Do not restore the profile from a mailbox backup and assume a pending job or old consent can authorize new sends. Requalify the operator profile separately after recovery.

In **Settings → Filters**, choose **Redirect and keep a copy** and select a verified destination. This is independent of the forward-all switch. Confirm the change with your account credential (and second factor if enrolled) or KySignOn. The Sieve editor uses `redirect :copy "address@example.test";` with `require "copy";`. Only the first matching redirect applies; `stop` can prevent it. If forward-all chooses the same address, KyPost sends once and keeps the local copy even if the global keep-copy switch is off. Historical mail, manual runs and quarantine releases never redirect. Rules whose destination is removed or its proof expires stay inactive; you can disable or delete them individually without renewing the destination.

In **Settings → Mail → Forwarding**, expand **Forwarding outcomes (last 30 days)**. Counts are for arrivals, not attempts, and appear for mail observed by this version. They distinguish relay acceptance, reported failure, uncertain acceptance, waiting for the relay, and mail kept locally without egress (including when no trusted scan verdict was available). A message sent to two destinations counts once; failure or uncertainty on one affects that message’s outcome. The relay's acceptance is not proof of inbox delivery.

### After a restore

New capsules and restic snapshots contain saved destinations, filter rules, recent outcomes and ordinary receipt obligations. They exclude pending forwarding ciphertext, old confirmation challenges and the operator’s `forwarding.json` (including its keys and relay credential). The restore also strips pending jobs and consent from older snapshots before publication. Still-pending originals stay on the ordinary local path; already-discarded no-copy originals cannot be recovered. Requalify and provision the operator profile separately, then reverify the destination and explicitly enable forward-all or confirm the saved redirect rules again. Re-enabling cannot send mail already in the restored buffer.

The full design and launch gates are in [the approved spec](superpowers/specs/2026-11-29-blocks-and-forwarding-design.md).
