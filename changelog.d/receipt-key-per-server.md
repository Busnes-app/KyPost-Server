Changed

- **Hosted receiving servers no longer share a signing key.** Each one makes its own key for receipts when it starts and keeps it in memory only, so the two servers can run on different hosts and no key lies on a disk. The volume `kypost_receipt_signer` and the command `receiving receipt-keys rotate` are gone; restart a server to change its key. **Upgrade** a hosted preview by stopping both receiving servers, running `receiving receipt-keys init` again and starting them; then remove the volume. Older receipts still verify. Self-hosted installs don't change.
