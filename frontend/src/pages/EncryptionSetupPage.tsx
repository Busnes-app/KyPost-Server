import { useEffect, useEffectEvent, useState } from "react";
import { Navigate } from "react-router";
import { getPGPIdentity, type PGPIdentity } from "../api/pgp";
import { useAuth } from "../auth";
import { APP_NAME } from "../brand";
import { PgpUnlockDialog } from "../components/PgpUnlockDialog";
import { loadPGPSession, subscribePGPSession, type PGPSessionState } from "../lib/pgpSession";
import { dismissSetup } from "../lib/setupDismissal";
import { MailKeys, type PreparedRecoveryBackup } from "./security/sections/MailKeys";
import { EmailServer } from "../settings/sections/EmailServer";

/**
 * First sign-in encryption setup. It reuses Security → Encryption's key
 * creation, import, recovery and incoming-encryption controls; the server
 * decides when setup is complete and holds mail until then if it is required.
 */
export function EncryptionSetupPage({ onRefresh }: { onRefresh: () => Promise<void> }) {
  const { userId = "", encryptionSetup: setup, nativeOnly } = useAuth();
  const [pgpIdentity, setPgpIdentity] = useState<PGPIdentity | null>(null);
  const [pgpLoading, setPgpLoading] = useState(true);
  const [pgpSession, setPgpSession] = useState<PGPSessionState | null>(null);
  const [unlockOpen, setUnlockOpen] = useState(false);
  // Lifted here, as on SecurityPage: the recovery secret is shown once.
  const [recoverySecret, setRecoverySecret] = useState("");
  const [recoveryBackup, setRecoveryBackup] = useState<PreparedRecoveryBackup | null>(null);
  const [leaving, setLeaving] = useState(false);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getPGPIdentity()
      .then((id) => { if (!cancelled) setPgpIdentity(id); })
      .catch(() => { if (!cancelled) setPgpIdentity(null); })
      .finally(() => { if (!cancelled) setPgpLoading(false); });
    return () => { cancelled = true; };
  }, []);
  useEffect(() => subscribePGPSession(setPgpSession), []);
  useEffect(() => { void loadPGPSession(); }, []);
  // Creating, importing or restoring a key and storing a recovery copy each
  // move the PGP revision; re-read setup then so each step shows done at once.
  const refresh = useEffectEvent(() => { void onRefresh(); });
  const pgpRevision = pgpSession?.bootstrap?.pgpRevision;
  useEffect(() => { if (pgpRevision !== undefined) refresh(); }, [pgpRevision]);

  if (!setup || leaving) {
    return <Navigate to="/read" replace />;
  }
  const canFinish = !setup.required && setup.hasKey && setup.hasRecovery;
  const incomingRequired = setup.incomingPolicy === "required";

  async function finish() {
    await onRefresh();
    setChecked(true);
  }
  if (checked && canFinish) {
    return <Navigate to="/read" replace />;
  }

  return (
    <section className="panel sec-page" aria-labelledby="encryption-setup-heading">
      <header className="sec-header">
        <h2 id="encryption-setup-heading">Set up email encryption</h2>
        <p>
          {setup.required
            ? "Your administrator requires an encryption key. Your mail opens once these steps are done."
            : nativeOnly
              ? "Protect your mail with your own encryption key."
              : "Protect your mail with your own encryption key. You can also do this later in Security → Encryption."}
        </p>
      </header>

      <ol className="sec-custody sec-steps">
        <li>
          <p className="sec-eyebrow">1. Key {setup.hasKey ? "· done" : ""}</p>
          <p>Create a new key, or import one you already use (from Proton, mailbox.org or GnuPG). It is made and encrypted in this browser; the server never sees it unencrypted.</p>
        </li>
        <li>
          <p className="sec-eyebrow">2. Recovery {setup.hasRecovery ? "· done" : ""}</p>
          <p>Your key is locked with your password, so a forgotten password means unreadable mail. Download a recovery backup, keep its recovery code somewhere safe, then confirm you saved it to store the server copy. Setup cannot finish without it.</p>
        </li>
        <li>
          <p className="sec-eyebrow">3. Encrypt all incoming mail {incomingRequired ? (nativeOnly ? "· always on for hosted mailboxes" : "· required by your administrator") : ""}{setup.incomingEnabled ? " · on" : ""}</p>
          <ul>
            <li>Mail is encrypted to your key as soon as it arrives. It&apos;s stored encrypted, and only your devices can read it.</li>
            <li>Senders who don&apos;t use encryption send it to us in plaintext. We encrypt it on arrival; we can&apos;t stop the sending server from seeing it.</li>
            <li>Server search and body filter rules can only use headers once mail is encrypted; AI labels are applied as mail arrives, before it is encrypted.</li>
          </ul>
          <p>{incomingRequired || nativeOnly ? "" : "You can change this later in Security → Encryption."}</p>
        </li>
        <li>
          <p className="sec-eyebrow">4. Publish</p>
          <p>Your public key is published for your addresses so others can find it and send you encrypted mail.</p>
        </li>
      </ol>

      {pgpSession?.bootstrap && (pgpSession.bootstrap.suggestedUserIDs ?? []).length === 0 ? (
        nativeOnly ? (
          <MailboxCard reason={pgpSession.bootstrap.mailbox} />
        ) : (
          <section className="sec-card" aria-labelledby="setup-mail-account-heading">
            <div className="sec-card-head">
              <p className="sec-eyebrow">First</p>
              <h3 id="setup-mail-account-heading">Set up your mail account</h3>
            </div>
            <p className="sec-muted">Your key needs your email address. Connect your mail account here, then create your key below.</p>
            <EmailServer onSaved={() => void loadPGPSession()} />
          </section>
        )
      ) : null}

      <div className="sec-layout">
        <MailKeys
          pgpIdentity={pgpIdentity}
          setPgpIdentity={setPgpIdentity}
          pgpLoading={pgpLoading}
          pgpSession={pgpSession}
          setUnlockOpen={setUnlockOpen}
          recoveryBackup={recoveryBackup}
          setRecoveryBackup={setRecoveryBackup}
          recoverySecret={recoverySecret}
          setRecoverySecret={setRecoverySecret}
          incomingDefaultOn={setup.incomingPolicy !== "off"}
          onIncomingSaved={() => void onRefresh()}
        />
      </div>

      {checked && !canFinish ? (
        <p className="notice notice-error" role="alert">
          {!setup.hasKey
            ? "Create or import a key first."
            : !setup.hasRecovery
              ? "Store a recovery copy first: download the backup, save its recovery code, then confirm."
              : "Turn on Encrypt incoming mail first; your administrator requires it."}
        </p>
      ) : null}

      <div className="actions">
        <button type="button" className="btn" onClick={() => void finish()}>Finish setup</button>
        {!setup.required ? (
          <button type="button" className="btn" disabled={!!recoverySecret} onClick={() => { dismissSetup(userId); setLeaving(true); }}>
            Not now
          </button>
        ) : null}
      </div>

      <PgpUnlockDialog
        open={unlockOpen}
        reason="to unlock your PGP key for this session"
        onUnlocked={() => setUnlockOpen(false)}
        onCancel={() => setUnlockOpen(false)}
      />
    </section>
  );
}

const MAILBOX_CARDS = {
  pending: {
    heading: "Your mailbox address is not ready yet",
    text: "Your hosted mailbox is configured automatically and does not use external IMAP settings. Reload in a moment, or contact support if your address still does not appear.",
  },
  none: {
    heading: `No ${APP_NAME} mailbox on this account`,
    text: "This account has no hosted mailbox. Sign in with your everyday account.",
  },
  administrator: {
    heading: `No ${APP_NAME} mailbox on this account`,
    text: "This account has no hosted mailbox. Sign in with your everyday account.",
  },
  unavailable: {
    heading: "Your mailbox could not be checked",
    text: "The server could not check your hosted mailbox. Try again later, or contact support if this continues.",
  },
};

function MailboxCard({ reason }: { reason?: string }) {
  const card = MAILBOX_CARDS[reason as keyof typeof MAILBOX_CARDS] ?? MAILBOX_CARDS.pending;
  return (
    <section className="sec-card" aria-labelledby="setup-mail-account-heading">
      <div className="sec-card-head">
        <p className="sec-eyebrow">Mailbox provisioning</p>
        <h3 id="setup-mail-account-heading">{card.heading}</h3>
      </div>
      <p className="notice" role="status">{card.text}</p>
    </section>
  );
}
