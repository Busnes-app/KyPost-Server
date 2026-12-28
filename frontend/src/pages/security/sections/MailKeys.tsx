import { ChangeEvent, FormEvent, useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { IncomingEncryption } from "./IncomingEncryption";
import { usePasswordPrompt } from "../../../components/PasswordPrompt";
import { toErrorMessage } from "../../../api/client";
import {
  deletePGPIdentity,
  getPGPBootstrap,
  requirePGPRevision,
  getRecoveryBackup,
  putRecoveryEnvelope,
  storeClientPGPIdentity,
  rewrapPGPPrivateKey,
  exportLegacyPGPKey,
  getPGPDiscoverySettings,
  updatePGPDiscoverySettings,
  listDiscoverySuppressions,
  removeDiscoverySuppression,
  type PGPIdentity,
  type DiscoverySettings,
  type DiscoverySuppression
} from "../../../api/pgp";
import { preparePQUpgrade, commitPQUpgrade, type PreparedPQUpgrade } from "../../../lib/pgpUpgrade";
import {
  getArchiveReencryptState,
  subscribeArchiveReencrypt,
  type ArchiveReencryptState
} from "../../../lib/pgpArchiveReencrypt";
import { validateKeyringSnapshot } from "../../../lib/pgpKeyring";
import { generateIdentity, importIdentity } from "../../../lib/pgpClient";
import {
  createRecoveryBackup,
  requireUnlockedKey,
  requireUnlockedKeyMaterial,
  restoreRecoveryBackup,
  wrapPrivateKey,
  type RecoveryBackup
} from "../../../lib/keyVault";
import {
  lockPGPSession,
  acceptCommittedPGPKey,
  restorePGPKeyring,
  storePGPKeyringRecovery,
  unlockedPGPIdentity,
  loadPGPSession,
  rewrapUnlockedKeyUnder,
  unlockPGPSession,
  type PGPSessionState
} from "../../../lib/pgpSession";
import { listContacts, type Contact } from "../../../api/contacts";

import { useAuth } from "../../../auth";
import { lastRecoveryDrill, recordRecoveryDrill } from "../../../lib/recoveryDrill";
import { ACCOUNT_NAME, APP_NAME, TRUST_TEXT } from "../../../brand";

export type PreparedRecoveryBackup = { backup: RecoveryBackup; expectedRevision: number };

const noop = () => {};

const MIN_PASSPHRASE_LENGTH = 12;

export type MailKeysProps = {
  /** Optional so this renders (as "loading") with zero props. */
  pgpIdentity?: PGPIdentity | null;
  setPgpIdentity?: (identity: PGPIdentity | null) => void;
  pgpLoading?: boolean;
  pgpSession?: PGPSessionState | null;
  /** Opens SecurityPage's page-level PgpUnlockDialog. */
  setUnlockOpen?: (open: boolean) => void;
  // Lifted to SecurityPage rather than local: this is the one-time secret
  // that opens a just-downloaded PGP recovery backup, shown exactly once and
  // never re-derivable. Before this split, SecurityPage never unmounted on a
  // tab switch, so the reveal survived one; now the tab strip can unmount
  // this component mid-display, and a local copy would be silently destroyed
  // by switching to Sign-in or Devices and back. Lifting it, like
  // recoveryCodes on SignIn, means it is simply still there when this
  // remounts.
  recoveryBackup?: PreparedRecoveryBackup | null;
  setRecoveryBackup?: (backup: PreparedRecoveryBackup | null) => void;
  recoverySecret?: string;
  setRecoverySecret?: (secret: string) => void;
  /** First sign-in setup: preselect "Encrypt incoming mail". */
  incomingDefaultOn?: boolean;
  /** Called after the incoming encryption choice is saved. */
  onIncomingSaved?: () => void;
};

function archiveReencryptSummary(state: ArchiveReencryptState, unlocked: boolean): string {
  switch (state.kind) {
    case "running":
      return state.reencrypted > 0
        ? `Re-encrypting stored v4 mail to v6 in the background (${state.reencrypted} updated)…`
        : "Checking stored mail for v4 messages to re-encrypt to v6…";
    case "done":
      return state.reencrypted > 0
        ? `Stored v4 mail updated to v6 (${state.reencrypted} re-encrypted).`
        : "Stored encrypted mail is up to date on v6.";
    case "incomplete": {
      const parts: string[] = [];
      if (state.reencrypted > 0) parts.push(`${state.reencrypted} re-encrypted`);
      if (state.skipped > 0) parts.push(`${state.skipped} skipped`);
      if (state.failed > 0) parts.push(`${state.failed} failed`);
      const detail = parts.length > 0 ? ` (${parts.join(", ")})` : "";
      return state.pageLimitReached
        ? `Stored v4 mail scan paused at the page limit${detail} and will continue on the next unlock.`
        : `Stored v4 mail scan finished with unconverted messages${detail}. Remaining mail will be retried on the next unlock.`;
    }
    case "paused":
      return state.reason === "locked"
        ? "Unlock your key to continue re-encrypting stored v4 mail to v6."
        : "Stored v4 mail re-encryption paused.";
    case "error":
      return "Stored v4 mail re-encryption encountered an error and will resume on the next unlock.";
    case "idle":
      return unlocked
        ? "Stored v4 mail is re-encrypted to v6 in the background."
        : "Unlock your key to re-encrypt stored v4 mail to v6 in the background.";
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

export function MailKeys({
  pgpIdentity = null,
  setPgpIdentity = noop,
  pgpLoading = false,
  pgpSession = null,
  setUnlockOpen = noop,
  recoveryBackup: preparedRecovery = null,
  setRecoveryBackup = noop,
  recoverySecret = "",
  setRecoverySecret = noop,
  incomingDefaultOn = false,
  onIncomingSaved
}: MailKeysProps = {}) {
  const { userId, hasPassword, ssoSession, nativeOnly } = useAuth();
  const [askPassword, passwordPrompt] = usePasswordPrompt();
  const [archiveReencrypt, setArchiveReencrypt] = useState<ArchiveReencryptState>(getArchiveReencryptState);
  useEffect(() => subscribeArchiveReencrypt(setArchiveReencrypt), []);
  // An SSO-only account seals its key under an encryption passphrase, and the
  // server confirms key changes with KySignOn rather than asking for a secret.
  const passphraseMode = hasPassword === false;
  const secretName = passphraseMode ? "encryption passphrase" : "account password";
  // The step-up credential for a secret the user typed. An encryption
  // passphrase is not one: KySignOn confirms instead, and nothing derived from
  // the passphrase is sent.
  const stepUpSecret = (secret: string) => (passphraseMode ? "" : secret);

  /**
   * Asks an account with no password to choose the encryption passphrase that
   * seals its private key. Typed twice: a typo here seals the key under a
   * secret nobody knows, and the server cannot help.
   */
  async function askNewPassphrase(): Promise<string | null> {
    if (!ssoSession) {
      // Only KySignOn can confirm a key change for an account with no password.
      setPgpStatus(`This account has no password. Sign in with ${ACCOUNT_NAME} to set up email encryption.`);
      return null;
    }
    const first = await askPassword(
      `Choose an encryption passphrase of at least ${MIN_PASSPHRASE_LENGTH} characters.\n\n` +
        `Your account signs in with ${ACCOUNT_NAME} and has no password, so this passphrase encrypts your private key before it ` +
        "leaves this browser. You will enter it to read or send encrypted mail. This server cannot recover it.",
      "Encryption passphrase"
    );
    if (!first) return null;
    if (first.length < MIN_PASSPHRASE_LENGTH) {
      setPgpStatus(`The passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters. Nothing was changed.`);
      return null;
    }
    if ((await askPassword("Type the encryption passphrase again.", "Encryption passphrase")) !== first) {
      setPgpStatus("The passphrases did not match. Nothing was changed.");
      return null;
    }
    return first;
  }
  const recoveryBackup = preparedRecovery?.backup ?? null;
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const [pgpBusy, setPgpBusy] = useState(false);
  const [pqUpgrade, setPQUpgrade] = useState<PreparedPQUpgrade | null>(null);
  const [pqRecoverySaved, setPQRecoverySaved] = useState(false);
  useEffect(() => {
    if (!pgpSession?.unlocked) { setPQUpgrade(null); setPQRecoverySaved(false); }
  }, [pgpSession?.unlocked]);
  const [pgpStatus, setPgpStatus] = useState("");
  const [pgpImportOpen, setPgpImportOpen] = useState(false);
  const [pgpImportKey, setPgpImportKey] = useState("");
  const [pgpImportPassphrase, setPgpImportPassphrase] = useState("");
  const [migratePassword, setMigratePassword] = useState("");
  const [migrateOpen, setMigrateOpen] = useState(false);
  // Backing out a server-custody key before it becomes unrecoverable. Needs its
  // own password prompt because export-legacy re-verifies the account
  // credential, and its own open flag so it does not share the migrate form.
  const [legacyBackupOpen, setLegacyBackupOpen] = useState(false);
  const [legacyBackupPassword, setLegacyBackupPassword] = useState("");

  // Stale-envelope recovery: the stored PGP envelope is sealed under an OLDER
  // password than the account's, so nothing can open it with the current one.
  // Two passwords are needed to fix it — the old one to unlock, the current one
  // to re-seal.
  const [recoverOpen, setRecoverOpen] = useState(false);
  const [recoverOldPassword, setRecoverOldPassword] = useState("");
  const [recoverCurrentPassword, setRecoverCurrentPassword] = useState("");
  const [recoverConfirm, setRecoverConfirm] = useState("");
  const [restoreSource, setRestoreSource] = useState<{ kind: "file"; file: File } | { kind: "server" } | null>(null);
  const [drillDate, setDrillDate] = useState("");
  const [restoreSecret, setRestoreSecret] = useState("");
  const [restorePassword, setRestorePassword] = useState("");
  const [restoreConfirm, setRestoreConfirm] = useState("");
  const [selfContact, setSelfContact] = useState<Contact | null>(null);

  // PGP key-discovery settings.
  const [discoverySettings, setDiscoverySettings] = useState<DiscoverySettings | null>(null);
  const [discoveryBusy, setDiscoveryBusy] = useState(false);
  const [discoveryStatus, setDiscoveryStatus] = useState("");
  const [suppressions, setSuppressions] = useState<DiscoverySuppression[]>([]);

  useEffect(() => {
    let cancelled = false;
    getPGPDiscoverySettings()
      .then((settings) => {
        if (!cancelled) setDiscoverySettings(settings);
      })
      .catch(() => {
        if (!cancelled) setDiscoverySettings(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    listDiscoverySuppressions()
      .then((r) => {
        if (!cancelled) setSuppressions(r.suppressions);
      })
      .catch(() => {
        if (!cancelled) setSuppressions([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function allowDiscoveryAgain(email: string) {
    try {
      await removeDiscoverySuppression(email);
      setSuppressions((prev) => prev.filter((s) => s.email !== email));
    } catch {
      setDiscoveryStatus("Failed to update discovery opt-outs.");
    }
  }

  async function updateDiscoverySetting(patch: Partial<DiscoverySettings>) {
    if (!discoverySettings) return;
    const next = { ...discoverySettings, ...patch };
    setDiscoverySettings(next);
    setDiscoveryBusy(true);
    setDiscoveryStatus("");
    try {
      const saved = await updatePGPDiscoverySettings(next);
      setDiscoverySettings(saved);
    } catch (e) {
      setDiscoverySettings(discoverySettings);
      setDiscoveryStatus(`Failed to save: ${toErrorMessage(e, "unknown error")}`);
    } finally {
      setDiscoveryBusy(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    listContacts()
      .then((all) => {
        if (!cancelled) setSelfContact(all.find((c) => c.isSelf) ?? null);
      })
      .catch(() => {
        if (!cancelled) setSelfContact(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  /**
   * Generates the keypair in the browser and uploads only the public half
   * plus an envelope wrapped under the account password. The server never
   * sees the private key, which is the whole point — so this needs the
   * password here, at creation, not just a session.
   */
  async function handleGeneratePGPIdentity() {
    const password = passphraseMode
      ? await askNewPassphrase()
      : await askPassword(
          "Enter your account password.\n\nYour new private key will be encrypted with it before it leaves this browser. " +
            "This server will not be able to decrypt it — keep a backup of the key."
        );
    if (!password) {
      return;
    }
    setPgpBusy(true);
    setPgpStatus("");
    try {
      // Addresses come from the server, which knows the IMAP account address
      // and every verified send-as alias. Guessing here would mint a key that
      // WKD and Autocrypt then refuse to serve.
      const expectedRevision = requirePGPRevision(pgpSession?.bootstrap);
      const session = await loadPGPSession();
      const addresses = session.bootstrap?.suggestedUserIDs ?? [];
      if (addresses.length === 0) {
        setPgpStatus("Configure your mail account first — the key needs your email address as its User ID.");
        return;
      }
      const name = selfContact?.fn?.trim() || session.bootstrap?.displayName || `${APP_NAME} user`;
      const generated = await generateIdentity(name, addresses[0], addresses.slice(1));
      const wrapped = await wrapPrivateKey(generated.armoredPrivateKey, password);
      // The same password is the step-up credential: replacing an existing
      // identity needs the account password, not just a session.
      const id = await storeClientPGPIdentity(
        generated.armoredPublicKey,
        JSON.stringify(wrapped),
        "generated",
        stepUpSecret(password),
        expectedRevision
      );
      // Hold the fresh key for this page so the user is not immediately asked
      // to unlock a key they just made.
      acceptCommittedPGPKey(generated.armoredPrivateKey, id);
      setPgpIdentity(id);
      await loadPGPSession();
      setPgpStatus(
        passphraseMode
          ? "New PGP identity generated. Create a recovery copy and keep its secret in case you forget your passphrase."
          : "New PGP identity generated. Create a recovery copy and keep its secret before you need a password reset."
      );
    } catch (e) {
      setPgpStatus(`Failed to generate identity: ${toErrorMessage(e, "unknown error")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  /**
   * Migrates a legacy server-held key: the server hands it back once (after
   * re-verifying the password), the browser rewraps it, and the
   * server-readable copy is deleted by the upload.
   */
  async function handleMigrateToClientProtection(e: FormEvent) {
    e.preventDefault();
    setPgpBusy(true);
    setPgpStatus("");
    try {
      const exported = await exportLegacyPGPKey(migratePassword);
      const wrapped = await wrapPrivateKey(exported.privateKey, migratePassword);
      const id = await storeClientPGPIdentity(
        exported.publicKey,
        JSON.stringify(wrapped),
        "imported",
        migratePassword,
        requirePGPRevision(exported)
      );
      acceptCommittedPGPKey(exported.privateKey, id);
      setPgpIdentity(id);
      setMigrateOpen(false);
      setMigratePassword("");
      await loadPGPSession();
      setPgpStatus(
        "Migrated. This server can no longer read your encrypted mail. Create a recovery copy and keep its secret before you need a password reset."
      );
    } catch (err) {
      setPgpStatus(`Migration failed: ${toErrorMessage(err, "unknown error")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  /**
   * Recovers a PGP envelope that is out of step with the account password.
   *
   * This is reachable when a password change committed but the matching rewrap
   * did not — which used to be a permanent loss. The rewrap was a second HTTP
   * request fired after the password write, so a dropped connection between them
   * left the envelope sealed under a password the user no longer had, and every
   * rewrap path re-derived from the CURRENT password and therefore could never
   * open it. The only escape was deleting the identity, losing every message ever
   * encrypted to it.
   *
   * The two writes are atomic now (one request — see LoginPage), so this should
   * never be needed again. It exists for accounts already stranded by the old
   * flow, and because "should never happen" is not a recovery plan.
   */
  async function handleRecoverStaleEnvelope(e: FormEvent) {
    e.preventDefault();
    setPgpBusy(true);
    setPgpStatus("");
    try {
      // Unlock with the OLD password — this only touches memory.
      await unlockPGPSession(recoverOldPassword);
      // Then re-seal under the current one and upload.
      await rewrapUnlockedKeyUnder(recoverCurrentPassword, stepUpSecret(recoverCurrentPassword));
      setRecoverOpen(false);
      setRecoverOldPassword("");
      setRecoverCurrentPassword("");
      setRecoverConfirm("");
      setPgpStatus(`Your PGP key is re-encrypted under your ${passphraseMode ? "new encryption passphrase" : "current password"}.`);
    } catch (err) {
      setPgpStatus(
        `Recovery failed: ${toErrorMessage(err, "unknown error")}. Check that the first ${passphraseMode ? "passphrase" : "password"} is the one your key was last encrypted under.`
      );
    } finally {
      setPgpBusy(false);
    }
  }

  /**
   * Writes a recovery backup to disk and reveals the secret that opens it.
   *
   * Shared by both custody modes, which differ only in where the armored key
   * came from — the browser's own vault, or a one-time export of the copy the
   * server still holds. The file format, the one-time secret and the warning
   * that follows must not differ between them.
   */
  function saveRecoveryBackup(backup: RecoveryBackup, fingerprint: string, secret: string, expectedRevision: number) {
    // Reveal before any fallible download/upload, including a lost PUT response.
    setRecoveryBackup({ backup, expectedRevision });
    setRecoverySecret(secret);
    const url = URL.createObjectURL(new Blob([JSON.stringify(backup)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `kypost-pgp-recovery-${fingerprint.slice(0, 8)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  async function preparePQC() {
    const password = await askPassword(`Enter your ${secretName} to add a post-quantum certificate. Your v4 key stays active for compatible mail.`);
    if (!password) return;
    setPgpBusy(true);
    setPgpStatus("");
    try {
      const prepared = await preparePQUpgrade(password);
      if (!mounted.current) return;
      setPQUpgrade(prepared);
      setPQRecoverySaved(false);
      saveRecoveryBackup(prepared.backup, prepared.backup.fingerprint, prepared.secret, prepared.request.expectedRevision);
      setPgpStatus("Save the new recovery file and its secret before completing the upgrade. Older backups cannot recover the new certificate.");
    } catch (error) { setPgpStatus(toErrorMessage(error, "Could not prepare the upgrade.")); }
    finally { setPgpBusy(false); }
  }

  async function finishPQC() {
    if (!pqUpgrade || !pqRecoverySaved) return;
    const password = passphraseMode ? "" : await askPassword("Enter your account password to confirm adding the post-quantum certificate.");
    if (password === null || (!passphraseMode && !password)) return;
    setPgpBusy(true);
    try {
      const ready = await commitPQUpgrade(pqUpgrade, password, () => mounted.current);
      setRecoveryBackup(null);
      setRecoverySecret("");
      setPQUpgrade(null);
      setPgpStatus(ready
        ? "Post-quantum certificate added; v4 remains active. New incoming encryption, Sent and drafts use v6, and stored v4 mail is re-encrypted to v6 in the background."
        : "Post-quantum certificate added; v4 remains active. Enroll every paired device with the new ring. New stored mail stays on v4 until they confirm it.");
    } catch (error) { setPgpStatus(toErrorMessage(error, "Upgrade was not confirmed. Keep the recovery file and reload.")); }
    finally { setPgpBusy(false); }
  }

  async function handleDownloadRecoveryBackup() {
    setPgpBusy(true);
    setPgpStatus("");
    try {
      const snapshot = unlockedPGPIdentity();
      const current = await getPGPBootstrap();
      if (requirePGPRevision(current) !== snapshot.pgpRevision || current.protection !== "client") {
        throw new Error("Your PGP state changed. Reload and unlock the current key before making a backup.");
      }
      if (current.keyring != null) {
        const raw = requireUnlockedKeyMaterial();
        const { backup, secret } = await createRecoveryBackup(raw, current);
        const fresh = await getPGPBootstrap();
        if (requirePGPRevision(fresh) !== snapshot.pgpRevision || fresh.protection !== "client") {
          throw new Error("Your PGP state changed while preparing the backup. Reload and unlock the current key.");
        }
        if (!mounted.current) return;
        saveRecoveryBackup(backup, backup.fingerprint, secret, snapshot.pgpRevision);
        setPgpStatus("Complete keyring recovery file checked. Download requested; keep its secret separately. It cannot recover keys added after this backup.");
        return;
      }
      const imported = await importIdentity(requireUnlockedKey(), "");
      if (imported.fingerprint.toUpperCase() !== snapshot.fingerprint.toUpperCase()) {
        throw new Error("Your PGP identity changed. Reload and unlock the current key before making a backup.");
      }
      const { backup, secret } = await createRecoveryBackup(
        imported.armoredPrivateKey, { fingerprint: imported.fingerprint, publicKey: imported.armoredPublicKey }
      );
      if (!mounted.current) return; // Do not start a download after leaving during creation.
      saveRecoveryBackup(backup, backup.fingerprint, secret, snapshot.pgpRevision);
      setPgpStatus("Recovery file checked in memory. Download requested; check that the file arrived and store the secret separately before saving a server copy.");
    } catch (err) {
      setPgpStatus(`Backup failed: ${toErrorMessage(err, "unlock your key first")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  async function handleStoreRecoveryBackup() {
    if (!recoveryBackup || !recoverySecret || !preparedRecovery) return;
    // An SSO-only account confirms with KySignOn when the request is sent.
    const password = passphraseMode
      ? ""
      : await askPassword(
          "Enter your account password to store the recovery copy.\n\n" +
          "You have confirmed that you saved its secret. This replaces any previous server recovery copy and its secret. Older downloaded files still work with their own secrets."
        );
    if (password === null || (!passphraseMode && !password)) return;
    setPgpBusy(true);
    setPgpStatus("");
    try {
      if (recoveryBackup.format === "kypost-pgp-recovery-v2") {
        await storePGPKeyringRecovery(recoveryBackup,recoverySecret,password,preparedRecovery.expectedRevision,() => mounted.current);
        if (!mounted.current) return;
      } else {
        await putRecoveryEnvelope(recoveryBackup.envelope, password, recoveryBackup.fingerprint, preparedRecovery.expectedRevision);
      }
      await loadPGPSession();
      if (!mounted.current) return;
      // Stored: the one-time secret box has done its job.
      setRecoverySecret("");
      setRecoveryBackup(null);
      setPgpStatus("Recovery copy saved on the server. Keep the file and secret for server loss or identity deletion.");
    } catch (err) {
      setPgpStatus(`Server recovery storage could not be confirmed: ${toErrorMessage(err, "try again")}. Keep this file and secret; the server may already hold the new copy.`);
    } finally {
      setPgpBusy(false);
    }
  }

  /**
   * The same backup for a key the server still holds.
   *
   * A server-custody key is recoverable by an admin, so the backup buys less
   * here than it does under client custody — but it is the only copy that
   * survives the migration cliff. Migrating puts the key beyond the server's
   * reach, and from that moment a password reset destroys it and every message
   * ever encrypted to it, so the file has to exist BEFORE the migration, which
   * is the one point at which no client-side vault exists to make it from.
   *
   * It goes through export-legacy rather than any new endpoint: that call
   * already hands this browser the armored key after a fresh password, which is
   * exactly what the migration flow above does with it, and it refuses once the
   * account is client-protected. Nothing here widens what the server will give
   * out. The key is wrapped under a one-time secret before it touches disk —
   * a bare .asc download is deliberately not offered, because an unprotected
   * private key in a downloads folder is the failure this whole page exists to
   * prevent.
   */
  async function handleDownloadLegacyBackup(e: FormEvent) {
    e.preventDefault();
    if (!pgpIdentity) return;
    setPgpBusy(true);
    setPgpStatus("");
    try {
      const exported = await exportLegacyPGPKey(legacyBackupPassword);
      const imported = await importIdentity(exported.privateKey, "");
      const { backup, secret } = await createRecoveryBackup(
        imported.armoredPrivateKey, { fingerprint: imported.fingerprint, publicKey: imported.armoredPublicKey }
      );
      if (!mounted.current) return;
      saveRecoveryBackup(backup, backup.fingerprint, secret, requirePGPRevision(exported));
      setLegacyBackupOpen(false);
      setLegacyBackupPassword("");
    } catch (err) {
      setPgpStatus(`Backup failed: ${toErrorMessage(err, "check your password and try again")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  function handleRestoreFileSelected(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setRestoreSource({ kind: "file", file });
    setDrillDate("");
    setRestoreSecret("");
    setRestorePassword("");
    setRestoreConfirm("");
    setPgpStatus("");
  }

  function cancelRestore() {
    setRestoreSource(null);
    setDrillDate("");
    setRestoreSecret("");
    setRestorePassword("");
    setRestoreConfirm("");
  }

  async function openServerRecovery() {
    setPgpBusy(true);
    setPgpStatus("");
    cancelRestore();
    try {
      const backup = await getRecoveryBackup();
      setRestoreSource({ kind: "server" });
      try {
        setDrillDate(await lastRecoveryDrill(userId ?? "", backup));
      } catch {
        setPgpStatus("Recovery copy loaded. This browser could not read its drill date.");
      }
    } catch (err) {
      setPgpStatus(`Recovery copy unavailable: ${toErrorMessage(err, "try your downloaded file")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  async function handleRestoreSubmit(e: FormEvent, drill = false) {
    e.preventDefault();
    if (!restoreSource) return;
    setPgpBusy(true);
    setPgpStatus("");
    setDrillDate("");
    try {
      // Read server bytes again: a drill must test the copy currently offered.
      if (restoreSource.kind === "file" && restoreSource.file.size > (2 << 20)) {
        throw new Error("The recovery backup is too large.");
      }
      const raw = restoreSource.kind === "file" ? await restoreSource.file.text() : JSON.stringify(await getRecoveryBackup());
      const restored = await restoreRecoveryBackup(raw, restoreSecret);
      // KDF/OpenPGP parsing may take time; compare against a fresh snapshot afterward.
      const current = await getPGPBootstrap();
      if (restored.format === "kypost-pgp-recovery-v2" || current.keyring != null) {
        if (restored.format !== "kypost-pgp-recovery-v2" || current.keyring == null || current.protection !== "client") {
          throw new Error("This backup is not the current complete keyring. A legacy backup cannot replace retained keys.");
        }
        await validateKeyringSnapshot(restored.privateKey, { ...current, keyring: current.keyring });
        if (!drill) {
          if (!mounted.current) return;
          await restorePGPKeyring(restored.privateKey, restorePassword, current, () => mounted.current, stepUpSecret(restorePassword));
          if (!mounted.current) return;
          cancelRestore();
          await loadPGPSession();
          setPgpStatus(`Complete keyring restored and confirmed under your ${secretName}. Every retained key was preserved.`);
          return;
        }
        const backup: RecoveryBackup = { format: restored.format, fingerprint: restored.fingerprint,
          publicKey: restored.publicKey, envelope: restored.envelope, keyring: restored.keyring };
        setRestoreSecret("");
        setRestorePassword("");
        setRestoreConfirm("");
        try {
          setDrillDate(await recordRecoveryDrill(userId ?? "", backup));
          setPgpStatus("Recovery drill passed. Every retained key and the current public identity match; the date was saved in this browser. No keys were changed.");
        } catch { setPgpStatus("Recovery drill passed, but this browser could not save the date. No keys were changed."); }
        return;
      }
      const imported = await importIdentity(restored.privateKey, "");
      const expected = current.fingerprint.toUpperCase();
      if (current.protection !== "client" || !expected || imported.fingerprint.toUpperCase() !== expected ||
          restored.fingerprint.toUpperCase() !== expected) {
        throw new Error("This backup belongs to a different PGP identity. Reload to see the current identity.");
      }
      if (drill) {
        // Only the sealed backup reaches the date helper; never its private key or secret.
        const backup: RecoveryBackup = { format: restored.format, fingerprint: restored.fingerprint, publicKey: restored.publicKey, envelope: restored.envelope };
        setRestoreSecret("");
        setRestorePassword("");
        setRestoreConfirm("");
        try {
          setDrillDate(await recordRecoveryDrill(userId ?? "", backup));
          setPgpStatus("Recovery drill passed. The key opened and matches your identity; the date was saved in this browser.");
        } catch {
          setPgpStatus("Recovery drill passed, but this browser could not save the date.");
        }
        return;
      }
      const expectedRevision = requirePGPRevision(current);
      const wrapped = await wrapPrivateKey(imported.armoredPrivateKey, restorePassword);
      const committed = await rewrapPGPPrivateKey(JSON.stringify(wrapped), stepUpSecret(restorePassword), expected, expectedRevision);
      if (mounted.current) acceptCommittedPGPKey(imported.armoredPrivateKey, { fingerprint: expected, pgpRevision: committed.pgpRevision });
      cancelRestore();
      await loadPGPSession();
      setPgpStatus(`PGP key restored and re-encrypted with your ${secretName}.`);
    } catch (err) {
      setPgpStatus(`${drill ? "Drill" : "Restore"} failed: ${toErrorMessage(err, "check the copy and recovery secret")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  async function handleImportPGPIdentity(e: FormEvent) {
    e.preventDefault();
    setPgpBusy(true);
    setPgpStatus("");
    try {
      const password = passphraseMode
        ? await askNewPassphrase()
        : await askPassword(
            "Enter your account password.\n\nThe imported key will be encrypted with it before it leaves this browser."
          );
      if (!password) {
        return;
      }
      // The key's own passphrase (if any) only unlocks it for the import; it
      // is then rewrapped under the account password, so the user has one
      // secret to remember rather than two.
      const expectedRevision = requirePGPRevision(pgpSession?.bootstrap);
      const imported = await importIdentity(pgpImportKey, pgpImportPassphrase);
      const wrapped = await wrapPrivateKey(imported.armoredPrivateKey, password);
      const id = await storeClientPGPIdentity(
        imported.armoredPublicKey,
        JSON.stringify(wrapped),
        "imported",
        stepUpSecret(password),
        expectedRevision
      );
      acceptCommittedPGPKey(imported.armoredPrivateKey, id);
      setPgpIdentity(id);
      setPgpImportOpen(false);
      setPgpImportKey("");
      setPgpImportPassphrase("");
      await loadPGPSession();
      setPgpStatus(`PGP identity imported and encrypted with your ${secretName}.`);
    } catch (e) {
      setPgpStatus(`Failed to import identity: ${toErrorMessage(e, "unknown error")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  async function handleDeletePGPIdentity() {
    if (!window.confirm(
      "Delete your PGP identity? This also deletes the server recovery copy. Keep a downloaded recovery file and its secret before continuing, or mail encrypted to this key may be permanently unreadable." +
      (pgpSession?.bootstrap?.envelopeSlots?.includes("recovery") ? "" : "\n\nNo server recovery copy is confirmed for this identity.")
    )) {
      return;
    }
    // The account password, not just the confirmation. This is the one action
    // on this page that cannot be undone by any later one — a stolen session
    // could otherwise make every message ever encrypted to this key unreadable,
    // permanently, in a single request.
    // An SSO-only account confirms with KySignOn when the request is sent.
    const password = passphraseMode
      ? ""
      : await askPassword(
          "Enter your account password to confirm deleting your PGP identity.\n\n" +
            "This cannot be undone: mail already encrypted to this key stays unreadable."
        );
    if (password === null || (!passphraseMode && !password)) {
      return;
    }
    setPgpBusy(true);
    setPgpStatus("");
    try {
      await deletePGPIdentity(password, requirePGPRevision(pgpIdentity));
      lockPGPSession();
      setPgpIdentity(null);
      await loadPGPSession();
      setPgpStatus("PGP identity deleted.");
    } catch (e) {
      setPgpStatus(`Failed to delete identity: ${toErrorMessage(e, "unknown error")}`);
    } finally {
      setPgpBusy(false);
    }
  }

  // Four states, not two: an identity whose custody is still loading must not be
  // reported as server-held, because that is the alarming answer.
  const keyCustody: "none" | "client" | "server" | "unknown" = !pgpIdentity
    ? pgpLoading
      ? "unknown"
      : "none"
    : !pgpSession?.bootstrap
      ? "unknown"
      : pgpSession.bootstrap.protection === "client"
        ? "client"
        : "server";
  // Storing a recovery copy or restoring a backup moves the server's PGP
  // revision; each reloads the session snapshot but not pgpIdentity, so the
  // incoming form takes its expected revision from the snapshot.
  const sessionRevision = pgpSession?.bootstrap?.pgpRevision;
  const incomingIdentity = pgpIdentity && sessionRevision !== undefined ? { ...pgpIdentity, pgpRevision: sessionRevision } : pgpIdentity;

  return (
    <>
      {passwordPrompt}
      <div
        className={`sec-card ${
          keyCustody === "client" ? "sec-card-on" : keyCustody === "server" ? "sec-card-risk" : ""
        }`}
      >
        <div className="sec-card-head">
          <p className="sec-eyebrow">Encryption</p>
          <h3>Email encryption (PGP)</h3>
        </div>
        <p className="sec-muted">{TRUST_TEXT}</p>
        {pgpLoading ? (
          <p className="sec-muted">Loading...</p>
        ) : pgpIdentity ? (
          <>
            <p className="sec-fingerprint">
              <span className="sec-muted-inline">fingerprint</span> {pgpIdentity.fingerprint}
              <br />
              <span className="sec-muted-inline">source</span> {pgpIdentity.source}
            </p>

            {pgpSession?.bootstrap?.protection === "client" ? (
              <div className="sec-section">
                <p className="sec-verdict sec-verdict-ok">
                  <span className="sec-pip sec-pip-on" aria-hidden="true" />
                  <span>End-to-end. This server cannot read your encrypted mail.</span>
                </p>
                <p className="sec-muted">
                  Your private key is encrypted with your {secretName} and unlocked only in this browser tab.{" "}
                  {pgpSession.unlocked
                    ? "It is unlocked for this session."
                    : `It is locked — you will be asked for your ${passphraseMode ? "passphrase" : "password"} when you open or send encrypted mail.`}
                </p>
                <p className="sec-muted">
                  <strong>Keep a backup of your key.</strong> Because the server cannot open it,{" "}
                  {passphraseMode ? "a forgotten passphrase" : "an admin password reset"} can leave it unreadable unless
                  you have a recovery copy and its secret.
                </p>
                {pgpSession.bootstrap.publicKeyV6 ? (
                  <p className="sec-muted" role="status">Post-quantum certificate installed. {pgpSession.bootstrap.v6Ready
                    ? `New incoming encryption, Sent and drafts use v6. Classical recipients still receive compatible v4 mail. ${archiveReencryptSummary(archiveReencrypt, pgpSession.unlocked)}`
                    : "Waiting for paired devices to report v6 support and confirm the current ring. Incoming encryption, Sent and drafts remain v4 — not quantum-safe. Existing stored mail is unchanged until then."}</p>
                ) : pgpSession.unlocked ? (
                  <div className="sec-section">
                    <h4>Add post-quantum protection</h4>
                    <p className="sec-muted">Keep your v4 identity for other mail clients and add a v6 certificate. A new complete recovery copy is required. Paired devices need an updated app and a new enrollment before stored mail switches to v6.</p>
                    {pqUpgrade ? <>
                      <label className="checkbox-row"><input type="checkbox" checked={pqRecoverySaved} onChange={event => setPQRecoverySaved(event.target.checked)} /> I saved the new recovery file and its secret separately.</label>
                      <div className="sec-actions">
                        <button type="button" disabled={pgpBusy || !pqRecoverySaved} onClick={() => void finishPQC()}>Complete post-quantum upgrade</button>
                        <button type="button" disabled={pgpBusy} onClick={() => { setPQUpgrade(null); setPQRecoverySaved(false); }}>Cancel upgrade</button>
                      </div>
                    </> : <button type="button" disabled={pgpBusy} onClick={() => void preparePQC()}>Prepare post-quantum upgrade</button>}
                  </div>
                ) : null}
                <div className="sec-actions">
                  {pgpSession.unlocked ? (
                    <button type="button" className="sec-action-quiet" onClick={() => lockPGPSession()}>
                      Lock key
                    </button>
                  ) : (
                    <button type="button" onClick={() => setUnlockOpen(true)}>
                      Unlock key
                    </button>
                  )}
                  <button
                    type="button"
                    className="sec-action-quiet"
                    onClick={() => setRecoverOpen((v) => !v)}
                  >
                    {passphraseMode ? "Change passphrase" : <>Key won&apos;t unlock?</>}
                  </button>
                </div>
                {recoverOpen ? (
                  <form
                    onSubmit={(e) => void handleRecoverStaleEnvelope(e)}
                    className="auth-form sec-inline-form"
                  >
                    <h4>{passphraseMode ? "Change your encryption passphrase" : "Re-encrypt your key"}</h4>
                    <p className="sec-muted">
                      {passphraseMode
                        ? `Enter the passphrase your key is encrypted under now, then the new one (at least ${MIN_PASSPHRASE_LENGTH} characters). ${ACCOUNT_NAME} confirms the change.`
                        : "If your key stopped opening with your current password, a past password change saved only half-way. Enter the password your key was last encrypted under, plus your current one, and it will be re-encrypted to match."}
                    </p>
                    <label>
                      <div>{passphraseMode ? "Current encryption passphrase" : "Password your key was last encrypted under"}</div>
                      <input
                        type="password"
                        autoComplete="off"
                        value={recoverOldPassword}
                        onChange={(e) => setRecoverOldPassword(e.target.value)}
                      />
                    </label>
                    <label>
                      <div>{passphraseMode ? "New encryption passphrase" : "Your current account password"}</div>
                      <input
                        type="password"
                        autoComplete={passphraseMode ? "new-password" : "current-password"}
                        value={recoverCurrentPassword}
                        onChange={(e) => setRecoverCurrentPassword(e.target.value)}
                      />
                    </label>
                    {passphraseMode ? (
                      <label>
                        <div>New encryption passphrase again</div>
                        <input
                          type="password"
                          autoComplete="new-password"
                          value={recoverConfirm}
                          onChange={(e) => setRecoverConfirm(e.target.value)}
                        />
                      </label>
                    ) : null}
                    <div className="sec-actions">
                      <button
                        type="submit"
                        disabled={
                          pgpBusy ||
                          recoverOldPassword === "" ||
                          recoverCurrentPassword === "" ||
                          (passphraseMode &&
                            (recoverCurrentPassword.length < MIN_PASSPHRASE_LENGTH || recoverConfirm !== recoverCurrentPassword))
                        }
                      >
                        {passphraseMode ? "Change passphrase" : "Re-encrypt key"}
                      </button>
                      <button
                        type="button"
                        className="sec-action-quiet"
                        onClick={() => setRecoverOpen(false)}
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : null}
                <div className="sec-actions">
                  <button
                    type="button"
                    className="sec-action-primary"
                    disabled={pgpBusy || !pgpSession.unlocked || !!recoverySecret}
                    onClick={() => void handleDownloadRecoveryBackup()}
                  >
                    Download recovery backup
                  </button>
                  <label className="sec-action-file sec-action-quiet">
                    Restore recovery backup
                    <input
                      type="file"
                      accept="application/json,.json"
                      hidden
                      disabled={pgpBusy}
                      onChange={(e) => handleRestoreFileSelected(e)}
                    />
                  </label>
                </div>
                <p className="sec-muted">
                  {pgpSession.bootstrap.envelopeSlots?.includes("recovery")
                    ? "A server recovery copy is stored. You still need its secret; keep a downloaded file for server loss or identity deletion."
                    : "No server recovery copy is confirmed. Keep an offline file and secret before changing your password or deleting this identity."}
                </p>
                <button type="button" disabled={pgpBusy} onClick={() => void openServerRecovery()}>
                  Use server recovery copy
                </button>
                {restoreSource ? (
                  <form className="sec-inline-form" onSubmit={(e) => void handleRestoreSubmit(e)}>
                    <h4>{restoreSource.kind === "file" ? `Recovery file: ${restoreSource.file.name}` : "Server recovery copy"}</h4>
                    <p className="sec-muted">Test the secret with a drill, or restore the key under your {passphraseMode ? "encryption passphrase" : "current account password"}.</p>
                    {drillDate ? <p>Last successful drill of this copy in this browser: {new Date(drillDate).toLocaleString()}</p> : null}
                    <label className="sec-label">
                      Recovery secret
                      <input
                        type="password"
                        className="sec-input"
                        value={restoreSecret}
                        onChange={(e) => setRestoreSecret(e.target.value)}
                        autoComplete="off"
                        required
                      />
                    </label>
                    <label className="sec-label">
                      {passphraseMode ? "Encryption passphrase (restore only)" : "Current account password (restore only)"}
                      <input
                        type="password"
                        className="sec-input"
                        value={restorePassword}
                        onChange={(e) => setRestorePassword(e.target.value)}
                        autoComplete={passphraseMode ? "new-password" : "current-password"}
                      />
                    </label>
                    {passphraseMode ? (
                      <label className="sec-label">
                        Encryption passphrase again (at least {MIN_PASSPHRASE_LENGTH} characters)
                        <input
                          type="password"
                          className="sec-input"
                          value={restoreConfirm}
                          onChange={(e) => setRestoreConfirm(e.target.value)}
                          autoComplete="new-password"
                        />
                      </label>
                    ) : null}
                    <div className="sec-actions">
                      <button
                        type="submit"
                        disabled={
                          pgpBusy ||
                          !restoreSecret ||
                          !restorePassword ||
                          // Nothing on the server checks a passphrase, so a typo would seal the key under it.
                          (passphraseMode && (restorePassword.length < MIN_PASSPHRASE_LENGTH || restoreConfirm !== restorePassword))
                        }
                      >
                        Restore
                      </button>
                      <button type="button" disabled={pgpBusy || !restoreSecret} onClick={(e) => void handleRestoreSubmit(e, true)}>Run recovery drill</button>
                      <button type="button" className="sec-action-quiet" disabled={pgpBusy} onClick={cancelRestore}>
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : null}
              </div>
            ) : pgpSession?.bootstrap?.migrationAvailable ? (
              <div className="sec-section">
                <p className="sec-verdict sec-verdict-risk">
                  <span className="sec-pip sec-pip-risk" aria-hidden="true" />
                  <span>This server can read your encrypted mail.</span>
                </p>
                <p className="sec-muted">
                  Your private key is stored on this server, encrypted with a key kept on the same machine. Anyone
                  with access to the server or its backups can decrypt everything you have received. Migrating moves
                  the key under your account password so only your browser can open it.
                </p>
                <p className="sec-muted">
                  After migrating, an admin password reset will make the key unrecoverable — export a backup first.
                </p>
                {legacyBackupOpen ? (
                  <form
                    onSubmit={(e) => void handleDownloadLegacyBackup(e)}
                    className="auth-form sec-inline-form"
                  >
                    <h4>Confirm your password</h4>
                    <p className="sec-muted">
                      The key is wrapped in this browser under a one-time secret shown after the download, so the
                      file is safe to keep in a password manager or a cloud drive.
                    </p>
                    <label>
                      <div>Account password</div>
                      <input
                        type="password"
                        autoComplete="current-password"
                        value={legacyBackupPassword}
                        onChange={(e) => setLegacyBackupPassword(e.target.value)}
                        required
                      />
                    </label>
                    <div className="sec-actions">
                      <button type="submit" disabled={pgpBusy || legacyBackupPassword.length === 0}>
                        {pgpBusy ? "Preparing…" : "Download backup"}
                      </button>
                      <button
                        type="button"
                        className="sec-action-quiet"
                        onClick={() => {
                          setLegacyBackupOpen(false);
                          setLegacyBackupPassword("");
                        }}
                        disabled={pgpBusy}
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : (
                  <div className="sec-actions">
                    <button
                      type="button"
                      className="sec-action-primary"
                      onClick={() => setLegacyBackupOpen(true)}
                      disabled={pgpBusy}
                    >
                      Download recovery backup
                    </button>
                  </div>
                )}
                {migrateOpen ? (
                  <form
                    onSubmit={(e) => void handleMigrateToClientProtection(e)}
                    className="auth-form sec-inline-form"
                  >
                    <h4>Confirm your password</h4>
                    <label>
                      <div>Account password</div>
                      <input
                        type="password"
                        autoComplete="current-password"
                        value={migratePassword}
                        onChange={(e) => setMigratePassword(e.target.value)}
                        required
                      />
                    </label>
                    <div className="sec-actions">
                      <button type="submit" disabled={pgpBusy || migratePassword.length === 0}>
                        {pgpBusy ? "Migrating…" : "Migrate to end-to-end"}
                      </button>
                      <button
                        type="button"
                        className="sec-action-quiet"
                        onClick={() => {
                          setMigrateOpen(false);
                          setMigratePassword("");
                        }}
                        disabled={pgpBusy}
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : (
                  <div className="sec-actions">
                    <button type="button" onClick={() => setMigrateOpen(true)} disabled={pgpBusy}>
                      Migrate to end-to-end
                    </button>
                  </div>
                )}
              </div>
            ) : null}
            {/*
              Outside the custody branches on purpose: both of them produce a
              backup, and both owe the user the secret that opens it. A copy
              per branch is a copy that gets fixed in one place.
            */}
            {recoverySecret ? (
              <div className="sec-inline-form">
                <h4>Store this recovery secret</h4>
                <p className="sec-muted">
                  The recovery copy is useless without this secret. {APP_NAME} does not store the secret. Keep it separately from the file. Anyone with both can decrypt your historical mail.
                </p>
                <p className="sec-fingerprint"><code>{recoverySecret}</code></p>
                <div className="sec-actions">
                  <button
                    type="button"
                    className="sec-action-quiet"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(recoverySecret);
                        setPgpStatus("Recovery secret copied.");
                      } catch {
                        setPgpStatus("Copy failed — select and copy the secret manually.");
                      }
                    }}
                  >
                    Copy secret
                  </button>
                  {recoveryBackup && pgpSession?.bootstrap?.protection === "client" ? (
                    <button type="button" className="sec-action-primary" disabled={pgpBusy} onClick={() => void handleStoreRecoveryBackup()}>
                      I saved the secret — store server copy
                    </button>
                  ) : null}
                  {recoveryBackup && preparedRecovery ? <button type="button" onClick={() => {
                    try { saveRecoveryBackup(recoveryBackup, recoveryBackup.fingerprint, recoverySecret, preparedRecovery.expectedRevision); }
                    catch (err) { setPgpStatus(`Download failed: ${toErrorMessage(err, "try again")}`); }
                  }}>Download file again</button> : null}
                  <button type="button" className="sec-action-quiet" disabled={pgpBusy} onClick={() => { setRecoverySecret(""); setRecoveryBackup(null); }}>Close without a server copy</button>
                </div>
              </div>
            ) : null}
            <p className="sec-muted">
              {selfContact ? (
                <>Sharing contact card: {selfContact.fn} · <Link to="/contacts">Manage in Contacts</Link></>
              ) : (
                <>No contact card set — <Link to="/contacts">add one in Contacts</Link> and mark it as yours to include it when sharing your PGP key.</>
              )}
            </p>
            <details className="sec-details">
              <summary>Show public key</summary>
              <pre className="sec-pubkey">{pgpIdentity.publicKey}</pre>
            </details>
            <div className="sec-actions">
              <button
                type="button"
                className="sec-action-danger"
                onClick={() => void handleDeletePGPIdentity()}
                disabled={pgpBusy}
              >
                Delete identity
              </button>
            </div>
          </>
        ) : (
          <>
            {/*
              The mobile question used to be asked here, and "yes" minted a key this
              server held. Server custody is retired, so there is no longer a choice to
              present: the key is generated in this browser and the server never sees it.
              Reading on other devices is served by per-device envelope slots, which seal
              the key to that device rather than to this server.
            */}
            <div className="sec-actions">
              <button
                type="button"
                onClick={() => void handleGeneratePGPIdentity()}
                disabled={pgpBusy}
              >
                Generate new identity
              </button>
              <button
                type="button"
                className="sec-action-quiet"
                onClick={() => setPgpImportOpen(!pgpImportOpen)}
                disabled={pgpBusy}
              >
                Import existing key
              </button>
            </div>
            {pgpImportOpen ? (
              <form
                onSubmit={(e) => void handleImportPGPIdentity(e)}
                className="auth-form sec-inline-form"
              >
                <h4>Import a key</h4>
                <label>
                  <div>Armored private key</div>
                  <textarea
                    value={pgpImportKey}
                    onChange={(e) => setPgpImportKey(e.target.value)}
                    rows={4}
                    placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----"
                    // Enhanced (cloud) spellcheck would send the key off-device.
                    spellCheck={false}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    required
                  />
                </label>
                <label>
                  <div>Passphrase (leave blank if none)</div>
                  <input
                    type="password"
                    value={pgpImportPassphrase}
                    onChange={(e) => setPgpImportPassphrase(e.target.value)}
                  />
                </label>
                <div className="sec-actions">
                  <button type="submit" disabled={pgpBusy}>Import</button>
                </div>
              </form>
            ) : null}
          </>
        )}
        {pgpStatus ? <p className="sec-muted">{pgpStatus}</p> : null}

        {discoverySettings ? (
          <div className="sec-subsection">
            <h5>Key discovery</h5>
            {nativeOnly ? <p className="sec-muted">Mail is always encrypted to everyone who has a key here.</p> : <label className="sec-check">
              <input
                type="checkbox"
                checked={discoverySettings.autoEncryptWhenKeyKnown}
                disabled={discoveryBusy}
                onChange={(e) => void updateDiscoverySetting({ autoEncryptWhenKeyKnown: e.target.checked })}
              />
              Encrypt automatically when I have a recipient's key
            </label>}
            <label className="sec-check">
              <input
                type="checkbox"
                checked={discoverySettings.storeDiscoveredKeys}
                disabled={discoveryBusy}
                onChange={(e) => void updateDiscoverySetting({ storeDiscoveredKeys: e.target.checked })}
              />
              Save keys I discover to my contacts
            </label>
            <label className="sec-check">
              <input
                type="checkbox"
                checked={discoverySettings.advertiseAutocrypt}
                disabled={discoveryBusy}
                onChange={(e) => void updateDiscoverySetting({ advertiseAutocrypt: e.target.checked })}
              />
              Advertise my public key on outgoing mail (Autocrypt)
            </label>
            <p className="sec-check-note">
              Adds an Autocrypt header so people you email can automatically discover your key. On by
              default.
            </p>
            <label className="sec-check">
              <input
                type="checkbox"
                checked={discoverySettings.publishWKD}
                disabled={discoveryBusy}
                onChange={(e) => void updateDiscoverySetting({ publishWKD: e.target.checked })}
              />
              Publish my public key via Web Key Directory (WKD)
            </label>
            <p className="sec-check-note">
              Lets people look up your key at your mail domain. Requires an administrator to have set up
              WKD for that domain. On by default.
            </p>
            <label className="sec-check">
              <input
                type="checkbox"
                checked={Boolean(discoverySettings.publishWKDV6)}
                disabled={discoveryBusy || !discoverySettings.publishWKD}
                onChange={(e) => void updateDiscoverySetting({ publishWKDV6: e.target.checked })}
              />
              Also publish my post-quantum (OpenPGP v6) key via WKD
            </label>
            <p className="sec-check-note">
              Appends your OpenPGP v6 certificate beside your v4 certificate in WKD responses when you
              have one. Off by default because older GnuPG clients reject multi-certificate WKD replies.
            </p>
            {discoveryStatus ? <p className="sec-muted">{discoveryStatus}</p> : null}
            {suppressions.length > 0 ? (
              <div className="sec-subsection">
                <h5>Discovery opt-outs</h5>
                <ul className="sec-list">
                  {suppressions.map((s) => (
                    <li key={s.email}>
                      <span>
                        {s.email} <span className="sec-muted-inline">({s.reason})</span>
                      </span>
                      <button
                        type="button"
                        className="sec-action-quiet"
                        onClick={() => void allowDiscoveryAgain(s.email)}
                      >
                        Allow discovery again
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
      {/* After the key: incoming encryption needs one. */}
      <IncomingEncryption identity={incomingIdentity} clientProtected={pgpSession?.bootstrap?.protection === "client"} defaultOn={incomingDefaultOn} onSaved={onIncomingSaved} />
    </>
  );
}
