import { useEffect, useState } from "react";
import { toErrorMessage } from "../../api/client";
import { getMailDefaults, putMailDefaults, type MailDefaults as Defaults } from "../../api/mailDefaults";
import { useAuth } from "../../auth";

const EMPTY: Defaults = { host: "", port: 993, smtpHost: "", smtpPort: 587 };

function isNotFound(error: unknown): boolean {
  return typeof error === "object" && error !== null && "status" in error && (error as { status?: unknown }).status === 404;
}

export function MailDefaults() {
  const { nativeOnly } = useAuth();
  const [unavailable, setUnavailable] = useState(false);
  const [form, setForm] = useState<Defaults>(EMPTY);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (nativeOnly) {
      return;
    }
    getMailDefaults()
      .then((d) => setForm({ host: d.host, port: d.port || 993, smtpHost: d.smtpHost, smtpPort: d.smtpPort || 587 }))
      .catch((error: unknown) => {
        if (isNotFound(error)) {
          setUnavailable(true);
          return;
        }
        setMessage(`Failed to load current defaults: ${toErrorMessage(error, "unknown error")}`);
      });
  }, [nativeOnly]);

  async function save() {
    setBusy(true);
    setMessage("");
    try {
      await putMailDefaults(form);
      setMessage("Defaults saved. New users will see these values prefilled in Email Settings.");
    } catch (error: unknown) {
      setMessage(`Failed to save defaults: ${toErrorMessage(error, "unknown error")}`);
    } finally {
      setBusy(false);
    }
  }

  if (nativeOnly || unavailable) {
    return (
      <div className="config-card">
        <h3>Default Mail Server</h3>
        <p className="notice" role="status">
          External IMAP and SMTP defaults are disabled in hosted native mail mode.
        </p>
      </div>
    );
  }

  const tone = message.startsWith("Failed") ? "notice notice-error" : "notice notice-success";

  return (
    <div className="config-card">
      <h3>Default Mail Server</h3>
      <p className="config-muted">
        Prefills the Email Settings form for users who have not connected a mailbox yet. Users still enter their own
        username and password. Leave blank to prefill nothing.
      </p>
      <div className="config-grid config-grid-two">
        <label>
          <div>IMAP Host</div>
          <input value={form.host} onChange={(e) => setForm((p) => ({ ...p, host: e.target.value }))} />
        </label>
        <label>
          <div>IMAP Port</div>
          <input type="number" value={form.port} onChange={(e) => setForm((p) => ({ ...p, port: Number(e.target.value) || 993 }))} />
        </label>
        <label>
          <div>SMTP Host</div>
          <input value={form.smtpHost} onChange={(e) => setForm((p) => ({ ...p, smtpHost: e.target.value }))} />
        </label>
        <label>
          <div>SMTP Port</div>
          <input type="number" value={form.smtpPort} onChange={(e) => setForm((p) => ({ ...p, smtpPort: Number(e.target.value) || 587 }))} />
        </label>
      </div>
      <div className="config-actions">
        <button type="button" className="btn-primary" onClick={() => void save()} disabled={busy}>
          {busy ? "Saving..." : "Save Defaults"}
        </button>
      </div>
      {message ? <p className={tone}>{message}</p> : null}
    </div>
  );
}
