import { FormEvent, useEffect, useState } from "react";
import { getJSON, putJSON, toErrorMessage } from "../../api/client";
import { confirmedAdmin } from "../../api/users";
import { useAuth } from "../../auth";
import { ACCOUNT_NAME } from "../../brand";

type SSOSettings = {
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  // Write-only: the server reports only clientSecretSet, and a blank one keeps
  // the stored secret for the same issuer and client.
  clientSecret?: string;
  clientSecretSet?: boolean;
  autoProvision: boolean;
  allowInsecureIssuer: boolean;
  adminGroup?: string;
};

// The server refuses a cleartext issuer unless allowInsecureIssuer is set,
// because the client secret and authorization code both travel that link.
// Loopback is exempt: nothing leaves the machine.
function isCleartextIssuer(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:") return false;
    const host = parsed.hostname.toLowerCase();
    return !(host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "[::1]" || host === "::1");
  } catch {
    return false;
  }
}

export function SSOConfig() {
  const ssoSession = useAuth().ssoSession === true;
  const [password, setPassword] = useState("");
  const [settings, setSettings] = useState<SSOSettings>({
    enabled: false,
    issuerUrl: "",
    clientId: "",
    clientSecret: "",
    autoProvision: true,
    allowInsecureIssuer: false,
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    getJSON<SSOSettings>("/api/admin/sso")
      .then((data) => {
        setSettings({ ...data, clientSecret: "" });
        setLoading(false);
      })
      .catch((err) => {
        setError(toErrorMessage(err, "Failed to load SSO configuration"));
        setLoading(false);
      });
  }, []);

  // The issuer is the operator's own KySignOn address, so the preset leaves it for them to enter.
  const applyPreset = (client: string) => {
    setSettings((prev) => ({
      ...prev,
      enabled: true,
      clientId: client,
      autoProvision: true,
    }));
  };

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setMessage("");
    setError("");

    const accountPassword = password;
    setPassword("");
    try {
      const saved = await confirmedAdmin({ ssoSession, accountPassword }, settings, (b, h) =>
        putJSON<{ settings: SSOSettings }>("/api/admin/sso", b, h)
      );
      setSettings({ ...saved.settings, clientSecret: "" });
      setMessage("SSO settings saved successfully.");
    } catch (err) {
      setError(toErrorMessage(err, "Failed to save SSO settings"));
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return <p className="muted">Loading SSO settings…</p>;
  }

  return (
    <form onSubmit={handleSave} className="config-section">
      <div className="section-head">
        <h3>Single Sign-On & OIDC Provider</h3>
        <p className="muted">
          Connect KySignOn, Authentik, Keycloak, or any standard OpenID Connect provider for centralized authentication.
        </p>
      </div>

      <div style={{ display: "flex", gap: "0.5rem", marginBottom: "1.25rem", flexWrap: "wrap" }}>
        <button
          type="button"
          className="button secondary sm"
          onClick={() => applyPreset("kypost")}
        >
          + KySignOn Preset
        </button>
      </div>

      <div className="field-group">
        <label className="checkbox-label" style={{ display: "flex", alignItems: "center", gap: "0.5rem", cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={settings.enabled}
            onChange={(e) => setSettings({ ...settings, enabled: e.target.checked })}
          />
          <strong>Enable Single Sign-On (SSO)</strong>
        </label>
      </div>

      <div className="field-group">
        <label htmlFor="sso_issuer">Issuer URL</label>
        <input
          id="sso_issuer"
          type="url"
          className="input font-mono"
          placeholder="https://auth.example.com"
          value={settings.issuerUrl}
          onChange={(e) => setSettings({ ...settings, issuerUrl: e.target.value })}
          required={settings.enabled}
        />
        <span className="muted" style={{ fontSize: "0.75rem", marginTop: "0.25rem", display: "block" }}>
          The OIDC base issuer URL supporting <code>.well-known/openid-configuration</code>. Changing it revokes every
          account link made at the previous provider; users link again from Security.
        </span>
      </div>

      <div className="field-group">
        <label htmlFor="sso_client_id">OAuth Client ID</label>
        <input
          id="sso_client_id"
          type="text"
          className="input font-mono"
          placeholder="kypost"
          value={settings.clientId}
          onChange={(e) => setSettings({ ...settings, clientId: e.target.value })}
          required={settings.enabled}
        />
      </div>

      <div className="field-group">
        <label htmlFor="sso_client_secret">Client Secret (optional for PKCE public clients)</label>
        <input
          id="sso_client_secret"
          type="password"
          className="input font-mono"
          placeholder={settings.clientSecretSet ? "Stored; blank keeps it for this issuer and client" : "Not set"}
          value={settings.clientSecret || ""}
          onChange={(e) => setSettings({ ...settings, clientSecret: e.target.value })}
        />
      </div>

      <div className="field-group">
        <label className="checkbox-label" style={{ display: "flex", alignItems: "center", gap: "0.5rem", cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={settings.autoProvision}
            onChange={(e) => setSettings({ ...settings, autoProvision: e.target.checked })}
          />
          <span>Auto-provision new accounts upon successful SSO authentication</span>
        </label>
      </div>

      <div className="field-group">
        <label htmlFor="sso_admin_group">Administrator group (optional)</label>
        <input
          id="sso_admin_group"
          type="text"
          className="input font-mono"
          placeholder="None: no account becomes an administrator through SSO"
          value={settings.adminGroup || ""}
          onChange={(e) => setSettings({ ...settings, adminGroup: e.target.value })}
        />
        <span className="muted" style={{ fontSize: "0.75rem", marginTop: "0.25rem", display: "block" }}>
          For Authentik or Keycloak: the exact group or realm role, as it appears in the token, whose members are
          provisioned as administrators. Use a group made for KyPost, not a shared one like <code>admins</code>.
          KySignOn uses its <code>kypost.admin</code> app role instead.
        </span>
      </div>

      {isCleartextIssuer(settings.issuerUrl) || settings.allowInsecureIssuer ? (
        <div className="field-group">
          <label className="checkbox-label" style={{ display: "flex", alignItems: "flex-start", gap: "0.5rem", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={settings.allowInsecureIssuer}
              onChange={(e) => setSettings({ ...settings, allowInsecureIssuer: e.target.checked })}
            />
            <span>
              Allow a cleartext <code>http://</code> issuer
              <span className="muted" style={{ fontSize: "0.75rem", display: "block" }}>
                Your client secret and every authorization code will cross the network unencrypted, so anyone who can
                watch that traffic can sign in as any of your users. Only for an identity provider on a trusted network
                that has no TLS — prefer <code>https://</code>. Not needed for <code>localhost</code>.
              </span>
            </span>
          </label>
        </div>
      ) : null}

      {message ? <p className="status-success" style={{ color: "#4deeea" }}>{message}</p> : null}
      {error ? <p className="status-error" style={{ color: "#ef4444" }}>{error}</p> : null}

      <div className="field-group">
        {ssoSession ? (
          <p className="muted">Saving asks you to confirm with {ACCOUNT_NAME}.</p>
        ) : (
          <>
            <label htmlFor="sso_confirm_password">Your account password</label>
            <input
              id="sso_confirm_password"
              type="password"
              className="input"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </>
        )}
      </div>

      <div className="actions" style={{ marginTop: "1rem" }}>
        <button type="submit" className="button" disabled={saving || (!ssoSession && !password)}>
          {saving ? "Saving…" : "Save SSO Settings"}
        </button>
      </div>
    </form>
  );
}
