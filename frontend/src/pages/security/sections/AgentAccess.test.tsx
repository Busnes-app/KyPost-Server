import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AgentAccess, agentConfigs } from "./AgentAccess";
import { createAgentToken, listAgentTokens, renewAgentToken, revokeAgentToken, setAgentTokenScope, type AgentToken } from "../../../api/agentTokens";
import { releaseSecretHold, secretHoldReason } from "../../../lib/secretHold";

const auth = vi.hoisted(() => ({ ssoSession: false }));
vi.mock("../../../auth", () => ({ useAuth: () => auth }));
vi.mock("../../../api/agentTokens", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../../api/agentTokens")>()),
  listAgentTokens: vi.fn(),
  createAgentToken: vi.fn(),
  setAgentTokenScope: vi.fn(),
  renewAgentToken: vi.fn(),
  revokeAgentToken: vi.fn()
}));

const token: AgentToken = {
  id: "abc",
  label: "Hermes",
  scope: "mcp:read",
  createdAt: "2026-10-20T00:00:00Z",
  lastUsedAt: null,
  revokeAfter: "2027-01-18T00:00:00Z"
};
const secret = "kp_0123456789abcdef_" + "a".repeat(64);

afterEach(() => {
  cleanup();
  releaseSecretHold();
});
beforeEach(() => {
  vi.clearAllMocks();
  auth.ssoSession = false;
  vi.mocked(listAgentTokens).mockResolvedValue([token]);
  vi.mocked(createAgentToken).mockResolvedValue({ token: secret, agentToken: token });
  vi.mocked(setAgentTokenScope).mockResolvedValue(token);
  vi.mocked(renewAgentToken).mockResolvedValue({ token: secret, agentToken: token });
  vi.mocked(revokeAgentToken).mockResolvedValue(undefined);
});

describe("AgentAccess", () => {
  it("says what ends a token, naming the account service only for its own sign-ins", async () => {
    render(<AgentAccess onRevealedTokenChange={vi.fn()} />);
    expect(await screen.findByText(/doesn't end a token\. A password change does\.$/)).toBeTruthy();
    cleanup();
    auth.ssoSession = true;
    render(<AgentAccess onRevealedTokenChange={vi.fn()} />);
    expect(await screen.findByText(/“Sign out other sessions” in .+, a password change or an administrator's sign-out does\.$/)).toBeTruthy();
  });

  it("creates a read-only token by default behind the password, shows it once and holds navigation", async () => {
    const onRevealed = vi.fn();
    render(<AgentAccess onRevealedTokenChange={onRevealed} />);
    expect(await screen.findByText(/revoked if unused by/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Create token" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Hermes" } });
    // The button names the agent and the access level it grants.
    const create = screen.getByRole("button", { name: "Create token for “Hermes” (Read only)" }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);

    const password = screen.getByLabelText("Account password to create a token or change its access") as HTMLInputElement;
    fireEvent.change(password, { target: { value: "account credential" } });
    fireEvent.click(create);
    await waitFor(() => expect(createAgentToken).toHaveBeenCalledWith("Hermes", "mcp:read", { ssoSession: false, accountPassword: "account credential" }));

    expect(await screen.findByText(secret)).toBeTruthy();
    expect(screen.getByText("New token for “Hermes” — Read only")).toBeTruthy();
    expect(password.value).toBe("");
    expect(onRevealed).toHaveBeenLastCalledWith(true);
    expect(secretHoldReason()).toMatch(/AI agent token/);
    // The configs read the token from the environment; it is never pasted into them.
    for (const c of agentConfigs(window.location.origin)) {
      expect(c.text).not.toContain(secret);
    }
    expect(screen.getAllByText(/\$\{KYPOST_TOKEN\}/).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole("button", { name: "Done — I saved it" }));
    expect(screen.queryByText(secret)).toBeNull();
    expect(secretHoldReason()).toBe("");
    expect(onRevealed).toHaveBeenLastCalledWith(false);
  });

  it("warns before widening a token, and needs its own confirmation", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    render(<AgentAccess />);
    const access = (await screen.findByLabelText("Access for Hermes")) as HTMLSelectElement;
    expect(access.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Account password to create a token or change its access"), { target: { value: "pw" } });
    fireEvent.change(access, { target: { value: "mcp:organize" } });
    expect(confirm).toHaveBeenCalledWith(expect.stringMatching(/^Give the AI agent “Hermes” Read and organize access to your mail\. .*Anyone who can email you/));
    expect(setAgentTokenScope).not.toHaveBeenCalled();

    confirm.mockReturnValue(true);
    fireEvent.change(access, { target: { value: "mcp:organize" } });
    await waitFor(() => expect(setAgentTokenScope).toHaveBeenCalledWith(token, "mcp:organize", { ssoSession: false, accountPassword: "pw" }));
    confirm.mockRestore();
  });

  it("confirms with KySignOn for an SSO session, and revokes after a confirm", async () => {
    auth.ssoSession = true;
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<AgentAccess />);
    expect(await screen.findByText("Hermes")).toBeTruthy();
    expect(screen.queryByLabelText("Account password to create a token or change its access")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(revokeAgentToken).toHaveBeenCalledWith("abc"));
  });

  it("shows expiry, expired state and Renew action for hosted tokens", async () => {
    auth.ssoSession = true;
    const hostedActive: AgentToken = {
      ...token,
      id: "h1",
      label: "ActiveBot",
      revokeAfter: "2099-03-01T00:00:00Z",
      expiresAt: "2099-03-01T00:00:00Z",
      expired: false
    };
    const hostedExpired: AgentToken = {
      ...token,
      id: "h2",
      label: "ExpiredBot",
      revokeAfter: "2026-01-01T00:00:00Z",
      expiresAt: "2026-01-01T00:00:00Z",
      expired: true
    };
    const renewedSecret = "kp_0123456789abcdef_" + "b".repeat(64);
    vi.mocked(listAgentTokens).mockResolvedValue([hostedActive, hostedExpired]);
    vi.mocked(renewAgentToken).mockResolvedValue({
      token: renewedSecret,
      agentToken: { ...hostedExpired, expired: false, revokeAfter: "2099-06-01T00:00:00Z", expiresAt: "2099-06-01T00:00:00Z" }
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);

    render(<AgentAccess />);
    expect(await screen.findByText(/expires /)).toBeTruthy();
    expect(screen.getByText(/Expired /)).toBeTruthy();
    expect(screen.getByText(/renew to issue a new token/)).toBeTruthy();

    const renewButtons = screen.getAllByRole("button", { name: "Renew" });
    expect(renewButtons).toHaveLength(2);
    fireEvent.click(renewButtons[1]);
    await waitFor(() => expect(renewAgentToken).toHaveBeenCalledWith(hostedExpired, { ssoSession: true, accountPassword: "" }));
    expect(await screen.findByText(renewedSecret)).toBeTruthy();
    confirm.mockRestore();
  });

  it("shows the earliest deadline and marks hosted tokens expired when idle revokeAfter has passed", async () => {
    auth.ssoSession = true;
    const fmt = (iso: string) => new Date(iso).toLocaleDateString();
    const idleExpiredLegacy: AgentToken = {
      ...token,
      id: "h-idle-exp",
      label: "IdleExpiredLegacy",
      revokeAfter: "2026-01-15T00:00:00Z",
      expiresAt: "2099-06-15T00:00:00Z",
      expired: false
    };
    const idleEarlierActive: AgentToken = {
      ...token,
      id: "h-idle-first",
      label: "IdleFirstBot",
      revokeAfter: "2098-04-15T00:00:00Z",
      expiresAt: "2099-06-15T00:00:00Z",
      expired: false
    };
    const absEarlierActive: AgentToken = {
      ...token,
      id: "h-abs-first",
      label: "AbsFirstBot",
      revokeAfter: "2099-08-15T00:00:00Z",
      expiresAt: "2098-02-15T00:00:00Z",
      expired: false
    };
    vi.mocked(listAgentTokens).mockResolvedValue([idleExpiredLegacy, idleEarlierActive, absEarlierActive]);

    render(<AgentAccess />);
    expect(await screen.findByText("IdleExpiredLegacy")).toBeTruthy();

    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(3);
    // Past idle revokeAfter must render Expired with the idle deadline, never active with the later expiresAt.
    expect(items[0].textContent).toContain(`Expired ${fmt(idleExpiredLegacy.revokeAfter)}`);
    expect(items[0].textContent).toContain("renew to issue a new token");
    expect(items[0].textContent).not.toContain(`expires ${fmt(idleExpiredLegacy.expiresAt!)}`);

    // Active hosted tokens must show whichever deadline (idle or absolute) arrives first.
    expect(items[1].textContent).toContain(`expires ${fmt(idleEarlierActive.revokeAfter)}`);
    expect(items[1].textContent).not.toContain(fmt(idleEarlierActive.expiresAt!));

    expect(items[2].textContent).toContain(`expires ${fmt(absEarlierActive.expiresAt!)}`);
    expect(items[2].textContent).not.toContain(fmt(absEarlierActive.revokeAfter));
  });
});
