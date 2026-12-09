import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { IncomingEncryption } from "./IncomingEncryption";
import { getIncomingEncryption, setIncomingEncryption, type PGPIdentity } from "../../../api/pgp";

const auth = vi.hoisted(() => ({ ssoSession: false, hasPassword: true as boolean | undefined, nativeOnly: false as boolean | undefined, encryptionSetup: undefined as { incomingPolicy: string } | undefined }));
vi.mock("../../../auth", () => ({ useAuth: () => auth }));
vi.mock("../../../api/pgp", () => ({ getIncomingEncryption: vi.fn(), setIncomingEncryption: vi.fn() }));
const identity: PGPIdentity = { pgpRevision: 4, fingerprint: "fingerprint", keyId: "key", publicKey: "public", source: "generated", createdAt: "now" };
afterEach(cleanup);
beforeEach(() => {
  vi.clearAllMocks(); auth.ssoSession = false; auth.hasPassword = true; auth.nativeOnly = false; auth.encryptionSetup = undefined;
  vi.mocked(getIncomingEncryption).mockResolvedValue({ enabled: false, pending: false });
  vi.mocked(setIncomingEncryption).mockResolvedValue(undefined);
});
describe("incoming encryption opt-in", () => {
  // A hosted mailbox has no outside mail provider, so the copy must not mention one.
  it("names no mail provider for a hosted mailbox and says the policy is the service's", async () => {
    auth.nativeOnly = true;
    auth.encryptionSetup = { incomingPolicy: "required" };
    const { container } = render(<IncomingEncryption identity={identity} clientProtected />);
    await screen.findAllByText(/Always on for hosted mailboxes\./);
    expect(container.textContent).not.toMatch(/mail provider|The provider|provider backups|your administrator/i);
    expect(container.textContent).toMatch(/sees each message only as it arrives/);
  });
  it("keeps the provider wording for a self-hosted mailbox", async () => {
    render(<IncomingEncryption identity={identity} clientProtected />);
    await screen.findByLabelText("Encrypt incoming mail after classification");
    expect(document.body.textContent).toMatch(/Your mail provider and .* still see each message/);
  });
  it("requires a backup acknowledgment and password before saving", async () => {
    render(<IncomingEncryption identity={identity} clientProtected />);
    const enabled = await screen.findByLabelText("Encrypt incoming mail after classification");
    await waitFor(() => expect((enabled as HTMLInputElement).disabled).toBe(false));
    fireEvent.click(enabled);
    const save = screen.getByRole("button", { name: "Save incoming encryption" });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/I saved a private-key/));
    fireEvent.change(screen.getByLabelText("Account password"), { target: { value: "account credential" } });
    fireEvent.click(save);
    await waitFor(() => expect(setIncomingEncryption).toHaveBeenCalledWith(true, "account credential", identity, true));
    await screen.findByText("Incoming encryption enabled.");
    expect((screen.getByLabelText("Account password") as HTMLInputElement).value).toBe("");
  });
  // The server asks for a password whenever the account has one, so a KySignOn
  // session on such an account must still show the field.
  it("asks a password account for its password even in a KySignOn session", async () => {
    auth.ssoSession = true;
    render(<IncomingEncryption identity={identity} clientProtected />);
    expect(await screen.findByLabelText("Account password")).toBeTruthy();
  });
  it("lets SSO-only accounts confirm without an account password", async () => {
    auth.ssoSession = true;
    auth.hasPassword = false;
    render(<IncomingEncryption identity={identity} clientProtected />);
    const enabled = await screen.findByLabelText("Encrypt incoming mail after classification");
    await waitFor(() => expect((enabled as HTMLInputElement).disabled).toBe(false));
    fireEvent.click(enabled);
    fireEvent.click(screen.getByLabelText(/I saved a private-key/));
    expect(screen.queryByLabelText("Account password")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Save incoming encryption" }));
    await waitFor(() => expect(setIncomingEncryption).toHaveBeenCalledWith(true, "", identity, true));
  });
  it("shows the server's refusal, such as additional mailboxes", async () => {
    const refusal = "incoming encryption covers only your primary mailbox, so it cannot be turned on while you have an active additional mailbox; an administrator can disable your additional mailboxes, and they must stay disabled while encryption is on";
    vi.mocked(setIncomingEncryption).mockRejectedValue(new Error(refusal));
    render(<IncomingEncryption identity={identity} clientProtected />);
    const enabled = await screen.findByLabelText("Encrypt incoming mail after classification");
    await waitFor(() => expect((enabled as HTMLInputElement).disabled).toBe(false));
    fireEvent.click(enabled);
    fireEvent.click(screen.getByLabelText(/I saved a private-key/));
    fireEvent.change(screen.getByLabelText("Account password"), { target: { value: "account credential" } });
    fireEvent.click(screen.getByRole("button", { name: "Save incoming encryption" }));
    await screen.findByText(refusal);
  });
  it("requires a client-protected key and reports pending recovery", async () => {
    vi.mocked(getIncomingEncryption).mockResolvedValue({ enabled: false, pending: true });
    render(<IncomingEncryption identity={null} clientProtected={false} />);
    await screen.findByText(/An incoming replacement is pending/);
    expect((screen.getByLabelText("Encrypt incoming mail after classification") as HTMLInputElement).disabled).toBe(true);
  });
  it("shows Required incoming encryption as locked", async () => {
    auth.encryptionSetup = { incomingPolicy: "required" };
    vi.mocked(getIncomingEncryption).mockResolvedValue({ enabled: true, pending: false });
    render(<IncomingEncryption identity={identity} clientProtected />);
    expect((await screen.findByRole("status")).textContent).toMatch(/Required by your administrator/);
    expect(screen.queryByRole("button", { name: "Save incoming encryption" })).toBeNull();
  });
  it("starts checked when setup turns it on by default", async () => {
    render(<IncomingEncryption identity={identity} clientProtected defaultOn />);
    const enabled = await screen.findByLabelText("Encrypt incoming mail after classification");
    await waitFor(() => expect((enabled as HTMLInputElement).checked).toBe(true));
  });
});
