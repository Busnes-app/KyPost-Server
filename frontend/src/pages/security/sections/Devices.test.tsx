import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Devices } from "./Devices";
import { setDeviceApprover, setPushApproval } from "../../../api/devices";
import type { DeviceRow } from "../deviceJoin";

const auth = vi.hoisted(() => ({ ssoSession: false }));
vi.mock("../../../auth", () => ({ useAuth: () => auth }));
vi.mock("../../../api/devices", () => ({ setDeviceApprover: vi.fn(), setPushApproval: vi.fn() }));
const postJSON = vi.hoisted(() => vi.fn());
vi.mock("../../../api/client", async (original) => ({ ...await original<typeof import("../../../api/client")>(), postJSON }));

const status = { totpEnabled: true, recoveryCodesRemaining: 10, pushMfaEnabled: false, approverDevices: [] };
const row: DeviceRow = {
  deviceId: "phone-1",
  name: "Phone",
  approver: false,
  canApprove: true,
  missingFromInventory: false,
  approvalUnavailable: false,
  mailAccess: "unsupported"
};

afterEach(cleanup);
beforeEach(() => {
  vi.clearAllMocks();
  auth.ssoSession = false;
  vi.mocked(setDeviceApprover).mockResolvedValue({});
  vi.mocked(setPushApproval).mockResolvedValue({});
});

describe("sign-in approval step-up", () => {
  it("keeps approval controls locked until the password is entered, then sends it", async () => {
    render(<Devices status={status} deviceRows={[row]} />);
    const push = screen.getByLabelText("Let a paired device approve sign-ins with a tap") as HTMLInputElement;
    // A new device is not an approver; it can be made one while push is still off.
    const approver = screen.getByLabelText("Can approve sign-ins") as HTMLInputElement;
    expect(push.disabled).toBe(true);
    expect(approver.disabled).toBe(true);

    const password = screen.getByLabelText("Account password to change sign-in approval") as HTMLInputElement;
    fireEvent.change(password, { target: { value: "account credential" } });
    expect(approver.disabled).toBe(false);
    fireEvent.click(approver);
    await waitFor(() => expect(setDeviceApprover).toHaveBeenCalledWith({ ssoSession: false, accountPassword: "account credential" }, "phone-1", true));
    expect(password.value).toBe("");

    fireEvent.change(password, { target: { value: "account credential" } });
    fireEvent.click(push);
    await waitFor(() => expect(setPushApproval).toHaveBeenCalledWith({ ssoSession: false, accountPassword: "account credential" }, true));
  });

  it("confirms SSO sessions with KySignOn, not a password", async () => {
    auth.ssoSession = true;
    render(<Devices status={status} deviceRows={[row]} />);
    expect(screen.queryByLabelText("Account password to change sign-in approval")).toBeNull();
    fireEvent.click(screen.getByLabelText("Let a paired device approve sign-ins with a tap"));
    await waitFor(() => expect(setPushApproval).toHaveBeenCalledWith({ ssoSession: true, accountPassword: "" }, true));
  });
});

describe("sign-in approval copy", () => {
  const noTotp = { ...status, totpEnabled: false };
  it("points hosted accounts at the account provider, not a Sign-in tab", () => {
    render(<Devices status={noTotp} deviceRows={[row]} />);
    expect(screen.queryByText(/Sign-in tab/)).toBeNull();
    expect(screen.getByText(/set one up in KyIdentity/)).toBeTruthy();
  });
  it("keeps the Sign-in tab link when the tab exists", () => {
    render(<Devices status={noTotp} deviceRows={[row]} onGoToSignIn={() => undefined} />);
    expect(screen.getByRole("button", { name: "Sign-in tab" })).toBeTruthy();
  });
});

describe("Revoke every paired device", () => {
  const name = "Revoke every paired device";
  it("is offered while a signed-out phone can still be revoked, and says what happens", async () => {
    postJSON.mockResolvedValue({ ok: true });
    const refreshDevices = vi.fn(async () => undefined);
    const { rerender } = render(<Devices status={status} endedDevices={1} refreshDevices={refreshDevices} />);
    expect(screen.getByText(/1 phone was signed out .* kept its mail/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name }));
    await waitFor(() => expect(refreshDevices).toHaveBeenCalled());
    expect(postJSON).toHaveBeenCalledWith("/api/notifications/native/unpair", {});
    rerender(<Devices status={status} endedDevices={0} />);
    expect(screen.queryByRole("button", { name })).toBeNull();
  });
  it("needs no explanation when only paired phones are left", () => {
    render(<Devices status={status} deviceRows={[row]} />);
    expect(screen.getByRole("button", { name })).toBeTruthy();
    expect(screen.queryByText(/signed out in the last/)).toBeNull();
  });
});
