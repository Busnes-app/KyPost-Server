import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { MailPanel } from "./MailPanel";
import { ServerPanel } from "../admin/ServerPanel";

const auth = vi.hoisted(() => ({ value: { authenticated: true } as { authenticated: boolean; nativeOnly?: boolean } }));
vi.mock("../../auth", () => ({ useAuth: () => auth.value }));

vi.mock("../../settings/sections/EmailServer", () => ({ EmailServer: () => <p>email-server-body</p> }));
vi.mock("../../settings/sections/Conversations", () => ({ Conversations: () => <p>conversations-body</p> }));
vi.mock("../../settings/sections/MailStorage", () => ({ MailStorage: () => null }));
vi.mock("../../settings/sections/SendAs", () => ({ SendAs: () => null }));
vi.mock("../../settings/sections/Addresses", () => ({ Addresses: () => null }));
vi.mock("../../settings/sections/Signatures", () => ({ Signatures: () => null }));
vi.mock("../../settings/sections/SendDelay", () => ({ SendDelay: () => null }));
vi.mock("../../settings/sections/OutOfOffice", () => ({ OutOfOffice: () => null }));
vi.mock("../../settings/sections/Forwarding", () => ({ Forwarding: () => null }));
vi.mock("../../settings/sections/KyCalendar", () => ({ KyCalendar: () => null }));
vi.mock("../../settings/sections/KyPulse", () => ({ KyPulse: () => null }));
vi.mock("../../settings/sections/CardDavClient", () => ({ CardDavClient: () => null }));
vi.mock("../../settings/sections/Filters", () => ({ Filters: () => null }));
vi.mock("../../settings/sections/BlockedSenders", () => ({ BlockedSenders: () => null }));

vi.mock("../../admin/sections/ApplicationRuntime", () => ({ ApplicationRuntime: () => <p>runtime-body</p> }));
vi.mock("../../admin/sections/Backup", () => ({ Backup: () => null }));
vi.mock("../../admin/sections/SSOConfig", () => ({ SSOConfig: () => null }));
vi.mock("../../admin/sections/OfficeNetworks", () => ({ OfficeNetworks: () => null }));
vi.mock("../../admin/sections/EncryptionPolicy", () => ({ EncryptionPolicy: () => null }));
vi.mock("../../admin/sections/KyCalendarStatus", () => ({ KyCalendarStatus: () => null }));
vi.mock("../../admin/sections/KyDriveStatus", () => ({ KyDriveStatus: () => null }));
vi.mock("../../admin/sections/KyMessagesStatus", () => ({ KyMessagesStatus: () => null }));
vi.mock("../../admin/sections/WkdDomains", () => ({ WkdDomains: () => null }));
vi.mock("../../admin/sections/LabelRules", () => ({ LabelRules: () => null }));
vi.mock("../../admin/sections/MailDefaults", () => ({ MailDefaults: () => <p>mail-defaults-body</p> }));
vi.mock("../../admin/sections/Users", () => ({ Users: () => null }));
vi.mock("../../admin/sections/MailDomain", () => ({ MailDomain: () => null }));
vi.mock("../../admin/sections/MailAddresses", () => ({ MailAddresses: () => null }));
vi.mock("../../admin/sections/MaskedDomains", () => ({ MaskedDomains: () => null }));
vi.mock("../../admin/sections/Quarantine", () => ({ Quarantine: () => null }));
vi.mock("../../admin/sections/SenderBlocks", () => ({ SenderBlocks: () => null }));

afterEach(() => {
  cleanup();
  auth.value = { authenticated: true };
});

it("MailPanel hides Email settings in native-only mode and keeps it in self-hosted mode", () => {
  auth.value = { authenticated: true, nativeOnly: true };
  render(<MemoryRouter initialEntries={["/settings/mail"]}><MailPanel /></MemoryRouter>);
  expect(screen.queryByRole("tab", { name: "Email settings" })).toBeNull();
  expect(screen.queryByText("email-server-body")).toBeNull();
  expect(screen.getByRole("tab", { name: "Conversations" })).toBeTruthy();

  cleanup();
  auth.value = { authenticated: true };
  render(<MemoryRouter initialEntries={["/settings/mail"]}><MailPanel /></MemoryRouter>);
  expect(screen.getByRole("tab", { name: "Email settings" })).toBeTruthy();
});

it("ServerPanel hides Default Mail Server in native-only mode and keeps it in self-hosted mode", () => {
  auth.value = { authenticated: true, nativeOnly: true };
  render(<MemoryRouter initialEntries={["/admin/server"]}><ServerPanel /></MemoryRouter>);
  expect(screen.queryByRole("tab", { name: "Default Mail Server" })).toBeNull();
  expect(screen.getByRole("tab", { name: "Mail domain" })).toBeTruthy();

  cleanup();
  auth.value = { authenticated: true };
  render(<MemoryRouter initialEntries={["/admin/server"]}><ServerPanel /></MemoryRouter>);
  expect(screen.getByRole("tab", { name: "Default Mail Server" })).toBeTruthy();
});

it("MailPanel hides the CardDAV client for hosted accounts only", () => {
  auth.value = { authenticated: true, nativeOnly: true };
  render(<MemoryRouter initialEntries={["/settings/mail"]}><MailPanel /></MemoryRouter>);
  expect(screen.queryByRole("tab", { name: "CardDAV client" })).toBeNull();
  cleanup();
  auth.value = { authenticated: true };
  render(<MemoryRouter initialEntries={["/settings/mail"]}><MailPanel /></MemoryRouter>);
  expect(screen.getByRole("tab", { name: "CardDAV client" })).toBeTruthy();
});

it("MailPanel hides Send-as addresses and KyPulse, and their intro words, for hosted accounts only", () => {
  auth.value = { authenticated: true, nativeOnly: true };
  render(<MemoryRouter initialEntries={["/settings/mail"]}><MailPanel /></MemoryRouter>);
  expect(screen.queryByRole("tab", { name: "Send-as addresses" })).toBeNull();
  expect(screen.queryByRole("tab", { name: "KyPulse" })).toBeNull();
  expect(document.body.textContent).not.toContain("KyPulse");
  expect(document.body.textContent).not.toContain("you send as");
  cleanup();
  auth.value = { authenticated: true };
  render(<MemoryRouter initialEntries={["/settings/mail"]}><MailPanel /></MemoryRouter>);
  expect(screen.getByRole("tab", { name: "Send-as addresses" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: "KyPulse" })).toBeTruthy();
  expect(document.body.textContent).toContain("KyPulse alerts");
});
