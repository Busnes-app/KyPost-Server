import { afterEach, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { Backup } from "./Backup";
import { AuthContext } from "../../auth";
import { getJSON, HttpError, postJSON } from "../../api/client";
vi.mock("../../api/client", () => ({
  HttpError: class HttpError extends Error {
    status: number;
    body: unknown;
    constructor(status = 0, body: unknown = null) {
      super("request failed: " + status);
      this.status = status;
      this.body = body;
    }
  },
  getJSON: vi.fn(),
  postJSON: vi.fn(),
  putJSON: vi.fn(),
  deleteJSON: vi.fn(),
  postBlob: vi.fn(),
  toErrorMessage: (e: unknown) => String(e),
}));
vi.mock("../../api/auth", () => ({
  deriveCredential: vi.fn(async () => ({ authSecret: "derived-test-only" })),
  credentialFields: () => ({ authSecret: "derived-test-only" }),
}));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
it("requires a credential and sends the derived form for backup", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    keyId: "test-key",
    paired: false,
    localDir: "/backups",
    localCopies: [],
    intervalSec: 0,
    recent: [],
    excluded: "IMAP mail excluded",
  });
  vi.mocked(postJSON).mockResolvedValue({});
  render(<Backup />);
  await screen.findByText("Recovery key: test-key");
  const run = screen.getByRole("button", { name: "Back up now" });
  expect(run.hasAttribute("disabled")).toBe(true);
  fireEvent.change(screen.getByLabelText("Account password"), {
    target: { value: "local-password" },
  });
  fireEvent.click(run);
  await waitFor(() => expect(postJSON).toHaveBeenCalled());
  expect(vi.mocked(postJSON).mock.calls[0]?.[0]).toBe("/api/admin/backup/run");
  const body = vi.mocked(postJSON).mock.calls[0]?.[1];
  expect(JSON.stringify(body)).toContain("derived-test-only");
  expect(JSON.stringify(body)).not.toContain("local-password");
  await waitFor(() =>
    expect(
      screen.getByLabelText("Account password").getAttribute("value"),
    ).toBe(""),
  );
});

it("shows where mail databases are backed up", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    keyId: "paired-key",
    paired: false,
    localCopies: [],
    intervalSec: 0,
    recent: [],
    excluded: "IMAP mail excluded",
    bulkRepository: "/kypost-bulk",
    lastBulk: {
      snapshot: "0123456789abcdef".repeat(4),
      at: "2026-10-07T10:00:00Z",
      sizeBytes: 42,
    },
  });
  render(<Backup />);
  await screen.findByText(
    "Restic snapshot 0123456789ab, 2026-10-07T10:00:00Z, 42 bytes",
  );
});

it("keeps paired setup and history collapsed while backup actions stay visible", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    keyId: "paired-key",
    paired: true,
    kyrecoveryUrl: "https://recovery.example.com",
    localCopies: [],
    intervalSec: 900,
    recent: [],
    excluded: "IMAP mail excluded",
  });
  render(<Backup />);
  await screen.findByText("https://recovery.example.com");
  for (const title of [
    "Schedule",
    "Recovery setup and key",
    "Pin the suite key by hand",
    "Recent backup activity",
  ]) {
    const summary = Array.from(document.querySelectorAll("summary")).find(
      (node) => node.textContent === title,
    );
    expect(summary?.parentElement?.hasAttribute("open")).toBe(false);
  }
  expect(screen.getByRole("button", { name: "Back up now" })).toBeDefined();
  expect(
    screen.getByRole("button", { name: "Download capsule" }),
  ).toBeDefined();
});

it("opens setup for a first pairing and leaves the manual key form collapsed", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    paired: false,
    localCopies: [],
    intervalSec: 0,
    recent: [],
  });
  render(<Backup />);
  await waitFor(() =>
    expect(
      screen
        .getByText("Recovery setup and key")
        .parentElement?.hasAttribute("open"),
    ).toBe(true),
  );
  expect(
    screen
      .getByText("Pin the suite key by hand")
      .parentElement?.hasAttribute("open"),
  ).toBe(false);
});

it("shows the pinned fingerprint after pairing collapses setup", async () => {
  const initial = {
    paired: false,
    localCopies: [],
    intervalSec: 0,
    recent: [],
    excluded: "server exclusion sentinel",
  };
  vi.mocked(getJSON)
    .mockResolvedValueOnce(initial)
    .mockResolvedValue({
      ...initial,
      paired: true,
      keyId: "verify-this-fingerprint",
    });
  vi.mocked(postJSON).mockResolvedValue({});
  render(<Backup />);
  await waitFor(() =>
    expect(
      screen
        .getByText("Recovery setup and key")
        .parentElement?.hasAttribute("open"),
    ).toBe(true),
  );
  fireEvent.change(screen.getByLabelText("Account password"), {
    target: { value: "test-password" },
  });
  fireEvent.change(screen.getByLabelText("KyRecovery URL"), {
    target: { value: "https://recovery.example.com" },
  });
  fireEvent.change(screen.getByLabelText("Six-digit pairing code"), {
    target: { value: "123456" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Pair" }));
  await waitFor(() =>
    expect(screen.getByRole("status").textContent).toContain(
      "Fingerprint: verify-this-fingerprint",
    ),
  );
  expect(
    screen.getByText("server exclusion sentinel").closest("details"),
  ).toBeNull();
});

it("renders stored failure reasons as text without breaking on malformed details", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    paired: true,
    keyId: "key",
    localCopies: [],
    intervalSec: 0,
    recent: [
      {
        id: 1,
        action: "admin.backup_run",
        outcome: "failure",
        details: JSON.stringify({ error: "collect failed <img src=x>" }),
      },
      {
        id: 2,
        action: "admin.backup_run",
        outcome: "failure",
        details: "invalid JSON",
      },
      {
        id: 3,
        action: "admin.backup_run",
        outcome: "failure",
        details: '{"error":{}}',
      },
    ],
  });
  render(<Backup />);
  await screen.findByText("collect failed <img src=x>");
  expect(document.querySelector("img")).toBeNull();
  expect(document.querySelectorAll("li")).toHaveLength(3);
});

it("does not claim exclusions when status is unavailable", async () => {
  vi.mocked(getJSON).mockRejectedValue(new Error("status unavailable"));
  render(<Backup />);
  await screen.findByRole("alert");
  expect(screen.queryByText(/IMAP mail is excluded/)).toBeNull();
});

it("asks a KySignOn session for no password and sends no credential", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    keyId: "test-key",
    paired: false,
    localDir: "/backups",
    localCopies: [],
    intervalSec: 0,
    recent: [],
    excluded: "IMAP mail excluded",
  });
  vi.mocked(postJSON).mockResolvedValue({});
  render(
    <AuthContext.Provider value={{ authenticated: true, userId: "u1", username: "root", role: "admin", ssoSession: true }}>
      <Backup />
    </AuthContext.Provider>,
  );
  await screen.findByText("Recovery key: test-key");
  expect(screen.queryByLabelText("Account password")).toBeNull();
  const run = screen.getByRole("button", { name: "Back up now" });
  expect(run.hasAttribute("disabled")).toBe(false);
  fireEvent.click(run);
  await waitFor(() => expect(postJSON).toHaveBeenCalled());
  expect(vi.mocked(postJSON).mock.calls[0]?.[0]).toBe("/api/admin/backup/run");
  expect(JSON.stringify(vi.mocked(postJSON).mock.calls[0]?.[1])).not.toContain("derived-test-only");
});

it("renders a status whose localCopies is null", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    keyId: "null-copies-key",
    paired: false,
    localDir: "/backups",
    localCopies: null,
    intervalSec: 0,
    recent: [],
    excluded: "IMAP mail excluded",
  });
  render(<Backup />);
  await screen.findByText("Recovery key: null-copies-key");
  expect(screen.getByText(/Local copies: 0/)).toBeTruthy();
});

it("says what a schedule waits for instead of a next run it cannot make", async () => {
  const blocked = {
    paired: false,
    localCopies: [],
    intervalSec: 900,
    nextRun: "2026-10-31T12:00:00Z",
    recent: [],
    excluded: "IMAP mail excluded",
  };
  vi.mocked(getJSON).mockResolvedValue(blocked);
  render(<Backup />);
  expect(await screen.findByText("Waiting for recovery key")).toBeTruthy();
  expect(screen.queryByText(/^Next run/)).toBeNull();
  cleanup();
  vi.mocked(getJSON).mockResolvedValue({ ...blocked, keyId: "k1" });
  render(<Backup />);
  expect(await screen.findByText("Waiting for a destination")).toBeTruthy();
  expect(screen.queryByText(/^Next run/)).toBeNull();
  cleanup();
  vi.mocked(getJSON).mockResolvedValue({ ...blocked, keyId: "k1", localDir: "/backups" });
  render(<Backup />);
  expect(await screen.findByText("Next run: 2026-10-31T12:00:00Z")).toBeTruthy();
});

it("shows an unreadable status as could not load, never as unpaired or unpinned", async () => {
  vi.mocked(getJSON).mockRejectedValue(new Error("request failed: 503 - backup status could not be read"));
  render(<Backup />);
  expect(await screen.findByText(/Could not load backup status/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Pin key" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Back up now" })).toBeNull();
  expect(screen.queryByText(/No key pinned/)).toBeNull();
  expect(screen.queryByText(/Not configured/)).toBeNull();
  expect(screen.queryByText(/Pair with KyRecovery or paste/)).toBeNull();
  vi.mocked(getJSON).mockResolvedValue({ keyId: "k", paired: false, localDir: "/b", localCopies: [], intervalSec: 0, recent: [], excluded: "x" });
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByText("Recovery key: k")).toBeTruthy();
});

it("Refresh says it is loading, keeps focus, and on success moves focus to the heading", async () => {
  const Unreadable = HttpError as unknown as new (status: number, body: unknown) => Error;
  vi.mocked(getJSON).mockRejectedValue(new Unreadable(503, { code: "unavailable", error: "backup status could not be read" }));
  render(<Backup />);
  expect(await screen.findByText("Could not load backup status. The server could not read it; try Refresh in a moment.")).toBeTruthy();
  expect(screen.queryByText(/request failed/)).toBeNull();
  let answer: (v: unknown) => void = () => {};
  vi.mocked(getJSON).mockReset();
  vi.mocked(getJSON).mockReturnValue(new Promise((resolve) => { answer = resolve; }) as never);
  const refresh = screen.getByRole("button", { name: "Refresh" });
  refresh.focus();
  fireEvent.click(refresh);
  const busy = await screen.findByRole("button", { name: "Refreshing…" });
  expect(busy.getAttribute("aria-disabled")).toBe("true");
  expect(busy.hasAttribute("disabled")).toBe(false);
  expect(document.activeElement).toBe(busy);
  fireEvent.click(busy);
  expect(vi.mocked(getJSON).mock.calls.length).toBe(1);
  answer({ keyId: "k", paired: false, localDir: "/b", localCopies: [], intervalSec: 0, recent: [], excluded: "x" });
  await waitFor(() => expect(document.activeElement?.textContent).toBe("Sealed backups"));
});

it("says why a multi-tenant server makes no capsules and offers no action", async () => {
  vi.mocked(getJSON).mockResolvedValue({
    off: "Sealed backups are off on a multi-tenant server.",
    paired: false,
    localCopies: [],
    intervalSec: 0,
    recent: [],
    excluded: "",
  });
  render(<Backup />);
  await screen.findByText("Sealed backups are off on a multi-tenant server.");
  expect(screen.queryAllByRole("button")).toEqual([]);
  expect(screen.getByText("Recent backup activity")).toBeTruthy();
});
