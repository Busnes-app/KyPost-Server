import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { arrivalReceipt } from "../../lib/mimeContent";
import { SpamDialog } from "./SpamDialog";
import { JunkSenders } from "../../settings/sections/JunkSenders";

const request = vi.fn<(url: string, init: RequestInit) => Promise<Response>>();
const props = { userId: "alice", messageRef: "n1:mailbox:7", box: "", shared: false, undo: false, dismiss: vi.fn(), moveOnly: vi.fn(), saved: vi.fn() };
function stamp(sender = "offers@example.org", age = 0) {
  const field = (s: string) => [0, s.length, ...new TextEncoder().encode(s)];
  const time = new Uint8Array(8);
  new DataView(time.buffer).setBigUint64(0, BigInt(Math.floor(Date.now()/1000) - age * 86400));
  const payload = [ ...Array(10).fill(0), ...time, 0,0,0, ...field(sender), ...field("me@example.org"), ...Array(10).fill(0),
    ...field("a"), ...field("1".repeat(48)), ...Array(52).fill(0) ];
  const p = btoa(String.fromCharCode(...payload)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return "X-KyPost-Receipt: v=1; p=" + p + "; s=" + "a".repeat(86);
}
beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal("fetch", request);
  document.cookie = "csrf_token=test";
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
  request.mockImplementation(async () => Response.json({ intent_status: "none", next_expected_generation: 0, reactivation_remaining: 5 }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); document.cookie = "csrf_token=; Max-Age=0"; });

it.each([[422, "receipt_expired"], [400, "invalid_receipt"]] as const)("requires a separate confirmation after %s and never sends MIME", async (status, code) => {
  const receipt = stamp();
  render(<SpamDialog {...props} receipt={receipt} />);
  expect((await screen.findByRole("checkbox") as HTMLInputElement).checked).toBe(true);
  expect(JSON.parse(String(request.mock.calls[0][1].body))).toEqual({messageRef:props.messageRef, nonce:"A".repeat(16)});
  request.mockResolvedValueOnce(Response.json({code}, {status}));
  fireEvent.click(screen.getByRole("button", {name:"Mark as Spam"}));
  const move = await screen.findByRole("button", {name:"Move to Junk only"});
  expect(JSON.parse(String(request.mock.calls[1][1].body))).toEqual({messageRef:props.messageRef,receipt,expected_generation:0,junkFuture:true});
  expect(props.moveOnly).not.toHaveBeenCalled();
  fireEvent.click(move);
  expect(props.moveOnly).toHaveBeenCalledTimes(1);
  expect(request).toHaveBeenCalledTimes(2);
});

it.each([undefined, stamp(undefined,31)])("offers only a move for missing and expired receipts", (receipt) => {
  render(<SpamDialog {...props} receipt={receipt} />);
  fireEvent.click(screen.getByRole("button", {name:"Move to Junk only"}));
  expect(request).not.toHaveBeenCalled();
  expect(props.moveOnly).toHaveBeenCalledTimes(1);
});
it.each([[true,"offers@example.org"],[false,""]] as const)("hides sender preference on shared or unauthenticated mail", async (shared,sender) => {
  render(<SpamDialog {...props} shared={shared} receipt={stamp(sender)} />);
  const submit = screen.getByRole("button", {name:"Mark as Spam"}) as HTMLButtonElement;
  await waitFor(() => expect(submit.disabled).toBe(false));
  expect(screen.queryByRole("checkbox")).toBeNull();
  fireEvent.click(submit);
  await waitFor(() => expect(props.saved).toHaveBeenCalledOnce());
  expect(JSON.parse(String(request.mock.calls[1][1].body)).junkFuture).toBe(false);
});
it("requires a fresh sender choice after Not Spam", async () => {
  request.mockResolvedValueOnce(Response.json({intent_status:"canceled",next_expected_generation:2,reactivation_remaining:5}));
  render(<SpamDialog {...props} receipt={stamp()} />);
  expect((await screen.findByRole("checkbox") as HTMLInputElement).checked).toBe(false);
  fireEvent.click(screen.getByRole("button", {name:"Mark as Spam"}));
  await waitFor(() => expect(props.saved).toHaveBeenCalledOnce());
  expect(JSON.parse(String(request.mock.calls[1][1].body))).toMatchObject({junkFuture:false,expected_generation:2});
});
it("cancels even when self-withdrawal is the only remaining right", async () => {
  const receipt = stamp();
  request.mockResolvedValueOnce(Response.json({intent_status:"active",next_expected_generation:null}));
  render(<SpamDialog {...props} undo shared receipt={receipt} />);
  const cancel = screen.getByRole("button",{name:"Not Spam"}) as HTMLButtonElement;
  await waitFor(() => expect(cancel.disabled).toBe(false));
  fireEvent.click(cancel);
  await waitFor(() => expect(props.saved).toHaveBeenCalledOnce());
  expect(request.mock.calls[1][0]).toBe("/api/mail/spam-reports/cancel");
  expect(JSON.parse(String(request.mock.calls[1][1].body))).toEqual({messageRef:props.messageRef,receipt});
});
it("removes a personal sender without a credential prompt", async () => {
  const id = "1".repeat(32);
  request.mockResolvedValueOnce(Response.json({senders:[{id,sender:"news@example.org"}]})).mockResolvedValueOnce(Response.json({senders:[]}));
  render(<JunkSenders userId="alice" />);
  fireEvent.click(await screen.findByRole("button",{name:"Remove from Junk list"}));
  await screen.findByText("0 of 500 addresses");
  expect(request.mock.calls[1][1].method).toBe("DELETE");
  expect(JSON.parse(String(request.mock.calls[1][1].body))).toEqual({id});
});

it.each(["\r\n", "\n"])("reads only the original arrival header inside a protected MIME wrapper", (nl) => {
  const receipt = stamp();
  const wrap = (original: string, subject: boolean) => [
    ...(subject ? ["Subject: original"] : []),
    'Content-Type: multipart/mixed; boundary="pgpmail-123"; protected-headers="v1"; x-kypost-seal="arrival-v1"', "",
    ...(subject ? ["--pgpmail-123", "Content-Type: text/rfc822-headers", "", "Subject: original", ""] : []),
    "--pgpmail-123", original, "From: sender@example.org", "", "Body", "--pgpmail-123--", ""
  ].join(nl);
  for (const subject of [true, false]) {
    expect(arrivalReceipt(wrap(receipt, subject))).toBe(receipt);
    expect(arrivalReceipt(wrap(["Content-Type: text/plain", "", receipt].join(nl), subject))).toBeUndefined();
  }
});
