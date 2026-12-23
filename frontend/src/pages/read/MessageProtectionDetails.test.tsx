import { afterEach, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { MessageProtectionDetails } from "./MessageProtectionDetails";

afterEach(cleanup);

const text = (headers?: { encryptedRecipients?: string; readableRecipients?: string }) =>
  render(<MessageProtectionDetails protection="sender" headers={headers} />).container.textContent;

it("says how each copy of a sent message went out", () => {
  expect(text({ encryptedRecipients: "a@x.test", readableRecipients: "b@y.test, c@y.test" })).toMatch(/^Partly encrypted.*Encrypted copy for: a@x\.test\. Readable copy for: b@y\.test, c@y\.test\./);
  expect(text({ readableRecipients: "b@y.test" })).toMatch(/^Not end-to-end encrypted/);
  expect(text({ encryptedRecipients: "a@x.test" })).toMatch(/^End-to-end encrypted by sender/);
  expect(text()).toMatch(/^End-to-end encrypted by sender/);
});

it("shows only addresses from the message's own list", () => {
  expect(text({ readableRecipients: "Call this number now, https://evil.test" })).toMatch(/^End-to-end/);
});
