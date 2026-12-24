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

it.each([
  ["<b@y.test>", "b@y.test"],
  ["Bob <b@y.test>", "b@y.test"],
  ["<b@y.test>, Bob <c@y.test>, d@y.test", "b@y.test, c@y.test, d@y.test"],
  ['"Smith, Bob" <b@y.test>, c@y.test', "b@y.test, c@y.test"],
  // A name with a comma and no quotes, as older copies have it: the claim goes, the address stays.
  ["Smith, Bob <b@y.test>", "b@y.test, and others who can't be shown"]
])("takes the claim back and names the address in %s", (list, want) => {
  expect(text({ readableRecipients: list })).toMatch(/^Not end-to-end encrypted/);
  expect(text({ readableRecipients: list })).toContain(`Readable copy for: ${want}. `);
  expect(text({ encryptedRecipients: "a@x.test", readableRecipients: list })).toMatch(/^Partly encrypted/);
  // In the other list the same entries change nothing about the label.
  expect(text({ encryptedRecipients: list, readableRecipients: "r@y.test" })).toMatch(/^Partly encrypted/);
  expect(text({ encryptedRecipients: list })).toMatch(/^End-to-end encrypted by sender/);
});

it.each(["Call this number now, https://evil.test", "<>", ",", "a b@y.test", "x\u202e@y.test"])("takes the claim back without showing %j", (list) => {
  const alone = text({ readableRecipients: list });
  expect(alone).toMatch(/^Not end-to-end encrypted.*Some people got a readable copy; this message doesn't say clearly who\./);
  const both = text({ encryptedRecipients: list, readableRecipients: list });
  expect(both).toMatch(/^Partly encrypted.*Some people got an encrypted copy/);
  expect(`${alone}${both}`).not.toMatch(/number|evil|y\.test|<|\u202e/);
});

it("keeps the claim where the message names no readable copy", () => {
  expect(text({ encryptedRecipients: "a@x.test, b@y.test", readableRecipients: " " })).toMatch(/^End-to-end encrypted by sender/);
});
