import { expect, it } from "vitest";
import cases from "../../../testdata/recipient-addresses.json";
import { firstAddressFromText } from "./addressText";
import { mailAddress, mailDomain, notAnAddressText } from "./mailAddress";

it.each(cases.accepted)("reads %j as %s", (entry, address) => {
  expect(mailAddress(entry)).toBe(address);
  expect(mailAddress(address)).toBe(address);
  expect(mailDomain(entry)).toBe(address.split("@")[1]);
});

it.each([...cases.refused, ...cases.unconvertible])("refuses %j", (entry) => {
  expect(mailAddress(entry)).toBe("");
});

it.each(["bob@outside.test (Bob)", '"bob"@outside.test', "Bob (at work) <bob@outside.test>"])("replies to the address in %j", (from) => {
  expect(firstAddressFromText(from)).toBe("bob@outside.test");
});

it.each([
  ["b\u00f6b@outside.test", "before the @"],
  ["Bob <\u30dc\u30d6@outside.test>", "before the @"],
  ["bob@[192.0.2.1]", "IP address"],
  ["bob@192.0.2.1", "IP address"],
  ["bob@outside.test eve", "write one address"],
  ["b\u00fccher", "write one address"]
])("says what is wrong with %j", (entry, text) => {
  expect(mailAddress(entry)).toBe("");
  expect(notAnAddressText([entry])).toContain(`${entry} can't be sent to: `);
  expect(notAnAddressText([entry])).toContain(text);
});
