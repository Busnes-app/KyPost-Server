import { expect, it } from "vitest";
import cases from "../../../testdata/recipient-addresses.json";
import { firstAddressFromText } from "./addressText";
import { mailAddress, mailDomain } from "./mailAddress";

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
