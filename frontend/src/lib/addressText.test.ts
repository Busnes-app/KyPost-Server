import { describe, expect, it } from "vitest";
import { firstAddressFromText, listAddressesFromText, splitRecipients } from "./addressText";

// A display name is attacker-controlled and is NOT authenticated by DKIM, SPF,
// or DMARC — a message can be perfectly aligned and still carry a display name
// containing someone else's address. Reply/Reply All/Forward feed from these
// functions and carry the quoted original, so picking the wrong address out of
// a From header sends a thread to a party who never sent it.
//
// These six vectors are shared verbatim with the Android and Linux clients so
// all three agree on the rule: the real address is the LAST angle-addr, never
// the first email-shaped run of characters.
describe("firstAddressFromText", () => {
  it("reads an ordinary display name plus address", () => {
    expect(firstAddressFromText("Bob <bob@corp.com>")).toBe("bob@corp.com");
  });

  // The confidentiality bug. Scanning for the first email-shaped substring
  // found the address inside the *display name*, so a reply — quoted original
  // attached — went to the attacker while the header still showed Bob.
  it("ignores an address planted in the display name", () => {
    expect(firstAddressFromText('"evil@attacker.tld" <bob@corp.com>')).toBe("bob@corp.com");
  });

  // The mirror case: the real sender is the attacker, and the display name is
  // dressed up to look like Bob. The reply must go where the mail came from.
  it("uses the real address when the display name mimics an angle-addr", () => {
    expect(firstAddressFromText('"Bob <bob@corp.com>" <evil@attacker.tld>')).toBe("evil@attacker.tld");
  });

  it("passes through a bare address", () => {
    expect(firstAddressFromText("bob@corp.com")).toBe("bob@corp.com");
  });

  it("handles a comma inside a quoted display name", () => {
    expect(firstAddressFromText('"a, b" <bob@corp.com>')).toBe("bob@corp.com");
  });

  it("returns empty for a value with no address at all", () => {
    expect(firstAddressFromText("Unknown sender")).toBe("");
  });

  it("returns empty for empty input", () => {
    expect(firstAddressFromText("")).toBe("");
  });
});

// The server lists the senders of such a message in no fixed order (TestOverviewFromEmailSenderBindingAddress)
// and binds none of them, so no place in the list means more than another.
describe("a From with two senders", () => {
  it("shows one of the two, never one from a name", () => {
    expect(firstAddressFromText("Ann <ann@x.test>, Bob <bob@x.test>")).toBe("bob@x.test");
    expect(firstAddressFromText("Bob <bob@x.test>, Ann <ann@x.test>")).toBe("ann@x.test");
    expect(firstAddressFromText('bob@x.test, "S, evil@planted.test" <ann@x.test>')).toBe("ann@x.test");
    expect(firstAddressFromText('"S, evil@planted.test" <ann@x.test>, bob@x.test')).toBe("ann@x.test");
  });
});

describe("listAddressesFromText", () => {
  it("splits a recipient list on commas", () => {
    expect(listAddressesFromText("Bob <bob@corp.com>, carol@corp.com")).toEqual(["bob@corp.com", "carol@corp.com"]);
  });

  // Reply All previously leaked the display-name address into the recipient
  // list, silently adding the attacker to every reply.
  it("never picks up an address hidden in a display name", () => {
    expect(listAddressesFromText('"evil@attacker.tld" <bob@corp.com>')).toEqual(["bob@corp.com"]);
  });

  it("splits outside quoted names only, and everywhere when a quote never closes", () => {
    expect(splitRecipients(String.raw`"Smith, \"Bob, B\"" <b@y.test>, , c@y.test`)).toEqual([String.raw`"Smith, \"Bob, B\"" <b@y.test>`, "c@y.test"]);
    expect(splitRecipients('"Bob <b@y.test>, c@y.test')).toEqual(['"Bob <b@y.test>', "c@y.test"]);
  });

  it("does not split on a comma inside a quoted display name", () => {
    expect(listAddressesFromText('"Smith, Bob" <bob@corp.com>, carol@corp.com')).toEqual([
      "bob@corp.com",
      "carol@corp.com"
    ]);
  });

  it("de-duplicates case-insensitively", () => {
    expect(listAddressesFromText("bob@corp.com, BOB@CORP.COM")).toEqual(["bob@corp.com"]);
  });

  it("drops entries with no address", () => {
    expect(listAddressesFromText("Unknown sender, bob@corp.com")).toEqual(["bob@corp.com"]);
  });

  it("returns nothing for empty input", () => {
    expect(listAddressesFromText("")).toEqual([]);
  });
});

// Names a sender wrote to look like more entries. The first four are what the server makes of
// them (TestANameNeverHoldsAnAddressOfItsOwn); the last two are how it wrote them before, as
// in a cached list.
describe("a name with commas, quotes and backslashes", () => {
  const planted = [
    String.raw`"x, evil@planted.test, \\" <real@x.test>`,
    String.raw`"x, evil@planted.test, \\\"" <real@x.test>`,
    String.raw`"x\", evil@planted.test, \"y" <real@x.test>`,
    String.raw`"x\\\", <evil@planted.test>, \\\\" <real@x.test>`,
    String.raw`"x, evil@planted.test, \" <real@x.test>`,
    String.raw`"x\\", evil@planted.test, \" <real@x.test>`
  ];

  it.each(planted)("is never the sender: %s", (sender) => {
    expect(firstAddressFromText(sender)).toBe("real@x.test");
  });

  it.each(planted.slice(0, 5))("adds nobody to a list: %s", (entry) => {
    expect(listAddressesFromText(`carol@x.test, ${entry}`)).toEqual(["carol@x.test", "real@x.test"]);
  });

  it("splits a list after such a name and after a lone quote", () => {
    expect(listAddressesFromText(`${planted[0]}, "Smith, Bob" <bob@x.test>`)).toEqual(["real@x.test", "bob@x.test"]);
    expect(listAddressesFromText('5" pipe <a@x.test>, "S, evil@planted.test, B" <b@x.test>, 6" pipe <c@x.test>')).toEqual(["a@x.test", "b@x.test", "c@x.test"]);
  });
});
