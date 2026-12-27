import { describe, expect, it } from "vitest";
import { buildReplyBody, buildForwardBody, buildReplyAllRecipients, ensureSubjectPrefix, escapeHtml, replyFromAddress } from "./compose";
import { plusBase } from "../../lib/addressText";
import type { DecryptedView, InboxEmail } from "./types";

function email(over: Partial<InboxEmail> = {}): InboxEmail {
  return {
    messageId: "1",
    sender: "Alice <alice@example.com>",
    sentTo: "bob@example.com",
    cc: "",
    subject: "Hello",
    body: "hi",
    atUtc: "2026-01-01T00:00:00Z",
    ...over
  } as InboxEmail;
}

describe("quoting", () => {
  // The reason this module exists as its own file: quoting must run the same
  // blocking pipeline the read view does. A regression here fires a tracking
  // pixel the user explicitly declined, from the compose editor.
  const TRACKER = "https://tracker.example/pixel.png";

  it("strips images out of a quoted reply", () => {
    const out = buildReplyBody(email({ body: `<p>hi</p><img src="${TRACKER}">` }));
    expect(out).not.toContain(TRACKER);
    expect(out).toContain("[Image Blocked]");
  });

  it("strips images out of a quoted forward", () => {
    const out = buildForwardBody(email({ body: `<p>hi</p><img src="${TRACKER}">` }));
    expect(out).not.toContain(TRACKER);
    expect(out).toContain("[Image Blocked]");
  });

  it("escapes a plain-text body instead of letting it become markup", () => {
    const out = buildReplyBody(email({ body: "2 < 3 & 4 > 1" }));
    expect(out).toContain("2 &lt; 3 &amp; 4 &gt; 1");
  });

  it("escapes attacker-controlled headers into the quote block", () => {
    const out = buildReplyBody(email({ sender: '<img src=x onerror=alert(1)>', body: "hi" }));
    expect(out).not.toContain("<img src=x");
    expect(out).toContain("&lt;img src=x");
  });
});

describe("buildReplyAllRecipients", () => {
  it("puts the sender in To and everyone else in Cc", () => {
    const { to, cc } = buildReplyAllRecipients(
      email({ sender: "alice@example.com", sentTo: "bob@example.com", cc: "carol@example.com" })
    );
    expect(to).toBe("alice@example.com");
    expect(cc).toBe("bob@example.com, carol@example.com");
  });

  it("drops the sender and duplicates from Cc, case-insensitively", () => {
    const { cc } = buildReplyAllRecipients(
      email({ sender: "alice@example.com", sentTo: "ALICE@example.com, bob@example.com", cc: "Bob@example.com" })
    );
    expect(cc).toBe("bob@example.com");
  });
});

describe("buildReplyAllRecipients and the user's own addresses", () => {
  const own = ["bob@example.com", "quiet.otter.4821@example.com"];
  const all = (fields: Partial<InboxEmail>) => buildReplyAllRecipients(email(fields), own);
  it("leaves them out, tagged or not", () => {
    expect(all({ sentTo: "Quiet.Otter.4821+x@example.com, Bob <BOB@example.com>", cc: "bob+shop@example.com, carol@example.com" }))
      .toEqual({ to: "alice@example.com", cc: "carol@example.com" });
  });
  it("answers everybody else of a message the user wrote", () => {
    expect(all({ sender: "bob@example.com", sentTo: "carol@example.com", cc: "dan@example.com, bob+x@example.com" }))
      .toEqual({ to: "carol@example.com, dan@example.com", cc: "" });
    expect(all({ sender: "bob@example.com", sentTo: "bob@example.com" })).toEqual({ to: "bob@example.com", cc: "" });
  });
});

describe("ensureSubjectPrefix", () => {
  it("adds the prefix once and does not stack it", () => {
    expect(ensureSubjectPrefix("Hello", "Re:")).toBe("Re: Hello");
    expect(ensureSubjectPrefix("Re: Hello", "Re:")).toBe("Re: Hello");
    expect(ensureSubjectPrefix("re: Hello", "Re:")).toBe("re: Hello");
  });
});

describe("escapeHtml", () => {
  it("escapes every character that could break out of an attribute or element", () => {
    expect(escapeHtml(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
  });
});

// Quoting a client-protected account's mail. The server sends the envelope for
// these — an armored blob or nothing — and an envelope's bodyMode says nothing
// about the plaintext inside. Reply/forward read email.bodyMode unconditionally
// and never looked at the decrypted view, so quoting an encrypted message quoted
// the ciphertext, and an HTML one was paired with the envelope's "plain".
describe("quoting a locally decrypted message", () => {
  function decryptedView(over: Partial<DecryptedView> = {}): DecryptedView {
    // bodyFromVerifiedPart defaults true here: every case in this describe is a
    // message this browser actually opened, which is what makes displayBody
    // prefer the local body over the envelope.
    return {
      body: "",
      signed: false,
      verified: false,
      signerFingerprint: "",
      error: "",
      bodyFromVerifiedPart: true,
    signerConflict: false,
      ...over
    };
  }

  it("quotes the decrypted body rather than the envelope", () => {
    const encrypted = email({ body: "-----BEGIN PGP MESSAGE-----\nwcBMA...\n-----END PGP MESSAGE-----", bodyMode: "plain" });
    const out = buildReplyBody(encrypted, decryptedView({ body: "the real plaintext", bodyMode: "plain" }));
    expect(out).toContain("the real plaintext");
    expect(out).not.toContain("BEGIN PGP MESSAGE");
  });

  it("uses the decrypted body's own render mode, not the envelope's", () => {
    // The envelope says "plain"; the decrypted part's Content-Type says html.
    // Taking the envelope's answer renders the markup as escaped source.
    const encrypted = email({ body: "-----BEGIN PGP MESSAGE-----", bodyMode: "plain" });
    const out = buildReplyBody(encrypted, decryptedView({ body: "<p>rich text</p>", bodyMode: "html" }));
    expect(out).toContain("<p>rich text</p>");
    expect(out).not.toContain("&lt;p&gt;");
  });

  it("still blocks remote content in a decrypted quote", () => {
    const out = buildForwardBody(
      email({ body: "-----BEGIN PGP MESSAGE-----" }),
      decryptedView({ body: `<p>hi</p><img src="https://tracker.example/pixel.png">`, bodyMode: "html" })
    );
    expect(out).not.toContain("tracker.example");
    expect(out).toContain("[Image Blocked]");
  });

  it("falls back to the server body when there is no decrypted view", () => {
    const out = buildReplyBody(email({ body: "plain server body" }), undefined);
    expect(out).toContain("plain server body");
  });

  it("ignores a decrypted view that only carries an error", () => {
    const out = buildReplyBody(email({ body: "server body" }), decryptedView({ error: "could not decrypt" }));
    expect(out).toContain("server body");
  });
});

describe("buildForwardBody and the user's own addresses", () => {
  const hide = ["bob@example.com", "quiet.otter.4821@example.com"];
  const header = (fields: Partial<InboxEmail>, own?: string[]) => buildForwardBody(email({ body: "x", ...fields }), undefined, own);
  it("leaves them out of To, tagged or not, and drops the line when nobody is left", () => {
    const out = header({ sentTo: "Bob <BOB@example.com>, bob+x@example.com, Ann <ann@example.net>" }, hide);
    expect(out).toContain("<strong>To:</strong> ann@example.net</p>");
    expect(out.toLowerCase()).not.toContain("bob");
    expect(header({ sentTo: "quiet.otter.4821@example.com" }, hide)).not.toContain("To:</strong>");
  });
  it("leaves out an address the receipt names with a tag, whatever tag the header has", () => {
    const out = header({ sentTo: "red.fox.1177@example.com, red.fox.1177+b@example.com, ann@example.net" }, ["red.fox.1177+shop@example.com"]);
    expect(out).toContain("<strong>To:</strong> ann@example.net</p>");
    expect(out).not.toContain("red.fox");
  });
  it("leaves out From when the user wrote the message", () => {
    expect(header({ sender: "Bob <bob@example.com>" }, hide)).not.toContain("From:</strong>");
  });
  it("shows no name of anybody, which may hold one of them", () => {
    const out = header({ sender: '"Bob bob@example.com" <ann@example.net>', sentTo: '"for bob@example.com" <l@example.net>, carl@example.net (bob@example.com)' }, hide);
    expect(out).toContain("<strong>From:</strong> ann@example.net</p>");
    expect(out).toContain("<strong>To:</strong> l@example.net, carl@example.net</p>");
    expect(out).not.toContain("bob");
  });
  it("drops what is no plain address, and the line with it", () => {
    const out = header({ sender: "Bob bob@example.com ann@example.net", sentTo: "to bob@example.com, ann@example.net" }, []);
    expect(out).not.toContain("From:</strong>");
    expect(out).toContain("<strong>To:</strong> ann@example.net</p>");
    expect(out).not.toContain("bob");
  });
  it("keeps everybody else, and all of it where nothing is masked", () => {
    expect(header({ sender: "Ann <ann@example.net>", sentTo: "List <l@example.net>" }, hide)).toContain("<strong>To:</strong> l@example.net</p>");
    expect(header({ sentTo: "List <l@example.net>" })).toContain("<strong>To:</strong> List &lt;l@example.net&gt;</p>");
    const plain = header({ sender: "Bob <bob@example.com>", sentTo: "bob@example.com" });
    expect(plain).toContain("From:</strong> Bob &lt;bob@example.com&gt;");
    expect(plain).toContain("To:</strong> bob@example.com");
  });
});

describe("buildReplyBody and the user's own addresses", () => {
  const line = (sender: string, hide?: string[]) => buildReplyBody(email({ body: "x", sender }), undefined, hide).split("<blockquote")[0];
  it("never names one of them, tagged or not", () => {
    for (const sender of ["Bob <BOB@example.com>", "bob+x@example.com"]) {
      expect(line(sender, ["bob@example.com"])).toMatch(/<p>On [^,<]*(, [^,<]*)*:<\/p>$/);
      expect(line(sender, ["bob@example.com"]).toLowerCase()).not.toMatch(/bob|wrote/);
    }
  });
  it("names anybody else by the bare address, and as it is where nothing is masked", () => {
    expect(line("Ann <ann@example.net>", ["bob@example.com"])).toContain(", ann@example.net wrote:</p>");
    expect(line("Bob <bob@example.com>")).toContain(", Bob &lt;bob@example.com&gt; wrote:</p>");
  });
});

describe("replyFromAddress", () => {
  const own = ["bob@example.com", "quiet.otter.4821@example.com"];
  it("answers from the own address the message went to, tag included", () => {
    expect(replyFromAddress(email({ sentTo: "Quiet <Quiet.Otter.4821@example.com>" }), own)).toBe("quiet.otter.4821@example.com");
    expect(replyFromAddress(email({ sentTo: "carol@example.com", cc: "bob+shop@example.com" }), own)).toBe("bob+shop@example.com");
    expect(replyFromAddress(email({ sentTo: "eve+bob@example.com" }), own)).toBe("");
    expect(replyFromAddress(email({ sentTo: "" }), own)).toBe("");
  });
  it("answers a message the user wrote from the address that wrote it", () => {
    expect(replyFromAddress(email({ sender: "Quiet.Otter.4821@example.com", sentTo: "bob@example.com" }), own, undefined, [], true)).toBe("quiet.otter.4821@example.com");
  });
  it("trusts an own sender only in Sent, or when To names it too", () => {
    const forged = { sender: "Bob <bob@example.com>" };
    expect(replyFromAddress(email({ ...forged, sentTo: "list@example.org" }), own, undefined, [own[1]])).toBeNull();
    expect(replyFromAddress(email({ ...forged, sentTo: "list@example.org" }), own)).toBeNull();
    expect(replyFromAddress(email({ ...forged, sentTo: own[1] }), own, undefined, [own[1]])).toBeNull();
    expect(replyFromAddress(email({ ...forged, sentTo: "Bob@example.com" }), own, undefined, [own[1]])).toBe("bob@example.com");
  });
  it("asks instead of keeping the default when the user has masked addresses", () => {
    expect(replyFromAddress(email({ sentTo: "list@example.org" }), own, undefined, [own[1]])).toBeNull();
    expect(replyFromAddress(email({ sentTo: "bob@example.com" }), own, undefined, [own[1]])).toBe("bob@example.com");
  });
  it("finds the base of a plus address", () => {
    expect(plusBase("a+b+c@x.test")).toBe("a@x.test");
    expect(plusBase("a@x+y.test")).toBe("a@x+y.test");
  });
});

describe("replyFromAddress with the delivery receipt", () => {
  const own = ["bob@example.com", "quiet.otter.4821@example.com"];
  it("answers as a masked address delivered by Bcc, never the primary", () => {
    expect(replyFromAddress(email({ sentTo: "list@example.org", cc: "" }), own, ["quiet.otter.4821@example.com"])).toBe("quiet.otter.4821@example.com");
    expect(replyFromAddress(email({ sentTo: "bob@example.com" }), own, ["quiet.otter.4821@example.com"])).toBe("quiet.otter.4821@example.com");
  });
  it("keeps a tag the headers show for a delivered address", () => {
    expect(replyFromAddress(email({ sentTo: "Bob+Shop@example.com" }), own, ["bob@example.com"])).toBe("bob+shop@example.com");
  });
  it("leaves From to the user when no delivered address is theirs", () => {
    expect(replyFromAddress(email({ sentTo: "bob@example.com" }), own, ["gone.fox.1234@example.com"])).toBeNull();
  });
});
