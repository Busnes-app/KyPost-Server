import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import type { AuthState } from "../auth";

// A login 401 body is always one of "invalid credentials", "captcha
// verification failed", "security check expired, please try again", or the
// pow wrong-address message. Before this fix, LoginPage discarded the body
// and rendered the same "Login failed. Check username and password." for
// every one of them — so a user whose challenge timed out, or whose phone
// hopped from wifi to cellular mid-solve, was told their *password* was
// wrong, on exactly the two paths where the server had just refunded their
// lockout strike because it was not a credential problem.
//
// These tests exercise the real requestJSON/HttpError (see api/client.ts)
// against a stubbed fetch, rather than mocking the api/client module,
// because the fix depends on HttpError's real .message shape
// (`request failed: ${status} - ${detail}`), which a mock would paper over.

import { LoginPage } from "./LoginPage";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const auth: AuthState = { authenticated: false };

function renderLoginPage(path = "/login") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <LoginPage auth={auth} onAuthChanged={() => {}} />
    </MemoryRouter>
  );
}

function jsonResponse(status: number, body: unknown): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    json: async () => body,
    text: async () => JSON.stringify(body)
  } as unknown as Response;
}

// The real login handler answers with http.Error, which is plain text, not
// JSON — matching that here is what makes this a faithful test of the
// prefix-stripping in loginServerMessage rather than an easier JSON path
// the server never actually takes.
function plainTextResponse(status: number, text: string): Response {
  return {
    ok: false,
    status,
    headers: { get: () => "text/plain; charset=utf-8" },
    text: async () => text
  } as unknown as Response;
}

// What login-params answers for any username: a salt and a work factor.
const LOGIN_PARAMS = { salt: "c2FsdHNhbHRzYWx0c2FsdA==", iterations: 100_000 };

function stubFetch(loginResponse: Response, others: Record<string, Response> = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/auth/sso-config?browser=1") return Promise.resolve(jsonResponse(200, { enabled: false }));
      if (url === "/api/auth/password") {
        return Promise.resolve(jsonResponse(200, { pgpRevision: 0, protection: "", wrappedPrivateKey: "", mustChangePassword: true }));
      }
      if (url.startsWith("/api/auth/captcha-config")) {
        // No provider configured: the form must not wait on this to submit.
        return Promise.resolve(jsonResponse(404, { error: "not found" }));
      }
      if (url.startsWith("/api/auth/login-params")) {
        return Promise.resolve(jsonResponse(200, LOGIN_PARAMS));
      }
      if (url.startsWith("/api/auth/login")) {
        return Promise.resolve(loginResponse);
      }
      if (others[url]) return Promise.resolve(others[url]);
      return Promise.resolve(jsonResponse(200, {}));
    })
  );
}

async function submit(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText("Username"), "alice");
  await user.type(screen.getByLabelText("Password"), "whatever");
  await user.click(screen.getByRole("button", { name: "Sign in" }));
}

// An administrator resets the account while somebody signs in: no code or approval can finish
// that sign-in any more, so the form starts over instead of asking for another code.
describe("a sign-in that a reset has ended", () => {
  const ended = () => plainTextResponse(403, "Access denied: your account's sign-in changed. Sign in again.\n");
  const challenge = (methods: string[]) =>
    jsonResponse(200, { mfaRequired: true, challengeId: "c1", methods, finishSecret: "s", matchDigits: "42" });
  const startsOver = async () => {
    await waitFor(
      () => expect(screen.getByRole("status").textContent).toBe("Your account changed while you were signing in. Sign in again."),
      { timeout: 4000 } // a loaded CI runner needs more than the default second
    );
    expect(screen.getByLabelText("Password")).toBeTruthy();
  };

  it("after the password", async () => {
    stubFetch(ended());
    const user = userEvent.setup();
    renderLoginPage();
    await submit(user);
    await startsOver();
  });

  it("at the code", async () => {
    stubFetch(challenge(["totp"]), { "/api/auth/mfa/totp": ended() });
    const user = userEvent.setup();
    renderLoginPage();
    await submit(user);
    // By its label: until the answer is here, "Username" is still on screen and is a textbox too.
    await user.type(await screen.findByLabelText("Authentication code"), "123456");
    await user.keyboard("{Enter}");
    await startsOver();
  });

  it("at the approval", async () => {
    stubFetch(challenge(["push"]), {
      "/api/auth/mfa/push/poll": jsonResponse(200, { status: "approved" }),
      "/api/auth/mfa/push/finish": ended()
    });
    const user = userEvent.setup();
    renderLoginPage();
    await submit(user);
    await screen.findByText(/Tap this number/);
    await waitFor(() => expect(screen.queryByText(/Tap this number/)).toBeNull(), { timeout: 4000 });
    await startsOver();
  });
});

// The server answers 503 while it can't read an account. That says nothing about the code or the
// approval, so the page neither calls the code wrong nor stops asking for the approval.
describe("a fault at the second factor", () => {
  const challenge = (methods: string[]) =>
    jsonResponse(200, { mfaRequired: true, challengeId: "c1", methods, finishSecret: "s", matchDigits: "42" });
  const fault = () => jsonResponse(503, { code: "unavailable", error: "temporarily unavailable" });
  // Each path gives its answers in turn, and its last one from then on.
  const flaky = (methods: string[], paths: Record<string, Response[]>) => {
    stubFetch(challenge(methods));
    const rest = globalThis.fetch;
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (!(url in paths)) return rest(input, init);
      calls.push(url);
      const left = paths[url];
      return Promise.resolve(left.length > 1 ? left.shift()! : left[0]);
    }));
    return calls;
  };
  const poll = "/api/auth/mfa/push/poll";
  const finish = "/api/auth/mfa/push/finish";
  const signIn = async (onAuthChanged: () => Promise<void> | void) => {
    render(
      <MemoryRouter initialEntries={["/login"]}>
        <LoginPage auth={auth} onAuthChanged={onAuthChanged} />
      </MemoryRouter>
    );
    await submit(userEvent.setup());
  };

  it("asks again after a fault at the approval's last step", async () => {
    const approved = jsonResponse(200, { status: "approved" });
    const calls = flaky(["push"], { [poll]: [fault(), approved], [finish]: [fault(), jsonResponse(200, { ok: true })] });
    let read = 0;
    await signIn(() => (read++ === 0 ? Promise.reject(new Error("offline")) : undefined));
    await screen.findByText(/Tap this number/);
    await waitFor(() => expect(read).toBe(2), { timeout: 9000 });
    // The approval is redeemed once; only the page's own reading of the account is repeated.
    expect(calls).toEqual([poll, poll, finish, poll, finish]);
    await waitFor(() => expect(screen.queryByText(/Tap this number/)).toBeNull());
  }, 12_000);

  it("ends when the approval is refused for good", async () => {
    flaky(["push"], { [poll]: [jsonResponse(200, { status: "approved" })], [finish]: [plainTextResponse(401, "invalid or expired challenge\n")] });
    await signIn(() => {});
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("This sign-in could not be finished. Sign in again."), { timeout: 4000 });
    expect(screen.getByLabelText("Password")).toBeTruthy();
  });

  it("does not call the code wrong", async () => {
    flaky(["totp"], { "/api/auth/mfa/totp": [fault(), plainTextResponse(401, "invalid code\n")] });
    await signIn(() => {});
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Authentication code"), "123456");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Your code could not be checked just now. Try again shortly."));
    await user.keyboard("{Enter}");
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Invalid authentication code."));
  });
});

describe("login failure surfaces the server's own message", () => {
  it("shows the pow expiry message instead of the generic credentials message", async () => {
    stubFetch(plainTextResponse(401, "security check expired, please try again"));
    const user = userEvent.setup();
    renderLoginPage();

    await submit(user);

    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toBe("security check expired, please try again")
    );
    expect(screen.queryByText("Login failed. Check username and password.")).toBeNull();
  });

  it("shows the pow wrong-address message instead of the generic credentials message", async () => {
    stubFetch(
      plainTextResponse(401, "your network address changed during the security check, please try again")
    );
    const user = userEvent.setup();
    renderLoginPage();

    await submit(user);

    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toBe(
        "your network address changed during the security check, please try again"
      )
    );
  });

  it("still falls back to the generic message when the server sends no body", async () => {
    // A gateway/CDN 401 with no usable text, or a non-auth 401 shape — the
    // fallback this fix must not remove.
    stubFetch({
      ok: false,
      status: 401,
      headers: { get: () => "text/html" },
      text: async () => "<html><body>blocked</body></html>"
    } as unknown as Response);
    const user = userEvent.setup();
    renderLoginPage();

    await submit(user);

    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toBe("Login failed. Check username and password.")
    );
  });

  it("still shows the rate-limit message for a 429, not the server body", async () => {
    stubFetch(jsonResponse(429, { error: "too many failed attempts, try again later", retryAfterSeconds: 60 }));
    const user = userEvent.setup();
    renderLoginPage();

    await submit(user);

    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toBe(
        "Too many failed attempts. Please wait a few minutes before trying again."
      )
    );
  });
});

it("shows the password form directly to a session that must change its password", () => {
  render(
    <MemoryRouter initialEntries={["/password"]}>
      <LoginPage
        auth={{ authenticated: true, userId: "u1", username: "gwen", mustChangePassword: true }}
        onAuthChanged={async () => {}}
        mode="password"
      />
    </MemoryRouter>
  );

  // No reauth prompt: a user being forced to fix their credential cannot be
  // asked to re-authenticate with the credential they are being made to change.
  expect(screen.getByLabelText("New password")).toBeTruthy();
  expect(screen.queryByText(/confirm it.s you/i)).toBeNull();
});

it("shows only one status region when a login that requires a password change is followed by an invalid new password", async () => {
  // LoginPage's own `status` and ChangePasswordForm's local `status` are two
  // independent pieces of state. Before this test's fix, a stale LoginPage
  // status ("Password change required before using the app.", set by
  // finishSignIn) stayed on screen underneath the form's own validation
  // status, producing two simultaneous role="status" regions.
  stubFetch(jsonResponse(200, { ok: true, mustChangePassword: true }));
  function FirstSignIn() {
    const [session, setSession] = useState(auth);
    return <LoginPage auth={session} onAuthChanged={() => {
      setSession({ authenticated: true, username: "alice", mustChangePassword: true });
    }} />;
  }
  const user = userEvent.setup();
  render(<MemoryRouter initialEntries={["/login"]}><FirstSignIn /></MemoryRouter>);

  await submit(user);

  await user.type(await screen.findByLabelText("New password"), "short");
  await user.click(screen.getByRole("button", { name: /update password/i }));

  const statusRegions = await screen.findAllByRole("status");
  expect(statusRegions).toHaveLength(1);
  expect(statusRegions[0].textContent).toContain("at least 14 characters");
  expect(screen.queryByText(/password change required/i)).toBeNull();
});

// The challenge id rides the push notification, so every hop of the relay path
// reads it; the server therefore redeems an approval on the finishSecret it
// hands this browser instead (see mfa.Challenge.FinishSecret). If this page
// ever stops echoing that secret, push sign-in fails at the last step with the
// phone already tapped — so pin the request body, not just the happy path.
it("redeems an approved push challenge with the login response's finishSecret", async () => {
  const finishBodies: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/auth/sso-config?browser=1") return Promise.resolve(jsonResponse(200, { enabled: false }));
      if (url.startsWith("/api/auth/captcha-config")) {
        return Promise.resolve(jsonResponse(404, { error: "not found" }));
      }
      if (url.startsWith("/api/auth/login-params")) {
        return Promise.resolve(jsonResponse(200, LOGIN_PARAMS));
      }
      if (url.startsWith("/api/auth/login")) {
        return Promise.resolve(
          jsonResponse(200, {
            mfaRequired: true,
            challengeId: "chal-1",
            methods: ["push", "totp"],
            matchDigits: "42",
            finishSecret: "the-browsers-own-secret"
          })
        );
      }
      if (url.startsWith("/api/auth/mfa/push/poll")) {
        return Promise.resolve(jsonResponse(200, { status: "approved" }));
      }
      if (url.startsWith("/api/auth/mfa/push/finish")) {
        finishBodies.push(String(init?.body ?? ""));
        return Promise.resolve(jsonResponse(200, { ok: true }));
      }
      return Promise.resolve(jsonResponse(200, {}));
    })
  );
  const user = userEvent.setup();
  renderLoginPage();

  await submit(user);

  await waitFor(() => expect(finishBodies).toHaveLength(1), { timeout: 5000 });
  expect(JSON.parse(finishBodies[0])).toEqual({
    challengeId: "chal-1",
    finishSecret: "the-browsers-own-secret"
  });
});

it("signs in with the derived secret only, never the typed password", async () => {
  const loginBodies: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/auth/sso-config?browser=1") return Promise.resolve(jsonResponse(200, { enabled: false }));
      if (url.startsWith("/api/auth/login-params")) {
        return Promise.resolve(jsonResponse(200, LOGIN_PARAMS));
      }
      if (url.startsWith("/api/auth/login")) {
        loginBodies.push(String(init?.body ?? ""));
        return Promise.resolve(plainTextResponse(401, "invalid credentials"));
      }
      return Promise.resolve(jsonResponse(404, { error: "not found" }));
    })
  );
  const user = userEvent.setup();
  renderLoginPage();

  await submit(user);

  await waitFor(() => expect(loginBodies).toHaveLength(1));
  const body = JSON.parse(loginBodies[0]) as Record<string, unknown>;
  expect(Object.keys(body).sort()).toEqual(["authSecret", "username"]);
  expect(body.authSecret).toMatch(/^[0-9a-f]{64}$/);
  expect(loginBodies[0]).not.toContain("whatever");
});

// A hosted sign-in carries the browser's key request in a POST (lib/hostedKeyring.test.ts covers
// the request itself); here only that the page hands it the issuer and the return path.
const startHostedSignIn = vi.hoisted(() => vi.fn());
const wipeForSignOut = vi.hoisted(() => vi.fn());
vi.mock("../lib/hostedKeyring", async (original) => ({ ...(await original<object>()), startHostedSignIn, wipeForSignOut }));

describe("browser SSO sign-in", () => {
  beforeEach(() => { startHostedSignIn.mockReset().mockResolvedValue(undefined); wipeForSignOut.mockReset().mockResolvedValue(undefined); });
  function setupSSO({ hosted = false, domainRouting = true, method = "sso", manualSSO = false } = {}) {
    const replace = vi.fn();
    vi.stubGlobal("location", { ...window.location, replace });
    const fetchStub = vi.fn(async (url: string, _init?: RequestInit) => {
      if (url === "/api/auth/sso-config?browser=1") return jsonResponse(200, { enabled: true, hosted, domainRouting, issuerUrl: "https://identity.example.test" });
      if (url === "/api/auth/login-route") return jsonResponse(200, { method, manualSSO });
      if (url === "/api/auth/oidc/login") return jsonResponse(200, { authorizeUrl: "https://identity.example.test/authorize" });
      if (url.startsWith("/api/auth/login-params")) return jsonResponse(200, LOGIN_PARAMS);
      if (url === "/api/auth/login") return plainTextResponse(401, "invalid credentials");
      return jsonResponse(404, { error: "not found" });
    });
    vi.stubGlobal("fetch", fetchStub);
    return { replace, fetchStub };
  }

  async function enterEmail() {
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Email address"), "alice@example.test");
    expect(screen.queryByLabelText("Password")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Continue" }));
    return user;
  }

  it("hands off a hosted sign-in before rendering any prompt", async () => {
    const { replace, fetchStub } = setupSSO({ hosted: true });
    renderLoginPage("/login?returnTo=%2Fread%3Ffolder%3DArchive%23m1");
    expect(screen.queryByRole("textbox")).toBeNull();
    await waitFor(() => expect(startHostedSignIn).toHaveBeenCalledOnce());
    expect(startHostedSignIn).toHaveBeenCalledWith("/read?folder=Archive#m1", "https://identity.example.test");
    expect(replace).not.toHaveBeenCalled(); // never a GET start, which cannot carry keyring_pk
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
    expect(fetchStub.mock.calls.map(([path]) => path)).toEqual(["/api/auth/sso-config?browser=1"]);
  });

  it.each([
    ["ssoError=1", "Try again"],
    ["signedOut=1", "Continue to sign in"]
  ])("stays put on %s until explicitly asked to start", async (query, label) => {
    const { replace, fetchStub } = setupSSO({ hosted: true });
    renderLoginPage(`/login?${query}&returnTo=%2Fscheduled`);
    const action = await screen.findByRole("button", { name: label });
    expect(replace).not.toHaveBeenCalled();
    expect(screen.queryByLabelText("Password")).toBeNull();
    await userEvent.click(action);
    await waitFor(() => expect(startHostedSignIn).toHaveBeenCalledWith("/scheduled", "https://identity.example.test"));
    expect(fetchStub.mock.calls.some(([path]) => path === "/api/auth/oidc/login")).toBe(false);
  });

  it.each([true, false])("says that the account has no mailbox and offers to sign out (hosted %s)", async (hosted) => {
    const { replace, fetchStub } = setupSSO({ hosted });
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, replace, assign });
    renderLoginPage("/login?ssoError=no_mailbox&returnTo=%2Fread");
    expect((await screen.findByRole("alert")).textContent).toBe("This account has no mailbox yet");
    expect(screen.getByText(/Your administrator can add one/)).toBeTruthy();
    expect(screen.queryByText("Single sign-on did not complete")).toBeNull();
    // Another try would only come back here. A self-hosted server also has passwords to go back to.
    expect(screen.getAllByRole("button").map((b) => b.textContent)).toEqual(hosted ? ["Sign out"] : ["Sign out", "Back to sign-in"]);
    await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("https://identity.example.test/oauth/logout"));
    expect(wipeForSignOut).toHaveBeenCalledOnce();
    // Nothing starts a sign-in by itself: that would come straight back here.
    expect(startHostedSignIn).not.toHaveBeenCalled();
    expect(replace).not.toHaveBeenCalled();
    expect(fetchStub.mock.calls.map(([path]) => path)).toEqual(["/api/auth/sso-config?browser=1"]);
  });

  // Runs the waiting page on a fake clock. answers are what the server says, one per question; the
  // last one stays. A number is a failed question with that status, "silence" one nobody answers.
  async function openWait(answers: (string | number)[]) {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { replace, fetchStub } = setupSSO({ hosted: true });
    const others = fetchStub.getMockImplementation()!;
    let asked = 0;
    let dropped = 0;
    fetchStub.mockImplementation(async (url, init) => {
      if (url !== "/api/auth/oidc/wait") return others(url, init);
      const answer = answers[Math.min(asked++, answers.length - 1)];
      if (answer === "silence") {
        return new Promise((_, reject) => init?.signal?.addEventListener("abort", () => { dropped++; reject(new DOMException("left", "AbortError")); }));
      }
      return typeof answer === "number" ? plainTextResponse(answer, "try later") : jsonResponse(200, { state: answer });
    });
    const page = renderLoginPage("/login?ssoError=mailbox_pending&returnTo=%2Fscheduled");
    expect(await screen.findByText("Your mailbox is being set up")).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
    expect(replace).not.toHaveBeenCalled();
    return { page, asked: () => asked, dropped: () => dropped, pass: (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms)) };
  }

  it("waits for a new mailbox and signs in once when the server says so", async () => {
    const { asked, pass } = await openWait(["waiting", 503, 502, "changed"]);
    await pass(16_000);
    expect(asked()).toBe(3); // a failed question is asked again
    expect(startHostedSignIn).not.toHaveBeenCalled();
    await pass(20_000);
    expect(startHostedSignIn).toHaveBeenCalledOnce();
    expect(startHostedSignIn).toHaveBeenCalledWith("/scheduled", "https://identity.example.test");
    expect(asked()).toBe(4);
    expect(screen.getByRole("status").textContent).toBe("Your mailbox is being set up"); // until the page is gone
  });

  it.each([
    ["the server gives up", "over", 6_000],
    ["the server doesn't know the question", 404, 6_000],
    ["nobody answers for three minutes", "silence", 190_000],
    ["three minutes are over", "waiting", 190_000]
  ])("offers another try and says whom to ask when %s", async (_name, answer, ms) => {
    const { asked, dropped, pass } = await openWait([answer]);
    if (ms > 170_000) {
      await pass(170_000);
      expect(screen.getByRole("status").textContent).toBe("Your mailbox is being set up");
      await pass(ms - 170_000);
    } else {
      await pass(ms);
    }
    expect(screen.getByRole("alert").textContent).toBe("Your mailbox isn't ready yet");
    expect(screen.getByText(/ask your organisation's administrator/)).toBeTruthy();
    const questions = asked();
    expect(dropped()).toBe(answer === "silence" ? 1 : 0); // the open question is dropped
    await pass(60_000);
    expect(asked()).toBe(questions);
    expect(startHostedSignIn).not.toHaveBeenCalled();
    await userEvent.setup({ advanceTimers: vi.advanceTimersByTime }).click(screen.getByRole("button", { name: "Try again" }));
    expect(startHostedSignIn).toHaveBeenCalledOnce();
  });

  it("says why when the sign-in after the wait cannot start", async () => {
    vi.mocked(startHostedSignIn).mockRejectedValueOnce(new Error("offline"));
    const { pass } = await openWait(["changed"]);
    await pass(6_000);
    expect(screen.getByText("Could not open single sign-on. Try again.")).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Try again" }).disabled).toBe(false);
  });

  it("offers another try when the sign-in after the wait never answers", async () => {
    vi.mocked(startHostedSignIn).mockImplementationOnce(() => new Promise(() => {}));
    const { pass } = await openWait(["changed"]);
    await pass(30_000);
    expect(screen.getByRole("status").textContent).toBe("Your mailbox is being set up");
    await pass(6_000);
    expect(screen.getByRole("alert").textContent).toBe("Your mailbox isn't ready yet");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Try again" }).disabled).toBe(false);
  });

  it("stops asking when the waiting page is left", async () => {
    const { page, asked, pass } = await openWait(["waiting"]);
    await pass(6_000);
    page.unmount();
    await pass(60_000);
    expect(asked()).toBe(1);
  });

  it("continues with SSO and sends the selected email as the hint", async () => {
    const { replace, fetchStub } = setupSSO();
    renderLoginPage();
    const user = await enterEmail();
    expect(fetchStub.mock.calls.find(([path]) => path === "/api/auth/login-route")?.[1]?.body).toBe('{"email":"alice@example.test"}');
    const next = await screen.findByRole("button", { name: "Continue with single sign-on" });
    expect(screen.queryByLabelText("Password")).toBeNull();
    await user.click(next);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("https://identity.example.test/authorize"));
    expect(fetchStub.mock.calls.find(([path]) => path === "/api/auth/oidc/login")?.[1]?.body)
      .toBe('{"returnTo":"/read","loginHint":"alice@example.test"}');
  });

  it("shows the existing username and password form for an ordinary domain", async () => {
    const { replace } = setupSSO({ method: "password" });
    renderLoginPage();
    await enterEmail();
    expect(await screen.findByLabelText("Password")).toBeTruthy();
    expect(screen.getByLabelText("Username")).toHaveProperty("value", "alice@example.test");
    expect(screen.queryByText("Continue with single sign-on")).toBeNull();
    expect(replace).not.toHaveBeenCalled();
  });

  it("lets a local user in an SSO domain choose the password form instead", async () => {
    const { replace, fetchStub } = setupSSO();
    renderLoginPage();
    const user = await enterEmail();
    await user.click(await screen.findByRole("button", { name: "Use a password instead" }));
    const username = await screen.findByLabelText("Username");
    await user.clear(username);
    await user.type(username, "local-admin");
    await user.type(screen.getByLabelText("Password"), "local-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByText("invalid credentials");
    expect(fetchStub.mock.calls.find(([path]) => path === "/api/auth/login")?.[1]?.body).toContain('"username":"local-admin"');
    expect(replace).not.toHaveBeenCalled();
  });

  it("starts with password and SSO when there is no suite domain policy", async () => {
    const { fetchStub } = setupSSO({ domainRouting: false });
    renderLoginPage();
    expect(await screen.findByLabelText("Password")).toBeTruthy();
    expect(screen.queryByLabelText("Email address")).toBeNull();
    const link = screen.getByRole("link", { name: "Continue with single sign-on" });
    expect(link.getAttribute("href")).toBe("/api/auth/oidc/login?returnTo=%2Fread");
    expect(fetchStub.mock.calls.some(([path]) => path === "/api/auth/login-route")).toBe(false);
  });

  it("keeps the manual sign-on link when the domain list disappears after page load", async () => {
    setupSSO({ method: "password", manualSSO: true });
    renderLoginPage();
    await enterEmail();
    const link = await screen.findByRole("link", { name: "Continue with single sign-on" });
    expect(link.getAttribute("href")).toBe("/api/auth/oidc/login?returnTo=%2Fread");
  });
});

describe("sign-in screen", () => {
  it("focuses an empty Username and keeps an empty check line when no check runs", async () => {
    stubFetch(jsonResponse(200, {}));
    renderLoginPage();

    const username = (await screen.findByLabelText("Username")) as HTMLInputElement;
    expect(document.activeElement).toBe(username);
    expect(username.value).toBe("");
    expect(screen.queryByLabelText("Email address")).toBeNull();
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("");
    const check = document.querySelector(".ky-auth-card .ky-auth-check");
    expect(check?.textContent).toBe("");
    expect(check?.hasAttribute("data-ky-state")).toBe(false);
    expect(screen.queryByRole("button", { name: /MIT License/ })).toBeNull();
  });
});
