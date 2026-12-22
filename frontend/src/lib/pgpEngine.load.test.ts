// @vitest-environment node
import { expect, it, vi } from "vitest";

// The engine's chunk is fetched on first use. When that fetch fails (offline,
// or a tab older than the deploy), every caller sees the engine's own load
// error, and the next call fetches again.
const chunk = vi.hoisted(() => ({ fails: true }));
vi.mock("./pgpEngineWasm", () => {
  if (chunk.fails) throw new TypeError("Failed to fetch dynamically imported module: /assets/pgpEngineWasm-0.js");
  return { wasmEngine: { name: "engine" }, loadBridge: async () => ({}) };
});

it("reports a failed chunk fetch as the engine's load error, and fetches again on the next call", async () => {
  const { engineModule, pgpEngine, PgpEngineLoadError } = await import("./pgpEngine");
  await expect(engineModule()).rejects.toBeInstanceOf(PgpEngineLoadError);
  await expect(pgpEngine()).rejects.toThrow("The encryption engine could not load. Check your connection and reload the page.");

  chunk.fails = false;
  expect(await pgpEngine()).toEqual({ name: "engine" });
});
