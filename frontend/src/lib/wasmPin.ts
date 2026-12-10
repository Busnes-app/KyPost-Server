// The hosted build checks the OpenPGP Wasm against the SHA-384 written into its entry script
// (vite.config.ts ky-sri): SRI and Integrity-Policy cover the script, not fetch().
export async function fetchPinned(url: URL, pin: string): Promise<ArrayBuffer> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Wasm fetch failed: ${res.status}`);
  const bytes = await res.arrayBuffer();
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-384", bytes));
  if (`sha384-${btoa(String.fromCharCode(...digest))}` !== pin) throw new Error("The Wasm module failed its integrity check");
  return bytes;
}
