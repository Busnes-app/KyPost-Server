/** The server's mark on a failure: storage did not answer in time, and the mail is still there. */
export const isStorageSlow = (e: unknown) => (e as { storageSlow?: boolean } | null)?.storageSlow === true;

export const STORAGE_SLOW = "The mail storage is slow to answer right now. Your message is safe.";

/**
 * Asks again while storage is slow, after 2 seconds and then longer pauses, for about a minute
 * from the first such failure (kept in since, 0 for none, so that a caller that starts over
 * does not start a new minute). Any other failure is the caller's at once. waiting is called
 * before each pause; no request follows once stopped says so.
 */
export async function whileStorageSlow<T>(
  ask: () => Promise<T>,
  since: { current: number },
  stopped: () => boolean,
  waiting: () => void
): Promise<T> {
  for (;;) {
    try {
      const answer = await ask();
      since.current = 0;
      return answer;
    } catch (e) {
      if (!isStorageSlow(e) || stopped()) throw e;
      since.current ||= Date.now();
      const passed = Date.now() - since.current;
      const pause = Math.min(15_000, Math.max(2_000, passed));
      if (passed + pause > 60_000) throw e;
      waiting();
      await new Promise((resolve) => setTimeout(resolve, pause));
      if (stopped()) throw e;
    }
  }
}
