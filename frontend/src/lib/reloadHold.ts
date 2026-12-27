let owed = false;
const holds = new Set<() => void>();

/** Reloads the page, or once nothing holds it: a page that is writing a file must not vanish under it. */
export function reloadPage(): void {
  if (!holds.size) return window.location.reload();
  owed = true;
  holds.forEach(asked => asked());
}

/** Holds back reloadPage until the returned function is called. One that came meanwhile then runs. asked hears of each. */
export function holdReload(asked: () => void = () => {}): () => void {
  const hold = () => asked();
  holds.add(hold);
  return () => {
    if (!holds.delete(hold) || holds.size || !owed) return;
    owed = false;
    window.location.reload();
  };
}

/** How many hold the page now. */
export const reloadHolds = () => holds.size;
