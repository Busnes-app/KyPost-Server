let holds = 0;
let owed = false;

/** Reloads the page, or once nothing holds it: a page that is writing a file must not vanish under it. */
export function reloadPage(): void {
  if (holds) owed = true;
  else window.location.reload();
}

/** Holds back reloadPage until the returned function is called. One that came meanwhile then runs. */
export function holdReload(): () => void {
  let held = true;
  holds++;
  return () => {
    if (!held) return;
    held = false;
    if (--holds || !owed) return;
    owed = false;
    window.location.reload();
  };
}
