import { CODE_NOTICE, LEGAL_LINKS, OPERATOR_LINE } from "../brand";

export function LegalFooter() {
  return (
    <footer className="ky-legal-footer">
      {LEGAL_LINKS ? (
        <nav className="ky-legal-links" aria-label="Legal">
          <a href={LEGAL_LINKS.eula} target="_blank" rel="noopener noreferrer">EULA</a>
          <span aria-hidden="true">·</span>
          <a href={LEGAL_LINKS.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
        </nav>
      ) : null}
      <p className="ky-legal-line">{OPERATOR_LINE}</p>
      {CODE_NOTICE ? <p className="ky-code-notice" role="note">{CODE_NOTICE}</p> : null}
    </footer>
  );
}
