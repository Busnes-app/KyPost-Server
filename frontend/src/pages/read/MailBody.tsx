import { useMemo } from "react";
import { processFramedEmailHtml, type InlineImages } from "../../lib/emailHtml";
import { EmailBodyFrame } from "./EmailBodyFrame";

type Props = {
  body: string;
  showImages?: boolean;
  inlineImages?: InlineImages;
  /** Without it blocked images stay blocked, and no bar offers them. */
  onShowImages?: () => void;
};

/** An HTML body in its frame, under a bar that says when images were left out. */
export function MailBody({ body, showImages = false, inlineImages, onShowImages }: Props) {
  const mail = useMemo(() => processFramedEmailHtml(body, showImages, inlineImages), [body, showImages, inlineImages]);
  return (
    <>
      {mail.blocked && onShowImages ? (
        <div className="email-images-bar">
          <span>Images are not shown, to prevent tracking.</span>
          <button type="button" className="link-button" onClick={onShowImages}>
            Show images
          </button>
        </div>
      ) : null}
      <EmailBodyFrame
        className="email-reader-body-frame"
        html={mail.html}
        paper={mail.ownColours}
        ground={mail.ground}
        remoteImages={showImages}
      />
    </>
  );
}
