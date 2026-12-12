// A contact's photo, falling back to their initial.

import { useEffect, useState } from "react";
import { openPhoto, privateContacts } from "../../lib/contactBook";
import { contactPhotoUrl, type Contact } from "../../api/contacts";

export function ContactAvatar({ contact, className }: { contact: Contact; className?: string }) {
  const classes = ["contacts-avatar", className].filter(Boolean).join(" ");
  if (contact.photoRef) {
    return <ContactPhoto uid={contact.uid} photoRef={contact.photoRef} className={classes} />;
  }
  return (
    <span className={classes} aria-hidden="true">
      {contact.fn.slice(0, 1).toUpperCase() || "?"}
    </span>
  );
}


export function ContactPhoto({ uid, photoRef, className }: { uid: string; photoRef: string; className: string }) {
  const [photo, setPhoto] = useState<{ref: string; url: string}>();
  const encrypted = privateContacts();
  useEffect(() => {
    if (!encrypted) return;
    let cancelled = false;
    void openPhoto(photoRef).then(url => {
      if (!cancelled) setPhoto({ ref: photoRef, url });
    }).catch(() => { if (!cancelled) setPhoto(undefined); });
    return () => { cancelled = true; };
  }, [encrypted, photoRef]);
  const url = encrypted ? photo?.ref === photoRef ? photo.url : undefined : contactPhotoUrl(uid);
  return url ? <img src={url} alt="" className={className} /> : <span className={className} aria-hidden="true" />;
}
