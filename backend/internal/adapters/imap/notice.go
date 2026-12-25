package imap

import (
	"slices"
	"strings"
)

// The marks the native mail store sets itself. Most are for the notices KyPost writes about mail the
// account sent: it wasn't sent, or its Sent copy wasn't kept. Such a notice shows in the tab
// that opens first and is never sorted. ValidateKeyword refuses the prefix, so no rule, app or
// import can set one; the sender and subject of a message decide nothing.
const (
	noticePrefix = "$KyPost"
	// NoticeKeyword marks a notice about sent mail.
	NoticeKeyword = noticePrefix + "Notice"
	// ReturnedKeyword, a dot and the draft's ID mark one whose message is back in Drafts.
	ReturnedKeyword = noticePrefix + "Returned"
	// CalendarKeyword marks a mail whose calendar part the receiving process looked for.
	CalendarKeyword = noticePrefix + "Calendar"
)

func reservedKeyword(keyword string) bool {
	return len(keyword) >= len(noticePrefix) && strings.EqualFold(keyword[:len(noticePrefix)], noticePrefix)
}

// SentMailNotice reports whether c's store marked a message as its own notice about sent mail,
// and the ID of the draft it is about, if there is one. Only the native store does: in an
// outside mailbox the words mean nothing.
func SentMailNotice(c Client, keywords []string) (draft string, ok bool) {
	if MailSourceIdentity(c) == "imap" {
		return "", false
	}
	for _, keyword := range keywords {
		if keyword == NoticeKeyword {
			return "", true
		}
		if draft, ok = strings.CutPrefix(keyword, ReturnedKeyword+"."); ok {
			return draft, true
		}
	}
	return "", false
}

// CalendarLooked reports whether c's store marked a message as one whose calendar part was already
// looked for when it arrived.
func CalendarLooked(c Client, keywords []string) bool {
	return MailSourceIdentity(c) != "imap" && slices.Contains(keywords, CalendarKeyword)
}

// ShownKeywords is keywords without the marks.
func ShownKeywords(keywords []string) []string {
	if !slices.ContainsFunc(keywords, reservedKeyword) {
		return keywords
	}
	return slices.DeleteFunc(slices.Clone(keywords), reservedKeyword)
}
