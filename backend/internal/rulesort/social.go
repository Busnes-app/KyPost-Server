package rulesort

// socialSites are the network names whose mail is Social. A sender domain
// matches when any of its dot-separated labels is one of these.
var socialSites = map[string]bool{
	"linkedin": true, "facebook": true, "facebookmail": true, "instagram": true,
	"twitter": true, "x": true, "reddit": true, "redditmail": true, "discord": true,
	"meetup": true, "strava": true, "pinterest": true, "tiktok": true, "snapchat": true,
	"youtube": true, "tumblr": true, "nextdoor": true, "mastodon": true, "bsky": true,
	"threads": true, "whatsapp": true, "telegram": true, "quora": true, "goodreads": true,
}
