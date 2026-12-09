package rulesort

// Lower-case phrases. Short on purpose: each is a standard transactional or
// marketing phrase, not a per-sender pattern.
var (
	roleLocals = map[string]bool{
		"info": true, "hello": true, "hi": true, "team": true, "news": true, "newsletter": true, "weekly": true,
		"deals": true, "offers": true, "promo": true, "marketing": true, "sales": true, "savings": true,
		"studio": true, "shop": true, "store": true, "give": true, "support": true, "help": true,
		"account": true, "accounts": true, "billing": true, "invoice": true, "invoices": true, "orders": true,
		"shipping": true, "notifications": true, "notification": true, "notify": true, "alerts": true,
		"status": true, "security": true, "legal": true, "releases": true, "renewals": true,
		"estatements": true, "statements": true, "service": true, "member-services": true, "fares": true,
		"forum": true, "community": true, "updates": true, "mailer": true, "bounce": true, "blackfriday": true,
	}
	securityMarkers    = []string{"password", "verification code", "sign-in", "sign in", "login from", "new device", "security alert", "one-time"}
	unsubscribeMarkers = []string{"unsubscribe", "view in browser", "view this email in", "manage your preferences", "email preferences"}
	updateMarkers      = []string{
		"invoice", "statement", "receipt", "order #", "order confirmed", "your order", "has shipped", "tracking",
		"amount due", "auto-payment", "auto-renew", "renews in", "maintenance", "terms of service", "privacy policy",
		"verification code", "reset the password", "reset your", "is available", "is out", "release notes",
		"deploy", "commented on", "pull request", "your account", "trial", "expires", "security",
	}
	promoMarkers = []string{
		"% off", "sale", "free shipping", "discount", "limited time", "limited-time", "use code", "coupon",
		"buy one", "save ", "deal", "upgrade to", "exclusive", "new arrivals", "on sale", "doorbusters",
		"financing", "apr", "donat", "your gift", "pre-approved", "subscription", "free ",
	}
)
