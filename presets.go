package hearsay

// preset holds the servers of a provider whose servers are known.
// Self-hosted servers need none, because they answer at their well-known URL.
type preset struct {
	imapHost string
	caldav   string
}

var (
	mailboxOrg = preset{imapHost: "imap.mailbox.org", caldav: "https://dav.mailbox.org/"}
	fastmail   = preset{imapHost: "imap.fastmail.com", caldav: "https://caldav.fastmail.com/"}
	posteo     = preset{imapHost: "posteo.de", caldav: "https://posteo.de:8443/"}
)

// presets maps email domains to providers. Customers' own domains aren't here,
// and are found through DNS instead.
var presets = map[string]preset{
	"mailbox.org":  mailboxOrg,
	"fastmail.com": fastmail,
	"fastmail.fm":  fastmail,
	"posteo.de":    posteo,
	"posteo.net":   posteo,
	"posteo.org":   posteo,
	"posteo.eu":    posteo,
	"posteo.at":    posteo,
	"posteo.ch":    posteo,
	"posteo.com":   posteo,
}
