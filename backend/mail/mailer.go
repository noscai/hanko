package mail

import (
	"fmt"
	netmail "net/mail"
	"strconv"
	"strings"

	"github.com/teamhanko/hanko/backend/v2/config"
	"gopkg.in/gomail.v2"
)

// TestRecipientDomain is the domain of the QA mailboxes used by staging test
// practices. Mail addressed to it never leaves the cluster.
const TestRecipientDomain = "@test.nosc.ai"

var recipientHeaders = []string{"To", "Cc", "Bcc"}

type Mailer interface {
	Send(message *gomail.Message) error
}

type mailer struct {
	send func(message *gomail.Message) error
}

func NewMailer(config config.SMTP) (Mailer, error) {
	port, err := strconv.Atoi(config.Port)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SMTP port: %w", err)
	}
	d := gomail.NewDialer(config.Host, port, config.User, config.Password)
	return &mailer{
		send: func(message *gomail.Message) error {
			return d.DialAndSend(message)
		},
	}, nil
}

// Send drops every @test.nosc.ai recipient from To, Cc and Bcc and delivers
// the message to whoever is left. A message with no recipient left is not
// sent at all.
func (m *mailer) Send(message *gomail.Message) error {
	if !StripTestRecipients(message) {
		return nil
	}
	return m.send(message)
}

// StripTestRecipients rewrites the recipient headers of message without the
// test addresses and reports whether any recipient remains. A header value
// holding several addresses is split into one value per address, because
// gomail parses every value as a single mailbox.
func StripTestRecipients(message *gomail.Message) bool {
	remaining := 0
	for _, header := range recipientHeaders {
		values := message.GetHeader(header)
		if len(values) == 0 {
			continue
		}
		kept := make([]string, 0, len(values))
		for _, value := range values {
			kept = append(kept, keepNonTestRecipients(value)...)
		}
		if !sameValues(values, kept) {
			message.SetHeader(header, kept...)
		}
		remaining += len(kept)
	}
	return remaining > 0
}

func isTestAddress(address string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(address)), TestRecipientDomain)
}

func keepNonTestRecipients(value string) []string {
	addresses, err := netmail.ParseAddressList(value)
	if err != nil {
		return keepNonTestParts(value)
	}
	if len(addresses) == 1 {
		if isTestAddress(addresses[0].Address) {
			return nil
		}
		return []string{value}
	}
	kept := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if !isTestAddress(address.Address) {
			kept = append(kept, address.String())
		}
	}
	return kept
}

// keepNonTestParts handles a value net/mail cannot parse as a list. Each part
// that parses on its own is judged by its address; a part that does not is
// dropped whenever it mentions the test domain at all, so a malformed test
// address can never be delivered.
func keepNonTestParts(value string) []string {
	kept := []string{}
	for _, part := range strings.Split(value, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if address, err := netmail.ParseAddress(trimmed); err == nil {
			if !isTestAddress(address.Address) {
				kept = append(kept, address.String())
			}
			continue
		}
		if !strings.Contains(strings.ToLower(trimmed), TestRecipientDomain) {
			kept = append(kept, trimmed)
		}
	}
	return kept
}

func sameValues(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
