package mail

import (
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/teamhanko/hanko/backend/v2/config"
	"gopkg.in/gomail.v2"
)

func TestNewMailer(t *testing.T) {
	tests := []struct {
		Name      string
		Input     config.SMTP
		WantError bool
	}{
		{
			Name: "create mailer successful",
			Input: config.SMTP{
				Host:     "mail.example.com",
				Port:     "123",
				User:     "example",
				Password: "example",
			},
			WantError: false,
		},
		{
			Name: "create mailer with incompatible port",
			Input: config.SMTP{
				Host:     "mail.example.com",
				Port:     "abc",
				User:     "example",
				Password: "example",
			},
			WantError: true,
		},
	}

	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			mailer, err := NewMailer(test.Input)

			if test.WantError {
				assert.Error(t, err)
				assert.Empty(t, mailer)
			} else {
				assert.NoError(t, err)
				assert.NotEmpty(t, mailer)
			}
		})
	}
}

type envelope struct {
	from string
	to   []string
}

func smtpRecordingMailer() (*mailer, *[]envelope) {
	sent := []envelope{}
	sender := gomail.SendFunc(func(from string, to []string, msg io.WriterTo) error {
		sent = append(sent, envelope{from: from, to: to})
		return nil
	})
	return &mailer{
		send: func(message *gomail.Message) error {
			return gomail.Send(sender, message)
		},
	}, &sent
}

func TestMailerSendSplitsACombinedHeaderValueSoGomailCanDeliverIt(t *testing.T) {
	m, sent := smtpRecordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("From", "noreply@clinicos.de")
	message.SetHeader("To", "qa@test.nosc.ai")
	message.SetHeader("Cc", "alice@example.com, bob@example.com")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Len(t, *sent, 1)
	assert.ElementsMatch(t, []string{"alice@example.com", "bob@example.com"}, (*sent)[0].to)
}

func TestMailerSendDropsATestAddressHiddenInAMalformedList(t *testing.T) {
	m, sent := smtpRecordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("From", "noreply@clinicos.de")
	message.SetHeader("To", "qa@test.nosc.ai (QA), Broken <other@test.nosc.ai", "user@example.com")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Len(t, *sent, 1)
	assert.Equal(t, []string{"user@example.com"}, (*sent)[0].to)
}

func TestMailerSendDeliversNothingWhenAMalformedListHoldsOnlyTestAddresses(t *testing.T) {
	m, sent := smtpRecordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("From", "noreply@clinicos.de")
	message.SetHeader("To", "qa@test.nosc.ai (QA), Broken <other@test.nosc.ai")

	assert.NoError(t, m.Send(message))
	assert.Empty(t, *sent)
}

func recordingMailer() (*mailer, *[]*gomail.Message) {
	sent := []*gomail.Message{}
	return &mailer{
		send: func(message *gomail.Message) error {
			sent = append(sent, message)
			return nil
		},
	}, &sent
}

func TestMailerSendSkipsSMTPWhenOnlyTestRecipients(t *testing.T) {
	m, sent := recordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("To", "qa@test.nosc.ai")
	message.SetHeader("Cc", "QA Two <QA2@Test.Nosc.AI>")
	message.SetHeader("Bcc", "qa3@test.nosc.ai")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Empty(t, *sent)
}

func TestMailerSendDeliversToTheRemainingRecipients(t *testing.T) {
	m, sent := recordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("To", "qa@test.nosc.ai", "Praxis <praxis@example.com>")
	message.SetHeader("Cc", "qa2@test.nosc.ai, staff@nosc.ai")
	message.SetHeader("Bcc", "audit@example.org")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Len(t, *sent, 1)
	assert.Equal(t, []string{"Praxis <praxis@example.com>"}, message.GetHeader("To"))
	assert.Equal(t, []string{"<staff@nosc.ai>"}, message.GetHeader("Cc"))
	assert.Equal(t, []string{"audit@example.org"}, message.GetHeader("Bcc"))
}

func TestMailerSendLeavesUntouchedHeadersAlone(t *testing.T) {
	m, sent := recordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("To", "user@example.com")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Len(t, *sent, 1)
	assert.Equal(t, []string{"user@example.com"}, message.GetHeader("To"))
}

func TestMailerSendFallsBackToARawCheckOnMalformedAddresses(t *testing.T) {
	m, sent := recordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("To", "Broken <qa@TEST.nosc.ai")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Empty(t, *sent)
}

func TestMailerSendKeepsAMalformedNonTestAddress(t *testing.T) {
	m, sent := recordingMailer()
	message := gomail.NewMessage()
	message.SetHeader("To", "Broken <user@example.com", "qa@test.nosc.ai")

	err := m.Send(message)

	assert.NoError(t, err)
	assert.Len(t, *sent, 1)
	assert.Equal(t, []string{"Broken <user@example.com"}, message.GetHeader("To"))
}

func TestMailerSendPropagatesTheSMTPError(t *testing.T) {
	m := &mailer{send: func(*gomail.Message) error { return assert.AnError }}
	message := gomail.NewMessage()
	message.SetHeader("To", "user@example.com")

	assert.ErrorIs(t, m.Send(message), assert.AnError)
}

func TestStripTestRecipientsWithNoRecipients(t *testing.T) {
	assert.False(t, StripTestRecipients(gomail.NewMessage()))
}
