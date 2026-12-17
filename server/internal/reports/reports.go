// SPDX-License-Identifier: Apache-2.0

// Package reports is NS23's desk: app reports from phones and the website, their status pages and their mail thread.
package reports

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/mail"
)

type Store interface {
	CreateAppReport(ctx context.Context, in db.NewReport) (db.AppReport, string, error)
	AppReport(ctx context.Context, tracker, token string, checkToken bool) (db.AppReport, error)
	AddReportMessage(ctx context.Context, tracker, author, via, body, status string) error
}

type Desk struct {
	Store Store
	Mail  mail.Sender
	// Origin is the website's (https://store.neosymbian.org), for status and console links.
	Origin string
	// AdminEmail gets a mail for every new report and every requester reply ("" = none).
	AdminEmail string
	// Inbound is the address replies go to; the tracker is added as its +tag ("" = replies by web only).
	InboundAddress string
	// InboundSecret is the basic-auth password Postmark's inbound webhook URL carries ("" = the hook is off).
	InboundSecret string
}

var KindNames = map[string]string{
	"rights": "rights / removal request", "broken": "doesn't work", "info": "wrong information", "harmful": "harmful",
}

func (d *Desk) StatusURL(tracker, token string) string {
	return d.Origin + "/r/" + tracker + "?t=" + url.QueryEscape(token)
}

func (d *Desk) replyTo(tracker string) string {
	local, domain, ok := strings.Cut(d.InboundAddress, "@")
	if !ok {
		return ""
	}
	return local + "+" + tracker + "@" + domain
}

func (d *Desk) send(ctx context.Context, m mail.Message) {
	if m.To == "" {
		return
	}
	// The report is saved already: a mail failure is logged, not returned.
	if err := d.Mail.Send(ctx, m); err != nil {
		slog.Error("Store mail failed", "subject", m.Subject, "error", err)
	}
}

func (d *Desk) replyHint(tracker string) string {
	if d.replyTo(tracker) == "" {
		return "To add to it, use the status page."
	}
	return "To add to it, reply to this mail or use the status page."
}

// Create stores a report, mails the requester its tracker and status link, and tells the admin.
func (d *Desk) Create(ctx context.Context, in db.NewReport) (db.AppReport, string, error) {
	report, token, err := d.Store.CreateAppReport(ctx, in)
	if err != nil {
		return report, "", err
	}
	status := d.StatusURL(report.Tracker, token)
	d.send(ctx, mail.Message{To: report.Email, ReplyTo: d.replyTo(report.Tracker),
		Subject: fmt.Sprintf("[%s] Your NeoStore report about %s", report.Tracker, report.App),
		Text: fmt.Sprintf("We got your report (%s) about %s. Its tracker is %s.\n\nFollow it here: %s\n\n%s\n\n-- NeoStore, store.neosymbian.org\n",
			KindNames[report.Kind], report.App, report.Tracker, status, d.replyHint(report.Tracker))})
	d.tellAdmin(ctx, report.Tracker, fmt.Sprintf("New %s report about %s", KindNames[report.Kind], report.App), in.Text)
	return report, status, nil
}

func (d *Desk) tellAdmin(ctx context.Context, tracker, subject, text string) {
	d.send(ctx, mail.Message{To: d.AdminEmail, Subject: fmt.Sprintf("[%s] %s", tracker, subject),
		Text: fmt.Sprintf("%s\n\n%s/console/app-reports/%s\n", text, d.Origin, tracker)})
}

// RequesterReply adds the requester's message from the status page (token checked) or by mail.
func (d *Desk) RequesterReply(ctx context.Context, tracker, via, body string) error {
	if err := d.Store.AddReportMessage(ctx, tracker, "requester", via, body, ""); err != nil {
		return err
	}
	d.tellAdmin(ctx, strings.ToUpper(tracker), "The requester replied", body)
	return nil
}

// StoreReply adds the store's message and status from the console, and mails it to the requester.
func (d *Desk) StoreReply(ctx context.Context, tracker, body, status string) error {
	if err := d.Store.AddReportMessage(ctx, tracker, "store", "console", body, status); err != nil {
		return err
	}
	report, err := d.Store.AppReport(ctx, tracker, "", false)
	if err != nil || strings.TrimSpace(body) == "" {
		return err
	}
	d.send(ctx, mail.Message{To: report.Email, ReplyTo: d.replyTo(report.Tracker),
		Subject: fmt.Sprintf("[%s] Re: your NeoStore report about %s", report.Tracker, report.App),
		Text: fmt.Sprintf("%s\n\nStatus: %s. %s\n\n-- NeoStore, store.neosymbian.org\n",
			strings.TrimSpace(body), report.Status, d.replyHint(report.Tracker))})
	return nil
}

// inbound is the part of Postmark's inbound webhook the desk reads.
type inbound struct {
	MailboxHash       string
	FromFull          struct{ Email string }
	TextBody          string
	StrippedTextReply string
}

// Inbound is Postmark's inbound webhook: a reply to a report mail joins its thread when it comes from the report's
// address. It answers 200 to everything it accepted or ignored, so Postmark doesn't retry.
func (d *Desk) Inbound(w http.ResponseWriter, r *http.Request) {
	_, password, ok := r.BasicAuth()
	if d.InboundSecret == "" || !ok || subtle.ConstantTimeCompare([]byte(password), []byte(d.InboundSecret)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="neostore-mail"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var m inbound
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	body := strings.TrimSpace(m.StrippedTextReply)
	if body == "" {
		body = strings.TrimSpace(m.TextBody)
	}
	if len(body) > db.MaxReportText {
		body = body[:db.MaxReportText]
	}
	report, err := d.Store.AppReport(r.Context(), m.MailboxHash, "", false)
	switch {
	case err != nil, body == "", !strings.EqualFold(report.Email, strings.TrimSpace(m.FromFull.Email)):
		slog.Info("Store inbound mail ignored", "hash", m.MailboxHash, "error", err)
	default:
		if err := d.RequesterReply(r.Context(), report.Tracker, "mail", body); err != nil {
			slog.Error("Store inbound mail failed", "tracker", report.Tracker, "error", err)
			http.Error(w, "try again", http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}
