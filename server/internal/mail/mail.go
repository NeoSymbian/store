// SPDX-License-Identifier: Apache-2.0

// Package mail sends the store's plain-text mail (NS23: report confirmations and replies) through Postmark.
package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

type Message struct {
	To, Subject, Text, ReplyTo string
}

type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Postmark sends through Postmark's email API. From must be a confirmed sender signature.
type Postmark struct {
	Token, From string
	// Endpoint defaults to Postmark's; tests point it elsewhere.
	Endpoint string
	Client   *http.Client
}

func (p Postmark) Send(ctx context.Context, m Message) error {
	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = "https://api.postmarkapp.com/email"
	}
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	body, err := json.Marshal(map[string]string{"From": p.From, "To": m.To, "Subject": m.Subject, "TextBody": m.Text,
		"ReplyTo": m.ReplyTo, "MessageStream": "outbound"})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Postmark-Server-Token", p.Token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var result struct {
		ErrorCode int
		Message   string
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result); err != nil || resp.StatusCode != http.StatusOK || result.ErrorCode != 0 {
		return fmt.Errorf("postmark: HTTP %d, error %d: %s (%v)", resp.StatusCode, result.ErrorCode, result.Message, err)
	}
	return nil
}

// Off is the sender when no mail service is configured: it only logs that a mail was not sent.
type Off struct{}

func (Off) Send(_ context.Context, m Message) error {
	slog.Info("Store mail is off; not sent", "subject", m.Subject)
	return nil
}
