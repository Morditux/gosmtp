package gosmtp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

func cCertPoolTLS(pool *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: pool}
}

func TestEncryptionModes(t *testing.T) {
	tests := []struct {
		name        string
		implicitTLS bool
		startTLS    bool
		encryption  Encryption
		expectTLS   bool
	}{
		{name: "None", encryption: EncryptionNone, expectTLS: false},
		{name: "STARTTLS", startTLS: true, encryption: EncryptionSTARTTLS, expectTLS: true},
		{name: "TLS", implicitTLS: true, encryption: EncryptionTLS, expectTLS: true},
		{name: "SSL", implicitTLS: true, encryption: EncryptionSSL, expectTLS: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, pool, port := startMockSMTPServer(t, tc.implicitTLS, tc.startTLS, nil, "", "")
			client, err := New(Config{
				Host:       "127.0.0.1",
				Port:       port,
				From:       "sender@example.com",
				Encryption: tc.encryption,
				TLSConfig:  cCertPoolTLS(pool),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			msg := NewMessage().
				AddTo("dest@example.com").
				SetSubject("Encryption Test").
				SetBody("Hello over " + string(tc.encryption))

			if err := client.Send(msg); err != nil {
				t.Fatalf("Send: %v", err)
			}

			msgs := srv.messages()
			if len(msgs) != 1 {
				t.Fatalf("expected 1 message, got %d", len(msgs))
			}
			if msgs[0].TLSUsed != tc.expectTLS {
				t.Fatalf("expected TLSUsed=%v, got %v", tc.expectTLS, msgs[0].TLSUsed)
			}
		})
	}
}

func TestInsecureSkipVerify(t *testing.T) {
	srv, _, port := startMockSMTPServer(t, true, false, nil, "", "")
	client, err := New(Config{
		Host:               "127.0.0.1",
		Port:               port,
		From:               "sender@example.com",
		Encryption:         EncryptionTLS,
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.Send(NewMessage().AddTo("dest@example.com").SetBody("OK")); err != nil {
		t.Fatalf("Send with InsecureSkipVerify: %v", err)
	}
	if len(srv.messages()) != 1 {
		t.Fatal("expected 1 delivered message")
	}
}

func TestSTARTTLSFailsWhenUnsupported(t *testing.T) {
	_, pool, port := startMockSMTPServer(t, false, false, nil, "", "")
	client, err := New(Config{
		Host:       "127.0.0.1",
		Port:       port,
		From:       "sender@example.com",
		Encryption: EncryptionSTARTTLS,
		TLSConfig:  cCertPoolTLS(pool),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	msg := NewMessage().AddTo("dest@example.com").SetSubject("Test").SetBody("Body")
	err = client.Send(msg)
	if !errors.Is(err, ErrSTARTTLSUnsupported) {
		t.Fatalf("expected ErrSTARTTLSUnsupported, got %v", err)
	}
}

func TestEnvelopeFrom(t *testing.T) {
	srv, _, port := startMockSMTPServer(t, false, false, nil, "", "")
	client, err := New(Config{
		Host:       "127.0.0.1",
		Port:       port,
		From:       "display@example.com",
		Encryption: EncryptionNone,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	msg := NewMessage().
		SetEnvelopeFrom("bounces+123@verp.example.com").
		AddTo("dest@example.com").
		SetSubject("VERP").
		SetBody("Body")

	if err := client.Send(msg); err != nil {
		t.Fatalf("Send: %v", err)
	}

	msgs := srv.messages()
	if len(msgs) != 1 || msgs[0].From != "bounces+123@verp.example.com" {
		t.Fatalf("unexpected envelope From: %+v", msgs)
	}
}

func TestSendContextCancellation(t *testing.T) {
	t.Run("PreCancelled", func(t *testing.T) {
		_, _, port := startMockSMTPServer(t, false, false, nil, "", "")
		client, err := New(Config{
			Host:       "127.0.0.1",
			Port:       port,
			From:       "sender@example.com",
			Encryption: EncryptionNone,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		msg := NewMessage().AddTo("dest@example.com").SetSubject("Cancelled").SetBody("Body")
		if err := client.SendContext(ctx, msg); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("MidSessionCanceled", func(t *testing.T) {
		srv, _, port := startMockSMTPServer(t, false, false, nil, "", "")
		srv.onDataDelay = 500 * time.Millisecond

		client, err := New(Config{
			Host:       "127.0.0.1",
			Port:       port,
			From:       "sender@example.com",
			Encryption: EncryptionNone,
			Timeout:    5 * time.Second,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		msg := NewMessage().AddTo("dest@example.com").SetSubject("Timeout").SetBody("Body")
		err = client.SendContext(ctx, msg)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded on mid-session timeout, got %v", err)
		}
	})
}

func TestSessionReuseAndRecovery(t *testing.T) {
	srv, pool, port := startMockSMTPServer(t, false, true, []string{"PLAIN"}, "alice", "s3cr3t")
	srv.rejectRcpt = map[string]bool{"bad@example.com": true}

	client, err := New(Config{
		Host:       "127.0.0.1",
		Port:       port,
		Username:   "alice",
		Password:   "s3cr3t",
		From:       "alice@example.com",
		Encryption: EncryptionSTARTTLS,
		TLSConfig:  cCertPoolTLS(pool),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sess, err := client.Dial()
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	if err := sess.Noop(); err != nil {
		t.Fatalf("Noop: %v", err)
	}
	if err := sess.Send(NewMessage().AddTo("ok1@example.com").SetBody("msg 1")); err != nil {
		t.Fatalf("Send 1: %v", err)
	}
	// Rejected RCPT TO triggers RSET and keeps the session reusable.
	if err := sess.Send(NewMessage().AddTo("bad@example.com").SetBody("msg bad")); err == nil {
		t.Fatal("expected error for rejected recipient")
	}
	if err := sess.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := sess.Send(NewMessage().AddTo("ok2@example.com").SetBody("msg 2")); err != nil {
		t.Fatalf("Send 2 after recovery: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent Close and ErrSessionClosed after close.
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := sess.Send(NewMessage().AddTo("ok3@example.com").SetBody("msg 3")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed after Close, got %v", err)
	}

	if srv.connCount.Load() != 1 {
		t.Fatalf("expected 1 TCP connection reused across session, got %d", srv.connCount.Load())
	}
	if srv.rsetCount.Load() < 2 {
		t.Fatalf("expected at least 2 RSET commands, got %d", srv.rsetCount.Load())
	}
	if len(srv.messages()) != 2 {
		t.Fatalf("expected 2 delivered messages, got %d", len(srv.messages()))
	}
}

func TestSendBatchAndPing(t *testing.T) {
	srv, pool, port := startMockSMTPServer(t, true, false, []string{"PLAIN"}, "alice", "s3cr3t")
	client, err := New(Config{
		Host:       "127.0.0.1",
		Port:       port,
		Username:   "alice",
		Password:   "s3cr3t",
		From:       "alice@example.com",
		Encryption: EncryptionTLS,
		TLSConfig:  cCertPoolTLS(pool),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if srv.noopCount.Load() != 1 {
		t.Fatalf("expected 1 NOOP from Ping, got %d", srv.noopCount.Load())
	}

	if err := client.SendBatch(ctx); err != nil {
		t.Fatalf("empty SendBatch: %v", err)
	}

	msgs := []*Message{
		NewMessage().AddTo("a@example.com").SetSubject("1").SetBody("one"),
		NewMessage().AddTo("b@example.com").SetSubject("2").SetBody("two"),
		NewMessage().AddTo("c@example.com").SetSubject("3").SetBody("three"),
	}
	if err := client.SendBatch(ctx, msgs...); err != nil {
		t.Fatalf("SendBatch: %v", err)
	}
	if srv.connCount.Load() != 2 {
		t.Fatalf("expected 2 connections total (1 Ping + 1 SendBatch), got %d", srv.connCount.Load())
	}
	if len(srv.messages()) != 3 {
		t.Fatalf("expected 3 messages from SendBatch, got %d", len(srv.messages()))
	}
}
