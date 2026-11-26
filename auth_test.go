package gosmtp

import (
	"crypto/tls"
	"errors"
	"net/smtp"
	"testing"
)

type stubCustomAuth struct {
	called bool
}

func (s *stubCustomAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	s.called = true
	return "PLAIN", []byte("\x00alice\x00s3cr3t"), nil
}

func (s *stubCustomAuth) Next(_ []byte, _ bool) ([]byte, error) {
	return nil, nil
}

func TestAuthenticationMechanisms(t *testing.T) {
	cases := []struct {
		name         string
		authType     AuthType
		serverMechs  []string
		expectedMech string
	}{
		{name: "PLAIN", authType: AuthPlain, serverMechs: []string{"PLAIN"}, expectedMech: "PLAIN"},
		{name: "LOGIN", authType: AuthLogin, serverMechs: []string{"LOGIN"}, expectedMech: "LOGIN"},
		{name: "CRAM-MD5", authType: AuthCRAMMD5, serverMechs: []string{"CRAM-MD5"}, expectedMech: "CRAM-MD5"},
		{name: "XOAUTH2", authType: AuthXOAuth2, serverMechs: []string{"XOAUTH2"}, expectedMech: "XOAUTH2"},
		{name: "OAUTHBEARER", authType: AuthOAuthBearer, serverMechs: []string{"OAUTHBEARER"}, expectedMech: "OAUTHBEARER"},
		{name: "AutoPrefersPlain", authType: AuthAuto, serverMechs: []string{"PLAIN", "LOGIN", "CRAM-MD5"}, expectedMech: "PLAIN"},
		{name: "AutoFallsBackToLogin", authType: AuthAuto, serverMechs: []string{"LOGIN"}, expectedMech: "LOGIN"},
		{name: "AutoFallsBackToCRAMMD5", authType: AuthAuto, serverMechs: []string{"CRAM-MD5"}, expectedMech: "CRAM-MD5"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, pool, port := startMockSMTPServer(
				t,
				false,
				true,
				tc.serverMechs,
				"alice",
				"s3cr3t",
			)
			client, err := New(Config{
				Host:       "127.0.0.1",
				Port:       port,
				Username:   "alice",
				Password:   "s3cr3t",
				From:       "alice@example.com",
				Encryption: EncryptionSTARTTLS,
				AuthType:   tc.authType,
				TLSConfig:  &tls.Config{RootCAs: pool},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			msg := NewMessage().AddTo("bob@example.com").SetSubject("Auth").SetBody("OK")
			if err := client.Send(msg); err != nil {
				t.Fatalf("Send: %v", err)
			}
			msgs := srv.messages()
			if len(msgs) != 1 || msgs[0].AuthMethod != tc.expectedMech {
				t.Fatalf("expected auth %s, got %+v", tc.expectedMech, msgs)
			}
		})
	}

	t.Run("InvalidPassword", func(t *testing.T) {
		for _, authType := range []AuthType{AuthPlain, AuthXOAuth2, AuthOAuthBearer} {
			t.Run(string(authType), func(t *testing.T) {
				_, pool, port := startMockSMTPServer(t, false, true, []string{"PLAIN", "XOAUTH2", "OAUTHBEARER"}, "alice", "s3cr3t")
				client, err := New(Config{
					Host:       "127.0.0.1",
					Port:       port,
					Username:   "alice",
					Password:   "wrong",
					From:       "alice@example.com",
					Encryption: EncryptionSTARTTLS,
					AuthType:   authType,
					TLSConfig:  &tls.Config{RootCAs: pool},
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				msg := NewMessage().AddTo("bob@example.com").SetSubject("Auth").SetBody("OK")
				err = client.Send(msg)
				if !errors.Is(err, ErrAuthFailed) {
					t.Fatalf("expected ErrAuthFailed, got %v", err)
				}
			})
		}
	})

	t.Run("CustomAuth", func(t *testing.T) {
		srv, pool, port := startMockSMTPServer(t, false, true, []string{"PLAIN"}, "alice", "s3cr3t")
		custom := &stubCustomAuth{}
		client, err := New(Config{
			Host:       "127.0.0.1",
			Port:       port,
			From:       "alice@example.com",
			Encryption: EncryptionSTARTTLS,
			CustomAuth: custom,
			TLSConfig:  &tls.Config{RootCAs: pool},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := client.Send(NewMessage().AddTo("bob@example.com").SetBody("OK")); err != nil {
			t.Fatalf("Send: %v", err)
		}
		if !custom.called {
			t.Fatal("expected CustomAuth.Start to be called")
		}
		if msgs := srv.messages(); len(msgs) != 1 || msgs[0].AuthMethod != "PLAIN" {
			t.Fatalf("unexpected captured messages: %+v", msgs)
		}
	})

	t.Run("AuthNone", func(t *testing.T) {
		srv, _, port := startMockSMTPServer(t, false, false, []string{"PLAIN"}, "alice", "s3cr3t")
		client, err := New(Config{
			Host:       "127.0.0.1",
			Port:       port,
			Username:   "alice",
			Password:   "s3cr3t",
			From:       "alice@example.com",
			Encryption: EncryptionNone,
			AuthType:   AuthNone,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := client.Send(NewMessage().AddTo("bob@example.com").SetBody("OK")); err != nil {
			t.Fatalf("Send: %v", err)
		}
		if msgs := srv.messages(); len(msgs) != 1 || msgs[0].AuthMethod != "" {
			t.Fatalf("expected no auth used, got %+v", msgs)
		}
	})
}

func TestAllowInsecureAuthAndLocalhost(t *testing.T) {
	if !isLocalhost("localhost") || !isLocalhost("127.0.0.1") || !isLocalhost("::1") || isLocalhost("smtp.internal") {
		t.Fatal("unexpected isLocalhost result")
	}

	cfg := Config{
		Host:       "smtp.internal",
		Port:       25,
		Username:   "alice",
		Password:   "s3cr3t",
		Encryption: EncryptionNone,
		AuthType:   AuthPlain,
	}

	auth, err := resolveAuthWithExtension(cfg, "PLAIN", true)
	if err != nil {
		t.Fatalf("resolveAuthWithExtension: %v", err)
	}
	if _, _, err := auth.Start(&smtp.ServerInfo{Name: "smtp.internal", TLS: false}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected unencrypted auth error when AllowInsecureAuth=false, got %v", err)
	}

	cfg.AllowInsecureAuth = true
	auth, err = resolveAuthWithExtension(cfg, "PLAIN", true)
	if err != nil {
		t.Fatalf("resolveAuthWithExtension: %v", err)
	}
	mech, _, err := auth.Start(&smtp.ServerInfo{Name: "smtp.internal", TLS: false})
	if err != nil || mech != "PLAIN" {
		t.Fatalf("expected PLAIN to succeed with AllowInsecureAuth=true, got mech=%q err=%v", mech, err)
	}

	// Unencrypted remote with AuthAuto picks CRAM-MD5 when advertised.
	cfgAuto := Config{
		Host:       "smtp.internal",
		Port:       25,
		Username:   "alice",
		Password:   "s3cr3t",
		Encryption: EncryptionNone,
		AuthType:   AuthAuto,
	}
	autoAuth, err := resolveAuthWithExtension(cfgAuto, "PLAIN LOGIN CRAM-MD5", true)
	if err != nil {
		t.Fatalf("resolveAuthWithExtension auto: %v", err)
	}
	if mech, _, err := autoAuth.Start(&smtp.ServerInfo{Name: "smtp.internal", TLS: false}); err != nil || mech != "CRAM-MD5" {
		t.Fatalf("expected CRAM-MD5 over unencrypted remote, got mech=%q err=%v", mech, err)
	}
}

func TestLoginAuthNonStandardPrompts(t *testing.T) {
	auth := &loginAuth{
		username: "alice",
		password: "secret",
		host:     "smtp.example.com",
	}
	mech, resp, err := auth.Start(&smtp.ServerInfo{
		Name: "smtp.example.com",
		TLS:  true,
	})
	if err != nil || mech != "LOGIN" || resp != nil {
		t.Fatalf("Start: mech=%q resp=%v err=%v", mech, resp, err)
	}

	u, err := auth.Next([]byte("User:"), true)
	if err != nil || string(u) != "alice" {
		t.Fatalf("step 0 expected alice, got %q (err=%v)", string(u), err)
	}
	p, err := auth.Next([]byte("Pass:"), true)
	if err != nil || string(p) != "secret" {
		t.Fatalf("step 1 expected secret, got %q (err=%v)", string(p), err)
	}
	if _, err := auth.Next([]byte("Extra:"), true); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on unexpected step 2 challenge, got %v", err)
	}
}
