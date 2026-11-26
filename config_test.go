package gosmtp

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestConfigValidationAndDefaults(t *testing.T) {
	invalidConfigs := []struct {
		name    string
		cfg     Config
		wantErr error
	}{
		{name: "EmptyHost", cfg: Config{}, wantErr: ErrInvalidConfig},
		{name: "HostWithPort", cfg: Config{Host: "smtp.example.com:587"}, wantErr: ErrInvalidConfig},
		{name: "HostWithSpace", cfg: Config{Host: "smtp example.com"}, wantErr: ErrHeaderInjection},
		{name: "HostWithCRLF", cfg: Config{Host: "smtp.example.com\r\n"}, wantErr: ErrHeaderInjection},
		{name: "PortOutOfRange", cfg: Config{Host: "smtp.example.com", Port: 70000}, wantErr: ErrInvalidConfig},
		{name: "NegativePort", cfg: Config{Host: "smtp.example.com", Port: -1}, wantErr: ErrInvalidConfig},
		{name: "InvalidEncryption", cfg: Config{Host: "smtp.example.com", Encryption: "bogus"}, wantErr: ErrInvalidConfig},
		{name: "InvalidEncoding", cfg: Config{Host: "smtp.example.com", Encoding: "rot13"}, wantErr: ErrInvalidEncoding},
		{name: "InvalidAuthType", cfg: Config{Host: "smtp.example.com", AuthType: "oauth99"}, wantErr: ErrInvalidConfig},
		{name: "MissingCredsForPlain", cfg: Config{Host: "smtp.example.com", AuthType: AuthPlain}, wantErr: ErrInvalidConfig},
		{name: "MissingTokenForXOAuth2", cfg: Config{Host: "smtp.example.com", AuthType: AuthXOAuth2, Username: "alice"}, wantErr: ErrInvalidConfig},
		{name: "MissingUserForOAuthBearer", cfg: Config{Host: "smtp.example.com", AuthType: AuthOAuthBearer, Password: "tok"}, wantErr: ErrInvalidConfig},
		{name: "NegativeTimeout", cfg: Config{Host: "smtp.example.com", Timeout: -time.Second}, wantErr: ErrInvalidConfig},
		{name: "CRLFInLocalName", cfg: Config{Host: "smtp.example.com", LocalName: "bad\r\nname"}, wantErr: ErrHeaderInjection},
		{name: "SpaceInLocalName", cfg: Config{Host: "smtp.example.com", LocalName: "bad name"}, wantErr: ErrHeaderInjection},
		{name: "SpaceInCharset", cfg: Config{Host: "smtp.example.com", Charset: "UTF 8"}, wantErr: ErrHeaderInjection},
		{name: "CRLFInCharset", cfg: Config{Host: "smtp.example.com", Charset: "UTF-8\r\n"}, wantErr: ErrHeaderInjection},
		{name: "InvalidFrom", cfg: Config{Host: "smtp.example.com", From: "not-an-email"}, wantErr: ErrInvalidAddress},
	}

	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); !errors.Is(err, ErrInvalidConfig) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate() = %v, want ErrInvalidConfig & %v", err, tc.wantErr)
			}
			if _, err := New(tc.cfg); !errors.Is(err, tc.wantErr) {
				t.Fatalf("New() = %v, want %v", err, tc.wantErr)
			}
		})
	}

	if err := (Config{Host: "::1"}).Validate(); err != nil {
		t.Fatalf("expected bare IPv6 host ::1 to validate, got %v", err)
	}

	c1, err := NewClient(Config{Host: "smtp.example.com"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cfg1 := c1.Config()
	if cfg1.Port != 587 || cfg1.Encryption != EncryptionSTARTTLS || cfg1.Encoding != EncodingQuotedPrintable || cfg1.Charset != "UTF-8" || cfg1.Timeout != 30*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg1)
	}

	c2, err := New(Config{Host: "smtp.example.com", Encryption: EncryptionTLS})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c2.Config().Port != 465 {
		t.Fatalf("expected default port 465 for TLS, got %d", c2.Config().Port)
	}

	c3, err := New(Config{Host: "smtp.example.com", Port: 465})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c3.Config().Encryption != EncryptionTLS {
		t.Fatalf("expected EncryptionTLS inferred from port 465, got %s", c3.Config().Encryption)
	}

	c4, err := New(Config{Host: "smtp.example.com", Encryption: EncryptionNone})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c4.Config().Port != 25 {
		t.Fatalf("expected default port 25 for EncryptionNone, got %d", c4.Config().Port)
	}
}

func TestConfigPasswordRedaction(t *testing.T) {
	secret := "super-secret-password-123"
	cfg := Config{
		Host:     "smtp.example.com",
		Username: "alice",
		Password: secret,
	}

	if strings.Contains(cfg.String(), secret) {
		t.Fatalf("String() leaked password: %s", cfg.String())
	}
	if !strings.Contains(cfg.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in String(): %s", cfg.String())
	}
	if strings.Contains(fmt.Sprintf("%#v", cfg), secret) {
		t.Fatalf("GoString() leaked password: %#v", cfg)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Info("smtp config", "cfg", cfg)
	if strings.Contains(logBuf.String(), secret) {
		t.Fatalf("slog output leaked password: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in slog output: %s", logBuf.String())
	}

	emptyCfg := Config{Host: "smtp.example.com"}
	if strings.Contains(emptyCfg.String(), "[REDACTED]") {
		t.Fatalf("did not expect [REDACTED] when password is empty: %s", emptyCfg.String())
	}
}
