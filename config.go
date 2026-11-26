// Package gosmtp provides a zero-dependency SMTP client for sending MIME emails
// with STARTTLS, implicit TLS/SSL, authentication, custom encodings, CC/CCI/BCC
// recipients, and file or inline attachments.
package gosmtp

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Encryption defines the transport encryption protocol used for the SMTP connection.
type Encryption string

const (
	// EncryptionNone uses an unencrypted plain SMTP connection (default port 25).
	EncryptionNone Encryption = "none"
	// EncryptionSTARTTLS upgrades a plain SMTP connection using STARTTLS (default port 587).
	EncryptionSTARTTLS Encryption = "starttls"
	// EncryptionTLS uses implicit TLS (SMTPS) from the start of the connection (default port 465).
	EncryptionTLS Encryption = "tls"
	// EncryptionSSL is an alias for EncryptionTLS (default port 465).
	EncryptionSSL Encryption = "ssl"
)

// AuthType defines the SMTP authentication mechanism.
type AuthType string

const (
	// AuthAuto negotiates a compatible mechanism advertised by the server when credentials are set.
	AuthAuto AuthType = ""
	// AuthNone disables SMTP authentication.
	AuthNone AuthType = "none"
	// AuthPlain uses the PLAIN SASL mechanism.
	AuthPlain AuthType = "plain"
	// AuthLogin uses the LOGIN SASL mechanism.
	AuthLogin AuthType = "login"
	// AuthCRAMMD5 uses the CRAM-MD5 SASL mechanism.
	AuthCRAMMD5 AuthType = "cram-md5"
	// AuthXOAuth2 uses the XOAUTH2 SASL mechanism (Password holds the OAuth2 access token).
	AuthXOAuth2 AuthType = "xoauth2"
	// AuthOAuthBearer uses the RFC 7628 OAUTHBEARER SASL mechanism (Password holds the OAuth2 access token).
	AuthOAuthBearer AuthType = "oauthbearer"
)

// Encoding defines the MIME Content-Transfer-Encoding for message bodies.
type Encoding string

const (
	// EncodingQuotedPrintable uses quoted-printable encoding (default).
	EncodingQuotedPrintable Encoding = "quoted-printable"
	// EncodingBase64 uses base64 encoding wrapped at 76 characters.
	EncodingBase64 Encoding = "base64"
	// Encoding8Bit uses 8bit transfer encoding without re-encoding UTF-8 bytes.
	Encoding8Bit Encoding = "8bit"
	// Encoding7Bit uses 7bit ASCII transfer encoding.
	Encoding7Bit Encoding = "7bit"
)

// ContentType defines the MIME media type for a single-part message body.
type ContentType string

const (
	// ContentTypeTextPlain sets the body content type to text/plain (default).
	ContentTypeTextPlain ContentType = "text/plain"
	// ContentTypeTextHTML sets the body content type to text/html.
	ContentTypeTextHTML ContentType = "text/html"
)

// Config holds the SMTP client configuration used to initialize a Client.
type Config struct {
	Host               string
	Port               int
	Username           string
	Password           string
	From               string
	Encryption         Encryption
	AuthType           AuthType
	AllowInsecureAuth  bool
	CustomAuth         smtp.Auth
	Encoding           Encoding
	Charset            string
	TLSConfig          *tls.Config
	InsecureSkipVerify bool
	Timeout            time.Duration
	LocalName          string
}

// Validate checks that the configuration is valid without modifying the receiver.
func (c Config) Validate() error {
	copyCfg := c
	return copyCfg.normalizeAndValidate()
}

// String returns a human-readable representation of Config with Password redacted.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{Host:%q Port:%d Username:%q Password:%q From:%q Encryption:%q AuthType:%q AllowInsecureAuth:%t CustomAuth:%t Encoding:%q Charset:%q InsecureSkipVerify:%t Timeout:%s LocalName:%q}",
		c.Host, c.Port, c.Username, redactedPassword(c.Password), c.From, c.Encryption, c.AuthType,
		c.AllowInsecureAuth, c.CustomAuth != nil, c.Encoding, c.Charset, c.InsecureSkipVerify, c.Timeout, c.LocalName,
	)
}

// GoString implements fmt.GoStringer so %#v also redacts Password.
func (c Config) GoString() string {
	return "gosmtp." + c.String()
}

// LogValue implements slog.LogValuer so structured logs automatically redact Password.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("host", c.Host),
		slog.Int("port", c.Port),
		slog.String("username", c.Username),
		slog.String("password", redactedPassword(c.Password)),
		slog.String("from", c.From),
		slog.String("encryption", string(c.Encryption)),
		slog.String("auth_type", string(c.AuthType)),
		slog.Bool("allow_insecure_auth", c.AllowInsecureAuth),
		slog.Bool("custom_auth", c.CustomAuth != nil),
		slog.String("encoding", string(c.Encoding)),
		slog.String("charset", c.Charset),
		slog.Bool("insecure_skip_verify", c.InsecureSkipVerify),
		slog.Duration("timeout", c.Timeout),
		slog.String("local_name", c.LocalName),
	)
}

func redactedPassword(p string) string {
	if p == "" {
		return ""
	}
	return "[REDACTED]"
}

// normalizeAndValidate applies defaults to empty fields and validates all settings.
func (c *Config) normalizeAndValidate() error {
	if containsControlChar(c.Host) {
		return fmt.Errorf("%w: %w: Host must not contain control characters", ErrInvalidConfig, ErrHeaderInjection)
	}
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		return fmt.Errorf("%w: Host is required", ErrInvalidConfig)
	}
	if strings.ContainsAny(c.Host, " \t") {
		return fmt.Errorf("%w: %w: Host must not contain whitespace", ErrInvalidConfig, ErrHeaderInjection)
	}
	if _, _, err := net.SplitHostPort(c.Host); err == nil {
		return fmt.Errorf("%w: Host %q must not include a port (use Config.Port instead)", ErrInvalidConfig, c.Host)
	}

	c.Encryption = Encryption(strings.ToLower(strings.TrimSpace(string(c.Encryption))))
	if c.Encryption == "" {
		switch c.Port {
		case 465:
			c.Encryption = EncryptionTLS
		case 25:
			c.Encryption = EncryptionNone
		default:
			c.Encryption = EncryptionSTARTTLS
		}
	}

	switch c.Encryption {
	case EncryptionNone, EncryptionSTARTTLS, EncryptionTLS, EncryptionSSL:
	default:
		return fmt.Errorf("%w: invalid Encryption %q", ErrInvalidConfig, c.Encryption)
	}

	if c.Port == 0 {
		switch c.Encryption {
		case EncryptionTLS, EncryptionSSL:
			c.Port = 465
		case EncryptionNone:
			c.Port = 25
		default:
			c.Port = 587
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("%w: invalid Port %d (must be between 1 and 65535)", ErrInvalidConfig, c.Port)
	}

	c.AuthType = AuthType(strings.ToLower(strings.TrimSpace(string(c.AuthType))))
	switch c.AuthType {
	case AuthAuto, AuthNone, AuthPlain, AuthLogin, AuthCRAMMD5, AuthXOAuth2, AuthOAuthBearer:
	default:
		return fmt.Errorf("%w: invalid AuthType %q", ErrInvalidConfig, c.AuthType)
	}

	if c.CustomAuth == nil {
		if c.AuthType != AuthAuto && c.AuthType != AuthNone && c.Username == "" && c.Password == "" {
			return fmt.Errorf("%w: AuthType %q requires Username or Password", ErrInvalidConfig, c.AuthType)
		}
		if (c.AuthType == AuthXOAuth2 || c.AuthType == AuthOAuthBearer) && (c.Username == "" || c.Password == "") {
			return fmt.Errorf("%w: AuthType %q requires both Username and Password (access token)", ErrInvalidConfig, c.AuthType)
		}
	}

	c.Encoding = Encoding(strings.ToLower(strings.TrimSpace(string(c.Encoding))))
	if c.Encoding == "" {
		c.Encoding = EncodingQuotedPrintable
	}
	switch c.Encoding {
	case EncodingQuotedPrintable, EncodingBase64, Encoding8Bit, Encoding7Bit:
	default:
		return fmt.Errorf("%w: %w: %q", ErrInvalidConfig, ErrInvalidEncoding, c.Encoding)
	}

	if containsControlChar(c.Charset) {
		return fmt.Errorf("%w: %w: Charset must not contain control characters", ErrInvalidConfig, ErrHeaderInjection)
	}
	c.Charset = strings.TrimSpace(c.Charset)
	if c.Charset == "" {
		c.Charset = "UTF-8"
	}
	if strings.ContainsAny(c.Charset, " \t") {
		return fmt.Errorf("%w: %w: Charset must not contain whitespace", ErrInvalidConfig, ErrHeaderInjection)
	}

	if c.Timeout < 0 {
		return fmt.Errorf("%w: Timeout %s must not be negative", ErrInvalidConfig, c.Timeout)
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}

	if containsControlChar(c.LocalName) {
		return fmt.Errorf("%w: %w: LocalName must not contain control characters", ErrInvalidConfig, ErrHeaderInjection)
	}
	c.LocalName = strings.TrimSpace(c.LocalName)
	if c.LocalName == "" {
		c.LocalName = "localhost"
	}
	if strings.ContainsAny(c.LocalName, " \t") {
		return fmt.Errorf("%w: %w: LocalName must not contain whitespace", ErrInvalidConfig, ErrHeaderInjection)
	}

	if containsControlChar(c.From) {
		return fmt.Errorf("%w: %w: Config.From must not contain control characters", ErrInvalidConfig, ErrHeaderInjection)
	}
	c.From = strings.TrimSpace(c.From)
	if c.From != "" {
		if _, err := extractEmail(c.From); err != nil {
			return fmt.Errorf("%w: invalid Config.From address: %w", ErrInvalidConfig, err)
		}
	}

	return nil
}

// buildTLSConfig constructs the effective *tls.Config for the client.
func (c Config) buildTLSConfig() *tls.Config {
	var tlsCfg *tls.Config
	if c.TLSConfig != nil {
		tlsCfg = c.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = c.Host
	}
	if c.InsecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	return tlsCfg
}
