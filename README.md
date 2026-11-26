# gosmtp

[![CI](https://github.com/Morditux/gosmtp/actions/workflows/ci.yml/badge.svg)](https://github.com/Morditux/gosmtp/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Morditux/gosmtp.svg)](https://pkg.go.dev/github.com/Morditux/gosmtp)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Morditux/gosmtp)](go.mod)
[![Release](https://img.shields.io/github/v/release/Morditux/gosmtp)](https://github.com/Morditux/gosmtp/releases)
[![License: MIT](https://img.shields.io/github/license/Morditux/gosmtp)](LICENSE)

Zero-dependency Go library for sending emails over SMTP, initialized through a `Config` struct.

## Features

- Centralized client initialization via `Config` and `gosmtp.New(cfg)`
- Standard transport encryption protocols:
  - `EncryptionSTARTTLS` (`"starttls"`, default port `587`)
  - `EncryptionTLS` / `EncryptionSSL` (`"tls"` / `"ssl"`, implicit TLS / SMTPS, default port `465`)
  - `EncryptionNone` (`"none"`, unencrypted SMTP, default port `25`)
- Authentication mechanisms:
  - `AuthAuto` (negotiates the best server-advertised mechanism when `Username` or `Password` is set)
  - `AuthPlain`, `AuthLogin`, `AuthCRAMMD5`, `AuthXOAuth2`, `AuthOAuthBearer`, `AuthNone`, plus `CustomAuth` (`smtp.Auth`)
  - `AllowInsecureAuth` opt-in for trusted internal relays without TLS
- Full recipient support: `To`, `CC`, and `BCC` / `CCI` (blind carbon copy, included only in the SMTP `RCPT TO` envelope and strictly omitted from MIME headers)
- Separate SMTP `EnvelopeFrom` (VERP / Return-Path) and multi-address `Reply-To`
- Automatic `Message-ID` generation and threading headers (`In-Reply-To`, `References`)
- Configurable transfer encoding (`EncodingQuotedPrintable`, `EncodingBase64`, `Encoding8Bit`, `Encoding7Bit`) and charset (`Charset`, defaults to `"UTF-8"`) globally in `Config` or per `Message`
- Attachments from disk (`AttachFile`, `AttachInlineFile`), in-memory bytes (`Attach`, `AttachInline`), or `io.Reader` (`AttachReader`, `AttachInlineReader`) with RFC 2387 `multipart/related` layout for inline `Content-ID` assets
- Plain text (`Body`), HTML (`HTMLBody`), or combined (`multipart/alternative`) bodies
- Reusable SMTP sessions (`Dial` / `DialContext`), batch sending (`SendBatch`), and connectivity checks (`Ping`)
- Strict protection against header injection / bare CR-LF normalization, context cancellation propagation (`SendContext`), exported sentinel errors (`errors.Is`), and automatic `Password` redaction in `String()`, `GoString()`, and `slog.LogValuer`

## Installation

```bash
go get github.com/Morditux/gosmtp
```

## Quick Start

```go
package main

import (
	"context"
	"log"
	"time"

	"github.com/Morditux/gosmtp"
)

func main() {
	client, err := gosmtp.New(gosmtp.Config{
		Host:       "smtp.example.com",
		Port:       587,
		Username:   "user@example.com",
		Password:   "password",
		From:       "Sender <user@example.com>",
		Encryption: gosmtp.EncryptionSTARTTLS,
		AuthType:   gosmtp.AuthAuto,
		Encoding:   gosmtp.EncodingQuotedPrintable,
		Charset:    "UTF-8",
		Timeout:    15 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}

	msg := gosmtp.NewMessage().
		AddTo("recipient@example.com").
		AddCC("cc@example.com").
		AddCCI("hidden@example.com"). // or AddBCC(...)
		SetSubject("Monthly Report").
		SetBody("Hello,\n\nPlease find the report attached.").
		SetHTMLBody("<p>Hello,</p><p>Please find the report attached.</p>")

	if err := msg.AttachFile("report.pdf"); err != nil {
		log.Fatal(err)
	}

	if err := client.SendContext(context.Background(), msg); err != nil {
		log.Fatal(err)
	}
}
```

### Reusing a Session or Sending a Batch

```go
if err := client.SendBatch(ctx, msg1, msg2); err != nil {
	log.Fatal(err)
}

sess, err := client.DialContext(ctx)
if err != nil {
	log.Fatal(err)
}
defer sess.Close()

if err := sess.SendContext(ctx, msg1); err != nil {
	log.Fatal(err)
}
```

## Configuration

`Config` fields and defaults:

| Field | Default | Description |
| --- | --- | --- |
| `Host` | *(required)* | SMTP server hostname or IP address (without port) |
| `Port` | `587` / `465` / `25` | Derived from `Encryption` when `0` |
| `Encryption` | `EncryptionSTARTTLS` | `EncryptionSTARTTLS`, `EncryptionTLS`, `EncryptionSSL`, or `EncryptionNone` (inferred as `EncryptionTLS` for port `465`, `EncryptionNone` for port `25`) |
| `Username` / `Password` | `""` | Credentials or OAuth2 access token (`Password` for `AuthXOAuth2`/`AuthOAuthBearer`), redacted in logs/stringers |
| `AuthType` | `AuthAuto` | `AuthAuto` (negotiates advertised server mechanisms when `Username` or `Password` is set), `AuthNone`, `AuthPlain`, `AuthLogin`, `AuthCRAMMD5`, `AuthXOAuth2`, `AuthOAuthBearer` |
| `AllowInsecureAuth` | `false` | Allows `PLAIN`, `LOGIN`, `XOAUTH2`, and `OAUTHBEARER` over unencrypted non-localhost connections |
| `CustomAuth` | `nil` | Custom `smtp.Auth` implementation (takes precedence over `AuthType`) |
| `From` | `""` | Default sender address when `Message.From` is empty |
| `Encoding` | `EncodingQuotedPrintable` | `EncodingQuotedPrintable`, `EncodingBase64`, `Encoding8Bit`, `Encoding7Bit` |
| `Charset` | `"UTF-8"` | Default MIME character set |
| `TLSConfig` | `nil` | Custom `*tls.Config` (cloned before use; minimum TLS 1.2 enforced if unset) |
| `InsecureSkipVerify` | `false` | Skips TLS certificate verification when `true` |
| `Timeout` | `30s` | Connection and operation deadline (must not be negative) |
| `LocalName` | `"localhost"` | Hostname sent in `EHLO`/`HELO` |

## Testing

```bash
go test -v -race ./...
go test -fuzz=FuzzBuild -fuzztime=5s ./...
go vet ./...
```

## License

This project is licensed under the [MIT License](LICENSE).
