package gosmtp

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type errReader struct{}

func (errReader) Read(_ []byte) (int, error) {
	return 0, errors.New("boom")
}

func TestToCCAndCCIBCCRecipients(t *testing.T) {
	srv, pool, port := startMockSMTPServer(t, false, true, nil, "", "")
	client, err := New(Config{
		Host:       "127.0.0.1",
		Port:       port,
		From:       "Expéditeur <sender@example.com>",
		Encryption: EncryptionSTARTTLS,
		TLSConfig:  cCertPoolTLS(pool),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	fixedDate := time.Date(2026, 5, 1, 10, 30, 0, 0, time.UTC)
	msg := NewMessage().
		AddTo("To One <to1@example.com>", "to2@example.com").
		AddCC("cc1@example.com", "CC Two <cc2@example.com>").
		AddCCI("cci1@example.com", "to1@example.com").
		SetBCC("bcc1@example.com").
		SetReplyTo("reply1@example.com").
		AddReplyTo("Réponse Deux <reply2@example.com>").
		SetInReplyTo("parent-123@example.com").
		SetReferences("<root-1@example.com>").
		AddReferences("parent-123@example.com").
		SetDate(fixedDate).
		SetContentType("text/plain").
		SetSubject("Test CC et CCI").
		SetBody("Contenu confidentiel")

	if err := client.Send(msg); err != nil {
		t.Fatalf("Send: %v", err)
	}

	msgs := srv.messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 captured message, got %d", len(msgs))
	}

	got := msgs[0]
	if got.From != "sender@example.com" {
		t.Fatalf("unexpected envelope From: %q", got.From)
	}
	wantRcpts := []string{
		"to1@example.com",
		"to2@example.com",
		"cc1@example.com",
		"cc2@example.com",
		"cci1@example.com",
		"bcc1@example.com",
	}
	if !slices.Equal(got.Recipients, wantRcpts) {
		t.Fatalf("envelope recipients mismatch:\ngot:  %v\nwant: %v", got.Recipients, wantRcpts)
	}

	rawStr := string(got.RawData)
	if strings.Contains(rawStr, "cci1@example.com") || strings.Contains(rawStr, "bcc1@example.com") {
		t.Fatalf("CCI/BCC addresses leaked into message payload:\n%s", rawStr)
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(got.RawData))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	if parsed.Header.Get("Bcc") != "" || parsed.Header.Get("Cci") != "" {
		t.Fatal("Bcc or Cci header must not be present")
	}
	if msgID := parsed.Header.Get("Message-ID"); !strings.HasPrefix(msgID, "<") || !strings.HasSuffix(msgID, "@example.com>") {
		t.Fatalf("unexpected auto Message-ID: %q", msgID)
	}
	if parsed.Header.Get("In-Reply-To") != "<parent-123@example.com>" {
		t.Fatalf("unexpected In-Reply-To: %q", parsed.Header.Get("In-Reply-To"))
	}
	if parsed.Header.Get("References") != "<root-1@example.com> <parent-123@example.com>" {
		t.Fatalf("unexpected References: %q", parsed.Header.Get("References"))
	}
	if parsed.Header.Get("Date") != fixedDate.Format(time.RFC1123Z) {
		t.Fatalf("unexpected Date: %q", parsed.Header.Get("Date"))
	}
	replyTo := parsed.Header.Get("Reply-To")
	if !strings.Contains(replyTo, "reply1@example.com") || !strings.Contains(replyTo, "reply2@example.com") {
		t.Fatalf("unexpected Reply-To header: %q", replyTo)
	}
}

func TestHTMLOnlyAndMultipartAlternativeWithoutAttachments(t *testing.T) {
	t.Run("HTMLOnly", func(t *testing.T) {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject("HTML only").
			SetHTMLBody("<p>Hello</p>")

		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadMessage: %v", err)
		}
		mt, _, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
		if err != nil || mt != "text/html" {
			t.Fatalf("expected text/html, got %q (%v)", mt, err)
		}
	})

	t.Run("AlternativeWithoutAttachments", func(t *testing.T) {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetMessageID("custom-id-42@example.com").
			SetSubject("Plain + HTML").
			SetBody("Hello plain").
			SetHTMLBody("<p>Hello HTML</p>")

		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadMessage: %v", err)
		}
		if parsed.Header.Get("Message-ID") != "<custom-id-42@example.com>" {
			t.Fatalf("unexpected Message-ID: %q", parsed.Header.Get("Message-ID"))
		}

		mt, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/alternative" {
			t.Fatalf("expected multipart/alternative, got %q (%v)", mt, err)
		}

		mr := multipart.NewReader(parsed.Body, params["boundary"])
		p1, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 1: %v", err)
		}
		if mt1, _, _ := mime.ParseMediaType(p1.Header.Get("Content-Type")); mt1 != "text/plain" {
			t.Fatalf("expected part 1 text/plain, got %q", mt1)
		}
		b1, _ := io.ReadAll(quotedprintable.NewReader(p1))
		if string(b1) != "Hello plain" {
			t.Fatalf("unexpected plain body: %q", string(b1))
		}

		p2, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 2: %v", err)
		}
		if mt2, _, _ := mime.ParseMediaType(p2.Header.Get("Content-Type")); mt2 != "text/html" {
			t.Fatalf("expected part 2 text/html, got %q", mt2)
		}
		b2, _ := io.ReadAll(quotedprintable.NewReader(p2))
		if string(b2) != "<p>Hello HTML</p>" {
			t.Fatalf("unexpected html body: %q", string(b2))
		}

		if _, err := mr.NextPart(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF, got %v", err)
		}
	})
}

func TestInlineAttachmentsMultipartRelated(t *testing.T) {
	inlineData := []byte("<svg><circle r='5'/></svg>")

	t.Run("SingleHTMLWithInline", func(t *testing.T) {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject("Inline only").
			SetHTMLBody(`<img src="cid:logo1"/>`)
		if err := msg.AttachInlineReader("logo.svg", bytes.NewReader(inlineData), "image/svg+xml", "logo1"); err != nil {
			t.Fatalf("AttachInlineReader: %v", err)
		}

		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadMessage: %v", err)
		}
		mt, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/related" {
			t.Fatalf("expected multipart/related, got %q (%v)", mt, err)
		}
		mr := multipart.NewReader(parsed.Body, params["boundary"])
		p1, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 1: %v", err)
		}
		if pmt, _, _ := mime.ParseMediaType(p1.Header.Get("Content-Type")); pmt != "text/html" {
			t.Fatalf("expected text/html, got %q", pmt)
		}
		p2, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 2: %v", err)
		}
		if p2.Header.Get("Content-ID") != "<logo1>" {
			t.Fatalf("expected Content-ID <logo1>, got %q", p2.Header.Get("Content-ID"))
		}
	})

	t.Run("AlternativeWithInline", func(t *testing.T) {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject("Alt + inline").
			SetBody("Plain").
			SetHTMLBody(`<img src="cid:logo1"/>`)
		if err := msg.AttachInline("logo.svg", inlineData, "image/svg+xml", "logo1"); err != nil {
			t.Fatalf("AttachInline: %v", err)
		}

		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadMessage: %v", err)
		}
		mt, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/alternative" {
			t.Fatalf("expected multipart/alternative, got %q (%v)", mt, err)
		}
		mr := multipart.NewReader(parsed.Body, params["boundary"])
		p1, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 1: %v", err)
		}
		if pmt, _, _ := mime.ParseMediaType(p1.Header.Get("Content-Type")); pmt != "text/plain" {
			t.Fatalf("expected text/plain, got %q", pmt)
		}
		p2, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 2: %v", err)
		}
		relType, relParams, err := mime.ParseMediaType(p2.Header.Get("Content-Type"))
		if err != nil || relType != "multipart/related" {
			t.Fatalf("expected nested multipart/related, got %q (%v)", relType, err)
		}
		relReader := multipart.NewReader(p2, relParams["boundary"])
		rp1, err := relReader.NextPart()
		if err != nil {
			t.Fatalf("rel NextPart 1: %v", err)
		}
		if rpmt, _, _ := mime.ParseMediaType(rp1.Header.Get("Content-Type")); rpmt != "text/html" {
			t.Fatalf("expected text/html inside related, got %q", rpmt)
		}
		rp2, err := relReader.NextPart()
		if err != nil {
			t.Fatalf("rel NextPart 2: %v", err)
		}
		if rp2.Header.Get("Content-ID") != "<logo1>" {
			t.Fatalf("expected <logo1>, got %q", rp2.Header.Get("Content-ID"))
		}
	})

	t.Run("MixedWithAlternativeAndRelated", func(t *testing.T) {
		tmpDir := t.TempDir()
		diskPath := filepath.Join(tmpDir, "rapport.txt")
		diskData := []byte("Contenu du rapport sur disque.\nLigne 2.")
		if err := os.WriteFile(diskPath, diskData, 0o600); err != nil {
			t.Fatalf("write temp file: %v", err)
		}
		inlinePath := filepath.Join(tmpDir, "badge.svg")
		if err := os.WriteFile(inlinePath, inlineData, 0o600); err != nil {
			t.Fatalf("write inline temp file: %v", err)
		}

		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject("Mixed + Alt + Related").
			SetBody("Version texte").
			SetHTMLBody(`<p>HTML <img src="cid:badge1"/></p>`).
			SetHeader("X-Custom-Tag", "gosmtp-test")

		if err := msg.AttachFile(diskPath); err != nil {
			t.Fatalf("AttachFile: %v", err)
		}
		if err := msg.AttachInlineFile(inlinePath, "badge1"); err != nil {
			t.Fatalf("AttachInlineFile: %v", err)
		}

		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadMessage: %v", err)
		}
		if parsed.Header.Get("X-Custom-Tag") != "gosmtp-test" {
			t.Fatalf("expected X-Custom-Tag, got %q", parsed.Header.Get("X-Custom-Tag"))
		}

		mt, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/mixed" {
			t.Fatalf("expected multipart/mixed, got %q (%v)", mt, err)
		}
		mixedReader := multipart.NewReader(parsed.Body, params["boundary"])

		bodyPart, err := mixedReader.NextPart()
		if err != nil {
			t.Fatalf("mixed NextPart 1: %v", err)
		}
		altType, altParams, err := mime.ParseMediaType(bodyPart.Header.Get("Content-Type"))
		if err != nil || altType != "multipart/alternative" {
			t.Fatalf("expected multipart/alternative, got %q (%v)", altType, err)
		}
		altReader := multipart.NewReader(bodyPart, altParams["boundary"])
		if _, err := altReader.NextPart(); err != nil {
			t.Fatalf("alt plain part: %v", err)
		}
		relPart, err := altReader.NextPart()
		if err != nil {
			t.Fatalf("alt related part: %v", err)
		}
		relType, relParams, err := mime.ParseMediaType(relPart.Header.Get("Content-Type"))
		if err != nil || relType != "multipart/related" {
			t.Fatalf("expected multipart/related, got %q (%v)", relType, err)
		}
		relReader := multipart.NewReader(relPart, relParams["boundary"])
		if _, err := relReader.NextPart(); err != nil {
			t.Fatalf("related html part: %v", err)
		}
		inlinePart, err := relReader.NextPart()
		if err != nil {
			t.Fatalf("related inline part: %v", err)
		}
		if inlinePart.Header.Get("Content-ID") != "<badge1>" {
			t.Fatalf("expected <badge1>, got %q", inlinePart.Header.Get("Content-ID"))
		}

		attPart, err := mixedReader.NextPart()
		if err != nil {
			t.Fatalf("mixed NextPart 2: %v", err)
		}
		disp, dispParams, err := mime.ParseMediaType(attPart.Header.Get("Content-Disposition"))
		if err != nil || disp != "attachment" || dispParams["filename"] != "rapport.txt" {
			t.Fatalf("unexpected regular attachment disposition=%q params=%v err=%v", disp, dispParams, err)
		}
		b64Bytes, _ := io.ReadAll(attPart)
		dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(b64Bytes), "\r\n", ""))
		if err != nil || !bytes.Equal(dec, diskData) {
			t.Fatalf("attachment content mismatch: dec=%q err=%v", dec, err)
		}
	})

	t.Run("MixedWithAlternativeNoInline", func(t *testing.T) {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject("Mixed + Alt").
			SetBody("Plain").
			SetHTMLBody("<p>HTML</p>")
		if err := msg.Attach("note.txt", []byte("hi"), "text/plain"); err != nil {
			t.Fatalf("Attach: %v", err)
		}
		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadMessage: %v", err)
		}
		mt, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/mixed" {
			t.Fatalf("expected multipart/mixed, got %q (%v)", mt, err)
		}
		mr := multipart.NewReader(parsed.Body, params["boundary"])
		p1, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 1: %v", err)
		}
		if amt, _, _ := mime.ParseMediaType(p1.Header.Get("Content-Type")); amt != "multipart/alternative" {
			t.Fatalf("expected multipart/alternative, got %q", amt)
		}
		p2, err := mr.NextPart()
		if err != nil {
			t.Fatalf("NextPart 2: %v", err)
		}
		if disp, _, _ := mime.ParseMediaType(p2.Header.Get("Content-Disposition")); disp != "attachment" {
			t.Fatalf("expected attachment, got %q", disp)
		}
	})
}

func TestEncodingsAndCharset(t *testing.T) {
	utf8Text := "Bonjour à tous, voici des accents : éèêë ç € œuf !"
	asciiText := "Hello pure ASCII 7bit body\nLine 2."

	tests := []struct {
		name     string
		encoding Encoding
		charset  string
		body     string
		subject  string
	}{
		{
			name:     "QuotedPrintable UTF-8",
			encoding: EncodingQuotedPrintable,
			charset:  "UTF-8",
			body:     utf8Text,
			subject:  "Sujet accentué €",
		},
		{
			name:     "Base64 UTF-8",
			encoding: EncodingBase64,
			charset:  "UTF-8",
			body:     utf8Text,
			subject:  "Sujet en Base64 éà",
		},
		{
			name:     "8Bit ISO-8859-1",
			encoding: Encoding8Bit,
			charset:  "ISO-8859-1",
			body:     "Texte ISO-8859-1 \xe9\xe0",
			subject:  "Sujet 8bit",
		},
		{
			name:     "7Bit ASCII",
			encoding: Encoding7Bit,
			charset:  "US-ASCII",
			body:     asciiText,
			subject:  "Plain 7bit subject",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, port := startMockSMTPServer(t, false, false, nil, "", "")
			client, err := New(Config{
				Host:       "127.0.0.1",
				Port:       port,
				From:       "sender@example.com",
				Encryption: EncryptionNone,
				Encoding:   tc.encoding,
				Charset:    tc.charset,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			msg := NewMessage().
				AddTo("dest@example.com").
				SetSubject(tc.subject).
				SetBody(tc.body)

			if err := client.Send(msg); err != nil {
				t.Fatalf("Send: %v", err)
			}

			msgs := srv.messages()
			if len(msgs) != 1 {
				t.Fatalf("expected 1 message, got %d", len(msgs))
			}

			parsed, err := mail.ReadMessage(bytes.NewReader(msgs[0].RawData))
			if err != nil {
				t.Fatalf("mail.ReadMessage: %v", err)
			}
			if gotCTE := strings.ToLower(parsed.Header.Get("Content-Transfer-Encoding")); gotCTE != string(tc.encoding) {
				t.Fatalf("expected Content-Transfer-Encoding %q, got %q", tc.encoding, gotCTE)
			}
			_, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
			if err != nil {
				t.Fatalf("ParseMediaType: %v", err)
			}
			if !strings.EqualFold(params["charset"], tc.charset) {
				t.Fatalf("expected charset %q, got %q", tc.charset, params["charset"])
			}

			rawBody, err := io.ReadAll(parsed.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}

			switch tc.encoding {
			case EncodingQuotedPrintable:
				dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(rawBody)))
				if err != nil {
					t.Fatalf("decode qp: %v", err)
				}
				got := strings.TrimSuffix(string(dec), "\n")
				if got != tc.body {
					t.Fatalf("qp body mismatch: got %q, want %q", got, tc.body)
				}
			case EncodingBase64:
				dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(rawBody), "\r\n", ""))
				if err != nil {
					t.Fatalf("decode base64: %v", err)
				}
				if string(dec) != tc.body {
					t.Fatalf("base64 body mismatch: got %q, want %q", string(dec), tc.body)
				}
				if !strings.Contains(parsed.Header.Get("Subject"), "=?utf-8?b?") &&
					!strings.Contains(parsed.Header.Get("Subject"), "=?utf-8?B?") {
					t.Fatalf("expected RFC2047 UTF-8 B-encoded subject, got %q", parsed.Header.Get("Subject"))
				}
			case Encoding8Bit, Encoding7Bit:
				normalized := strings.TrimSuffix(strings.ReplaceAll(string(rawBody), "\r\n", "\n"), "\n")
				if normalized != tc.body {
					t.Fatalf("body mismatch: got %q, want %q", normalized, tc.body)
				}
			}
		})
	}

	t.Run("7BitRejectsNonASCII", func(t *testing.T) {
		msg := NewMessage().
			SetFrom("a@example.com").
			AddTo("b@example.com").
			SetEncoding(Encoding7Bit).
			SetBody("accent é")
		if _, err := msg.Build("", EncodingQuotedPrintable, "UTF-8"); !errors.Is(err, ErrInvalidEncoding) {
			t.Fatalf("expected ErrInvalidEncoding for non-ASCII content with 7bit, got %v", err)
		}
	})
}

func TestBareCRAndLFNormalized(t *testing.T) {
	in := []byte("a\rb\nc\r\nd\r\r\ne")
	got := string(normalizeCRLFBytes(in))
	want := "a\r\nb\r\nc\r\nd\r\n\r\ne"
	if got != want {
		t.Fatalf("normalizeCRLFBytes = %q, want %q", got, want)
	}
}

func TestLineLengthLimitFor7BitAnd8Bit(t *testing.T) {
	tooLong := strings.Repeat("a", 999)
	for _, enc := range []Encoding{Encoding7Bit, Encoding8Bit} {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetEncoding(enc).
			SetSubject("Line length").
			SetBody(tooLong)
		if _, err := msg.Build("", EncodingQuotedPrintable, "UTF-8"); !errors.Is(err, ErrLineTooLong) {
			t.Fatalf("expected ErrLineTooLong for >998 byte line with %s encoding, got %v", enc, err)
		}
	}

	exactly998 := strings.Repeat("a", 998)
	for _, enc := range []Encoding{Encoding7Bit, Encoding8Bit} {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetEncoding(enc).
			SetSubject("Line length ok").
			SetBody(exactly998 + "\n" + exactly998)
		if _, err := msg.Build("", EncodingQuotedPrintable, "UTF-8"); err != nil {
			t.Fatalf("unexpected error for 998-byte lines with %s encoding: %v", enc, err)
		}
	}
}

func TestBase64LineWrapping(t *testing.T) {
	data := bytes.Repeat([]byte("A"), 200)
	encoded := encodeBase64Wrapped(data)
	scanner := bufio.NewScanner(bytes.NewReader(encoded))
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) > 76 {
			t.Fatalf("base64 line exceeds 76 chars: %d", len(line))
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scanner error: %v", err)
	}
}

func TestAddressDisplayNameEncoding(t *testing.T) {
	msg := NewMessage().
		SetFrom("Éléonore <eleonore@example.com>").
		AddTo("François <francois@example.com>").
		SetReplyTo("Réponse <reply@example.com>").
		SetEncoding(EncodingBase64).
		SetCharset("ISO-8859-1").
		SetSubject("Sujet Éléonore").
		SetBody("Body")

	raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}

	dec := new(mime.WordDecoder)
	for hdr, wantName := range map[string]string{
		"From":     "Éléonore",
		"To":       "François",
		"Reply-To": "Réponse",
		"Subject":  "Sujet Éléonore",
	} {
		val := parsed.Header.Get(hdr)
		decoded, err := dec.DecodeHeader(val)
		if err != nil {
			t.Fatalf("DecodeHeader(%s=%q): %v", hdr, val, err)
		}
		if !strings.Contains(decoded, wantName) {
			t.Fatalf("expected %s decoded header to contain %q, got %q (raw=%q)", hdr, wantName, decoded, val)
		}
	}
}

func TestLongASCIISubjectWrapping(t *testing.T) {
	for _, subj := range []string{
		strings.Repeat("word ", 220),
		strings.Repeat("x", 950),
	} {
		msg := NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject(subj).
			SetBody("Body")
		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		for _, line := range strings.Split(string(raw), "\r\n") {
			if len(line) > 998 {
				t.Fatalf("header/body line exceeds 998 bytes: %d", len(line))
			}
		}
	}
}

func TestAttachmentUTF8FilenameAndEdgeCases(t *testing.T) {
	msg := NewMessage().
		SetFrom("sender@example.com").
		AddTo("dest@example.com").
		SetSubject("UTF-8 attachment").
		SetBody("See attached")

	content := []byte("héllo")
	if err := msg.Attach("résumé 2026.txt", content, "text/plain; charset=utf-8"); err != nil {
		t.Fatalf("Attach: %v", err)
	}

	raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	_, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("ParseMediaType: %v", err)
	}
	mr := multipart.NewReader(parsed.Body, params["boundary"])

	if _, err := mr.NextPart(); err != nil {
		t.Fatalf("NextPart body: %v", err)
	}
	attPart, err := mr.NextPart()
	if err != nil {
		t.Fatalf("NextPart attachment: %v", err)
	}

	ct, ctParams, err := mime.ParseMediaType(attPart.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("ParseMediaType attachment Content-Type: %v", err)
	}
	if ct != "text/plain" || ctParams["charset"] != "utf-8" || ctParams["name"] != "résumé 2026.txt" {
		t.Fatalf("unexpected attachment Content-Type %q params=%v", ct, ctParams)
	}

	disp, dispParams, err := mime.ParseMediaType(attPart.Header.Get("Content-Disposition"))
	if err != nil {
		t.Fatalf("ParseMediaType attachment Content-Disposition: %v", err)
	}
	if disp != "attachment" || dispParams["filename"] != "résumé 2026.txt" {
		t.Fatalf("unexpected attachment Content-Disposition %q params=%v", disp, dispParams)
	}

	// Error paths
	if err := msg.AttachFile(""); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("expected ErrInvalidAttachment for empty path, got %v", err)
	}
	if err := msg.AttachFile("/nonexistent/file.txt"); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("expected ErrInvalidAttachment for missing file, got %v", err)
	}
	if err := msg.AttachReader("a.txt", nil, "text/plain"); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("expected ErrInvalidAttachment for nil reader, got %v", err)
	}
	if err := msg.AttachReader("a.txt", errReader{}, "text/plain"); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("expected ErrInvalidAttachment for failing reader, got %v", err)
	}
	if err := msg.Attach("a.txt", []byte("x"), "invalid media type///"); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("expected ErrInvalidAttachment for invalid content type, got %v", err)
	}
	if err := msg.AttachInline("a.png", []byte("x"), "image/png", "<>"); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("expected ErrInvalidAttachment for empty Content-ID <>, got %v", err)
	}
	if err := msg.Attach("evil\r\n.txt", []byte("x"), "text/plain"); !errors.Is(err, ErrHeaderInjection) {
		t.Fatalf("expected ErrHeaderInjection for CRLF filename, got %v", err)
	}
}

func TestHeaderInjectionAndCustomHeaderValidation(t *testing.T) {
	validBase := func() *Message {
		return NewMessage().
			SetFrom("sender@example.com").
			AddTo("dest@example.com").
			SetSubject("Hello").
			SetBody("Body")
	}

	invalidCases := []struct {
		name string
		make func() *Message
	}{
		{name: "SubjectCRLF", make: func() *Message { return validBase().SetSubject("Hi\r\nBcc: evil@example.com") }},
		{name: "FromCRLF", make: func() *Message { return validBase().SetFrom("sender@example.com\r\nX-Evil: 1") }},
		{name: "ToCRLF", make: func() *Message { return validBase().SetTo("dest@example.com\nX-Evil: 1") }},
		{name: "CCCRLF", make: func() *Message { return validBase().SetCC("cc@example.com\rX-Evil: 1") }},
		{name: "CCICRLF", make: func() *Message { return validBase().SetCCI("cci@example.com\r\nX-Evil: 1") }},
		{name: "CustomHeaderKeyCRLF", make: func() *Message { return validBase().SetHeader("X-Test\r\nEvil", "val") }},
		{name: "CustomHeaderKeySpaces", make: func() *Message { return validBase().SetHeader(" X-Test ", "val") }},
		{name: "CustomHeaderKeyColon", make: func() *Message { return validBase().SetHeader("X-Test:Bad", "val") }},
		{name: "CustomHeaderValueCRLF", make: func() *Message { return validBase().SetHeader("X-Test", "val\r\nBcc: evil@example.com") }},
		{name: "CustomHeaderValueNUL", make: func() *Message { return validBase().SetHeader("X-Test", "val\x00bad") }},
		{name: "CustomHeaderCaseDuplicate", make: func() *Message { return validBase().SetHeader("X-Tag", "1").SetHeader("x-tag", "2") }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.make().Build("", EncodingQuotedPrintable, "UTF-8"); !errors.Is(err, ErrHeaderInjection) {
				t.Fatalf("expected ErrHeaderInjection for %s, got %v", tc.name, err)
			}
		})
	}

	reserved := []string{
		"Date", "From", "To", "Cc", "Bcc", "Cci", "Reply-To",
		"Subject", "Message-ID", "In-Reply-To", "References",
		"MIME-Version", "Content-Type", "Content-Transfer-Encoding",
		"from", "content-type",
	}
	for _, h := range reserved {
		msg := validBase().SetHeader(h, "override")
		if _, err := msg.Build("", EncodingQuotedPrintable, "UTF-8"); !errors.Is(err, ErrHeaderInjection) {
			t.Fatalf("expected ErrHeaderInjection for reserved custom header %q, got %v", h, err)
		}
	}

	// Non-ASCII custom header value should be RFC 2047 encoded cleanly.
	msg := validBase().SetHeader("X-Greeting", "Bonjour Éléonore")
	raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
	if err != nil {
		t.Fatalf("Build non-ASCII custom header: %v", err)
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	dec, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("X-Greeting"))
	if err != nil || dec != "Bonjour Éléonore" {
		t.Fatalf("unexpected decoded X-Greeting=%q err=%v", dec, err)
	}
}

func FuzzBuild(f *testing.F) {
	f.Add("Sender <sender@example.com>", "dest@example.com", "Subject", "Body", "<p>HTML</p>", "X-Custom", "val")
	f.Add("a@b.c\r\nX-Inject: 1", "d@e.f", "Subj\nBcc: x@y.z", "line1\rline2", "", "Bad Key", "v\x00")
	f.Fuzz(func(t *testing.T, from, to, subject, body, htmlBody, hdrKey, hdrVal string) {
		msg := NewMessage().
			SetFrom(from).
			AddTo(to).
			SetSubject(subject).
			SetBody(body).
			SetHTMLBody(htmlBody).
			SetHeader(hdrKey, hdrVal)

		raw, err := msg.Build("", EncodingQuotedPrintable, "UTF-8")
		if err != nil {
			return
		}
		// Any valid output must never contain bare CR or bare LF and must parse via net/mail.
		for i := 0; i < len(raw); i++ {
			if raw[i] == '\r' && (i+1 >= len(raw) || raw[i+1] != '\n') {
				t.Fatalf("bare CR at offset %d", i)
			}
			if raw[i] == '\n' && (i == 0 || raw[i-1] != '\r') {
				t.Fatalf("bare LF at offset %d", i)
			}
		}
		if _, err := mail.ReadMessage(bytes.NewReader(raw)); err != nil {
			t.Fatalf("mail.ReadMessage failed on built payload: %v", err)
		}
	})
}

func FuzzExtractEmail(f *testing.F) {
	f.Add("user@example.com")
	f.Add("User Name <user@example.com>")
	f.Add("bad\r\n@example.com")
	f.Add("")
	f.Fuzz(func(t *testing.T, addr string) {
		email, err := extractEmail(addr)
		if err != nil {
			return
		}
		if containsControlChar(email) {
			t.Fatalf("extracted email contains control char: %q", fmt.Sprintf("%q", email))
		}
	})
}
