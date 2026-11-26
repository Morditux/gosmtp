package gosmtp

import (
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Attachment represents a file or inline asset attached to a Message.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
	Inline      bool
	ContentID   string
}

// Message represents an email message to be sent via an SMTP Client.
type Message struct {
	From         string
	EnvelopeFrom string
	To           []string
	CC           []string
	CCI          []string
	BCC          []string
	ReplyTo      string
	Subject      string
	MessageID    string
	InReplyTo    string
	References   []string
	Body         string
	HTMLBody     string
	ContentType  ContentType
	Encoding     Encoding
	Charset      string
	Headers      map[string]string
	Attachments  []Attachment
	Date         time.Time
}

// NewMessage allocates and returns a new empty Message.
func NewMessage() *Message {
	return &Message{}
}

// SetFrom sets the sender address for the message.
func (m *Message) SetFrom(from string) *Message {
	m.From = from
	return m
}

// SetEnvelopeFrom sets the SMTP MAIL FROM address independently of the MIME From header.
func (m *Message) SetEnvelopeFrom(addr string) *Message {
	m.EnvelopeFrom = addr
	return m
}

// AddTo appends one or more primary recipient addresses.
func (m *Message) AddTo(addrs ...string) *Message {
	m.To = append(m.To, addrs...)
	return m
}

// SetTo replaces the primary recipient addresses.
func (m *Message) SetTo(addrs ...string) *Message {
	m.To = append([]string(nil), addrs...)
	return m
}

// AddCC appends one or more carbon copy (CC) recipient addresses.
func (m *Message) AddCC(addrs ...string) *Message {
	m.CC = append(m.CC, addrs...)
	return m
}

// SetCC replaces the carbon copy (CC) recipient addresses.
func (m *Message) SetCC(addrs ...string) *Message {
	m.CC = append([]string(nil), addrs...)
	return m
}

// AddCCI appends one or more blind carbon copy (CCI) recipient addresses.
func (m *Message) AddCCI(addrs ...string) *Message {
	m.CCI = append(m.CCI, addrs...)
	return m
}

// SetCCI replaces the blind carbon copy (CCI) recipient addresses.
func (m *Message) SetCCI(addrs ...string) *Message {
	m.CCI = append([]string(nil), addrs...)
	return m
}

// AddBCC appends one or more blind carbon copy (BCC) recipient addresses.
func (m *Message) AddBCC(addrs ...string) *Message {
	m.BCC = append(m.BCC, addrs...)
	return m
}

// SetBCC replaces the blind carbon copy (BCC) recipient addresses.
func (m *Message) SetBCC(addrs ...string) *Message {
	m.BCC = append([]string(nil), addrs...)
	return m
}

// SetReplyTo sets the Reply-To header address (or comma-separated addresses).
func (m *Message) SetReplyTo(addr string) *Message {
	m.ReplyTo = addr
	return m
}

// AddReplyTo appends one or more Reply-To addresses.
func (m *Message) AddReplyTo(addrs ...string) *Message {
	for _, addr := range addrs {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" {
			continue
		}
		if strings.TrimSpace(m.ReplyTo) == "" {
			m.ReplyTo = trimmed
		} else {
			m.ReplyTo += ", " + trimmed
		}
	}
	return m
}

// SetSubject sets the message subject.
func (m *Message) SetSubject(subject string) *Message {
	m.Subject = subject
	return m
}

// SetMessageID sets a custom Message-ID header value. When empty, Build generates one automatically.
func (m *Message) SetMessageID(id string) *Message {
	m.MessageID = id
	return m
}

// SetInReplyTo sets the In-Reply-To header value for email threading.
func (m *Message) SetInReplyTo(id string) *Message {
	m.InReplyTo = id
	return m
}

// SetReferences replaces the References header message IDs for email threading.
func (m *Message) SetReferences(ids ...string) *Message {
	m.References = append([]string(nil), ids...)
	return m
}

// AddReferences appends message IDs to the References header.
func (m *Message) AddReferences(ids ...string) *Message {
	m.References = append(m.References, ids...)
	return m
}

// SetDate sets the Date header timestamp.
func (m *Message) SetDate(t time.Time) *Message {
	m.Date = t
	return m
}

// SetBody sets the plain-text (or single-part) body of the message.
func (m *Message) SetBody(body string) *Message {
	m.Body = body
	return m
}

// SetHTMLBody sets the HTML body of the message.
func (m *Message) SetHTMLBody(htmlBody string) *Message {
	m.HTMLBody = htmlBody
	return m
}

// SetContentType sets the media type for single-part messages.
func (m *Message) SetContentType(ct ContentType) *Message {
	m.ContentType = ct
	return m
}

// SetEncoding sets the Content-Transfer-Encoding for this message, overriding Config.Encoding.
func (m *Message) SetEncoding(enc Encoding) *Message {
	m.Encoding = enc
	return m
}

// SetCharset sets the character set for this message, overriding Config.Charset.
func (m *Message) SetCharset(charset string) *Message {
	m.Charset = charset
	return m
}

// SetHeader sets a custom MIME header on the message.
func (m *Message) SetHeader(key, value string) *Message {
	if m.Headers == nil {
		m.Headers = make(map[string]string)
	}
	m.Headers[key] = value
	return m
}

// AttachFile reads a file from disk and attaches it to the message.
func (m *Message) AttachFile(path string) error {
	return m.attachFile(path, false, "")
}

// AttachInlineFile reads a file from disk and attaches it as an inline part with Content-ID.
func (m *Message) AttachInlineFile(path string, contentID string) error {
	return m.attachFile(path, true, contentID)
}

func (m *Message) attachFile(path string, inline bool, contentID string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: attachment file path is empty", ErrInvalidAttachment)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: failed to read attachment %q: %w", ErrInvalidAttachment, path, err)
	}
	filename := filepath.Base(path)
	ct := detectAttachmentContentType(filename, data)
	return m.addAttachment(filename, data, ct, inline, contentID)
}

// Attach adds an in-memory attachment to the message.
func (m *Message) Attach(filename string, data []byte, contentType string) error {
	return m.addAttachment(filename, data, contentType, false, "")
}

// AttachReader reads all bytes from r and attaches them to the message.
func (m *Message) AttachReader(filename string, r io.Reader, contentType string) error {
	return m.attachReader(filename, r, contentType, false, "")
}

// AttachInline adds an inline attachment (e.g., an embedded image referenced by Content-ID).
func (m *Message) AttachInline(filename string, data []byte, contentType string, contentID string) error {
	return m.addAttachment(filename, data, contentType, true, contentID)
}

// AttachInlineReader reads all bytes from r and attaches them as an inline part with Content-ID.
func (m *Message) AttachInlineReader(filename string, r io.Reader, contentType string, contentID string) error {
	return m.attachReader(filename, r, contentType, true, contentID)
}

func (m *Message) attachReader(filename string, r io.Reader, contentType string, inline bool, contentID string) error {
	if r == nil {
		return fmt.Errorf("%w: attachment reader is nil", ErrInvalidAttachment)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("%w: failed to read attachment %q: %w", ErrInvalidAttachment, filename, err)
	}
	return m.addAttachment(filename, data, contentType, inline, contentID)
}

func (m *Message) addAttachment(filename string, data []byte, contentType string, inline bool, contentID string) error {
	if containsControlChar(filename) {
		return fmt.Errorf("%w: %w: attachment filename must not contain control characters", ErrInvalidAttachment, ErrHeaderInjection)
	}
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return fmt.Errorf("%w: attachment filename is required", ErrInvalidAttachment)
	}

	if containsControlChar(contentType) {
		return fmt.Errorf("%w: %w: attachment content type must not contain control characters", ErrInvalidAttachment, ErrHeaderInjection)
	}
	contentType = strings.TrimSpace(contentType)
	if contentType != "" {
		if _, _, err := mime.ParseMediaType(contentType); err != nil {
			return fmt.Errorf("%w: invalid attachment content type %q: %w", ErrInvalidAttachment, contentType, err)
		}
	} else {
		contentType = detectAttachmentContentType(filename, data)
	}

	if containsControlChar(contentID) {
		return fmt.Errorf("%w: %w: attachment content ID must not contain control characters", ErrInvalidAttachment, ErrHeaderInjection)
	}
	contentID = strings.TrimSpace(contentID)
	if contentID != "" {
		trimmedCID := strings.TrimSpace(strings.Trim(contentID, "<>"))
		if trimmedCID == "" || strings.ContainsAny(trimmedCID, " \t<>") {
			return fmt.Errorf("%w: invalid attachment content ID %q", ErrInvalidAttachment, contentID)
		}
		contentID = trimmedCID
	}

	copied := make([]byte, len(data))
	copy(copied, data)

	m.Attachments = append(m.Attachments, Attachment{
		Filename:    filename,
		ContentType: contentType,
		Data:        copied,
		Inline:      inline,
		ContentID:   contentID,
	})
	return nil
}

func detectAttachmentContentType(filename string, data []byte) string {
	if ext := filepath.Ext(filename); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	if len(data) > 0 {
		return http.DetectContentType(data)
	}
	return "application/octet-stream"
}
