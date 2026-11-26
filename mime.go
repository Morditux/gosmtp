package gosmtp

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"sort"
	"strings"
	"time"
)

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func containsHeaderValueControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < 0x20 && s[i] != '\t') || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isValidHeaderName checks RFC 5322 field-name syntax (1*ftext: printable ASCII 33..126 except ':').
func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b < 33 || b > 126 || b == ':' {
			return false
		}
	}
	return true
}

func extractEmail(addr string) (string, error) {
	if containsControlChar(addr) {
		return "", fmt.Errorf("%w: %w: address must not contain control characters", ErrInvalidAddress, ErrHeaderInjection)
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("%w: address is empty", ErrInvalidAddress)
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil {
		return "", fmt.Errorf("%w %q: %w", ErrInvalidAddress, addr, err)
	}
	if containsControlChar(parsed.Address) {
		return "", fmt.Errorf("%w: %w: parsed address must not contain control characters", ErrInvalidAddress, ErrHeaderInjection)
	}
	return parsed.Address, nil
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return true
		}
	}
	return false
}

func formatParsedAddress(parsed *mail.Address, encoding Encoding) string {
	if parsed.Name != "" && hasNonASCII(parsed.Name) {
		return fmt.Sprintf("%s <%s>", encodeHeaderValue(parsed.Name, encoding), parsed.Address)
	}
	return parsed.String()
}

func formatAddress(addr string, encoding Encoding) (string, error) {
	if containsControlChar(addr) {
		return "", fmt.Errorf("%w: %w: address must not contain control characters", ErrInvalidAddress, ErrHeaderInjection)
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("%w: address is empty", ErrInvalidAddress)
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil {
		return "", fmt.Errorf("%w %q: %w", ErrInvalidAddress, addr, err)
	}
	return formatParsedAddress(parsed, encoding), nil
}

func formatAddressList(addrs []string, encoding Encoding) (string, error) {
	formatted := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		f, err := formatAddress(addr, encoding)
		if err != nil {
			return "", err
		}
		formatted = append(formatted, f)
	}
	return strings.Join(formatted, ", "), nil
}

func formatReplyToList(replyTo string, encoding Encoding) (string, error) {
	if containsControlChar(replyTo) {
		return "", fmt.Errorf("%w: %w: Reply-To must not contain control characters", ErrInvalidAddress, ErrHeaderInjection)
	}
	addrs, err := mail.ParseAddressList(replyTo)
	if err != nil {
		return "", fmt.Errorf("%w %q: %w", ErrInvalidAddress, replyTo, err)
	}
	formatted := make([]string, 0, len(addrs))
	for _, a := range addrs {
		formatted = append(formatted, formatParsedAddress(a, encoding))
	}
	return strings.Join(formatted, ", "), nil
}

// Recipients returns the deduplicated list of raw email addresses from To, CC, CCI, and BCC.
func (m *Message) Recipients() ([]string, error) {
	if m == nil {
		return nil, ErrNilMessage
	}
	all := make([]string, 0, len(m.To)+len(m.CC)+len(m.CCI)+len(m.BCC))
	all = append(all, m.To...)
	all = append(all, m.CC...)
	all = append(all, m.CCI...)
	all = append(all, m.BCC...)

	seen := make(map[string]struct{}, len(all))
	recipients := make([]string, 0, len(all))
	for _, raw := range all {
		email, err := extractEmail(raw)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(email)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		recipients = append(recipients, email)
	}
	if len(recipients) == 0 {
		return nil, ErrNoRecipients
	}
	return recipients, nil
}

// Build serializes the Message into an RFC 5322 / MIME byte payload.
// CCI and BCC recipients are validated but strictly excluded from MIME headers.
func (m *Message) Build(defaultFrom string, defaultEncoding Encoding, defaultCharset string) ([]byte, error) {
	if m == nil {
		return nil, ErrNilMessage
	}

	fromRaw := strings.TrimSpace(m.From)
	if fromRaw == "" {
		fromRaw = strings.TrimSpace(defaultFrom)
	}
	if fromRaw == "" {
		return nil, ErrMissingFrom
	}

	if _, err := m.Recipients(); err != nil {
		return nil, err
	}

	encoding := Encoding(strings.ToLower(strings.TrimSpace(string(m.Encoding))))
	if encoding == "" {
		encoding = Encoding(strings.ToLower(strings.TrimSpace(string(defaultEncoding))))
	}
	if encoding == "" {
		encoding = EncodingQuotedPrintable
	}
	switch encoding {
	case EncodingQuotedPrintable, EncodingBase64, Encoding8Bit, Encoding7Bit:
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidEncoding, encoding)
	}

	if containsControlChar(m.Charset) || containsControlChar(defaultCharset) {
		return nil, fmt.Errorf("%w: Charset must not contain control characters", ErrHeaderInjection)
	}
	charset := strings.TrimSpace(m.Charset)
	if charset == "" {
		charset = strings.TrimSpace(defaultCharset)
	}
	if charset == "" {
		charset = "UTF-8"
	}
	if strings.ContainsAny(charset, " \t") {
		return nil, fmt.Errorf("%w: Charset must not contain whitespace", ErrHeaderInjection)
	}

	fromEmail, err := extractEmail(fromRaw)
	if err != nil {
		return nil, fmt.Errorf("gosmtp: invalid From address: %w", err)
	}
	fromFormatted, err := formatAddress(fromRaw, encoding)
	if err != nil {
		return nil, fmt.Errorf("gosmtp: invalid From address: %w", err)
	}

	if containsHeaderValueControlChar(m.Subject) {
		return nil, fmt.Errorf("%w: Subject must not contain control characters", ErrHeaderInjection)
	}

	var messageID string
	if strings.TrimSpace(m.MessageID) != "" {
		messageID, err = normalizeMessageID(m.MessageID)
		if err != nil {
			return nil, fmt.Errorf("gosmtp: invalid MessageID: %w", err)
		}
	} else {
		messageID, err = generateMessageID(fromEmail)
		if err != nil {
			return nil, err
		}
	}

	var inReplyTo string
	if strings.TrimSpace(m.InReplyTo) != "" {
		inReplyTo, err = normalizeMessageID(m.InReplyTo)
		if err != nil {
			return nil, fmt.Errorf("gosmtp: invalid InReplyTo: %w", err)
		}
	}

	var references string
	if len(m.References) > 0 {
		references, err = formatReferences(m.References)
		if err != nil {
			return nil, fmt.Errorf("gosmtp: invalid References: %w", err)
		}
	}

	var buf bytes.Buffer

	date := m.Date
	if date.IsZero() {
		date = time.Now()
	}
	writeHeader(&buf, "Date", date.Format(time.RFC1123Z))
	writeHeader(&buf, "Message-ID", messageID)
	writeHeader(&buf, "From", fromFormatted)

	if len(m.To) > 0 {
		toHeader, err := formatAddressList(m.To, encoding)
		if err != nil {
			return nil, fmt.Errorf("gosmtp: invalid To address: %w", err)
		}
		writeHeader(&buf, "To", toHeader)
	}
	if len(m.CC) > 0 {
		ccHeader, err := formatAddressList(m.CC, encoding)
		if err != nil {
			return nil, fmt.Errorf("gosmtp: invalid CC address: %w", err)
		}
		writeHeader(&buf, "Cc", ccHeader)
	}
	if strings.TrimSpace(m.ReplyTo) != "" {
		replyToFormatted, err := formatReplyToList(m.ReplyTo, encoding)
		if err != nil {
			return nil, fmt.Errorf("gosmtp: invalid ReplyTo address: %w", err)
		}
		writeHeader(&buf, "Reply-To", replyToFormatted)
	}
	if inReplyTo != "" {
		writeHeader(&buf, "In-Reply-To", inReplyTo)
	}
	if references != "" {
		writeHeader(&buf, "References", references)
	}

	writeHeader(&buf, "Subject", encodeHeaderSubject(m.Subject, encoding))
	writeHeader(&buf, "MIME-Version", "1.0")

	if len(m.Headers) > 0 {
		keys := make([]string, 0, len(m.Headers))
		for k := range m.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		seenHeaders := make(map[string]struct{}, len(keys))
		for _, k := range keys {
			v := m.Headers[k]
			if err := validateCustomHeader(k, v); err != nil {
				return nil, err
			}
			lowerK := strings.ToLower(k)
			if _, dup := seenHeaders[lowerK]; dup {
				return nil, fmt.Errorf("%w: duplicate custom header %q", ErrHeaderInjection, k)
			}
			seenHeaders[lowerK] = struct{}{}
			if hasNonASCII(v) {
				v = encodeHeaderValue(v, encoding)
			}
			writeHeader(&buf, k, v)
		}
	}

	if err := m.writeBody(&buf, encoding, charset); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

func normalizeMessageID(raw string) (string, error) {
	if containsControlChar(raw) {
		return "", fmt.Errorf("%w: message ID must not contain control characters", ErrHeaderInjection)
	}
	id := strings.TrimSpace(raw)
	if strings.ContainsAny(id, " \t") {
		return "", fmt.Errorf("%w: message ID must not contain whitespace", ErrHeaderInjection)
	}
	inner := strings.TrimSpace(strings.Trim(id, "<>"))
	if inner == "" || strings.ContainsAny(inner, "<>") {
		return "", fmt.Errorf("%w: malformed message ID %q", ErrInvalidAddress, raw)
	}
	return "<" + inner + ">", nil
}

func generateMessageID(fromEmail string) (string, error) {
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("gosmtp: failed to generate Message-ID: %w", err)
	}
	domain := "localhost"
	if at := strings.LastIndexByte(fromEmail, '@'); at >= 0 && at+1 < len(fromEmail) {
		cand := strings.TrimSpace(fromEmail[at+1:])
		if cand != "" && !containsControlChar(cand) && !strings.ContainsAny(cand, " \t<>") {
			domain = cand
		}
	}
	return fmt.Sprintf("<%s@%s>", hex.EncodeToString(rnd[:]), domain), nil
}

func formatReferences(refs []string) (string, error) {
	formatted := make([]string, 0, len(refs))
	for _, r := range refs {
		if strings.TrimSpace(r) == "" {
			continue
		}
		norm, err := normalizeMessageID(r)
		if err != nil {
			return "", err
		}
		formatted = append(formatted, norm)
	}
	return strings.Join(formatted, " "), nil
}

func validateCustomHeader(key, value string) error {
	if !isValidHeaderName(key) {
		return fmt.Errorf("%w: invalid custom header key %q", ErrHeaderInjection, key)
	}
	if containsHeaderValueControlChar(value) {
		return fmt.Errorf("%w: custom header %q value must not contain control characters", ErrHeaderInjection, key)
	}
	switch strings.ToLower(key) {
	case "bcc", "cci":
		return fmt.Errorf("%w: header %q is not allowed in custom headers; use Message.CCI or Message.BCC", ErrHeaderInjection, key)
	case "date", "from", "to", "cc", "reply-to", "subject", "message-id", "in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding":
		return fmt.Errorf("%w: reserved header %q cannot be overridden via Message.Headers", ErrHeaderInjection, key)
	}
	return nil
}

func (m *Message) resolveSingleContentType() (ContentType, error) {
	ct := ContentType(strings.ToLower(strings.TrimSpace(string(m.ContentType))))
	if ct == "" {
		return ContentTypeTextPlain, nil
	}
	if containsControlChar(string(ct)) {
		return "", fmt.Errorf("%w: ContentType must not contain control characters", ErrHeaderInjection)
	}
	if _, _, err := mime.ParseMediaType(string(ct)); err != nil {
		return "", fmt.Errorf("%w: invalid ContentType %q: %w", ErrInvalidConfig, ct, err)
	}
	return ct, nil
}

func (m *Message) singleBodyParams() (ContentType, string, error) {
	if m.Body == "" && m.HTMLBody != "" {
		return ContentTypeTextHTML, m.HTMLBody, nil
	}
	ct, err := m.resolveSingleContentType()
	if err != nil {
		return "", "", err
	}
	return ct, m.Body, nil
}

func formatBodyContentType(mediaType, charset string) (string, error) {
	mt, params, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return "", fmt.Errorf("%w: invalid ContentType %q: %w", ErrInvalidConfig, mediaType, err)
	}
	if params == nil {
		params = make(map[string]string)
	}
	params["charset"] = charset
	formatted := mime.FormatMediaType(mt, params)
	if formatted == "" {
		return "", fmt.Errorf("%w: failed to format ContentType %q with charset %q", ErrInvalidConfig, mediaType, charset)
	}
	return formatted, nil
}

func (m *Message) partitionAttachments() (regular []Attachment, inline []Attachment) {
	for _, att := range m.Attachments {
		if att.Inline {
			inline = append(inline, att)
		} else {
			regular = append(regular, att)
		}
	}
	return regular, inline
}

func (m *Message) writeBody(buf *bytes.Buffer, encoding Encoding, charset string) error {
	regular, inline := m.partitionAttachments()
	hasBothBodies := m.Body != "" && m.HTMLBody != ""

	switch {
	case len(regular) == 0 && len(inline) == 0:
		if hasBothBodies {
			return m.writeAlternativePart(buf, encoding, charset)
		}
		return m.writeSingleBody(buf, encoding, charset)

	case len(regular) == 0 && len(inline) > 0:
		if hasBothBodies {
			return m.writeAlternativeWithRelated(buf, encoding, charset, inline)
		}
		return m.writeRelatedBody(buf, encoding, charset, inline)

	default:
		return m.writeMixedBody(buf, encoding, charset, regular, inline)
	}
}

func (m *Message) writeSingleBody(buf *bytes.Buffer, encoding Encoding, charset string) error {
	contentType, bodyText, err := m.singleBodyParams()
	if err != nil {
		return err
	}
	ctHeader, err := formatBodyContentType(string(contentType), charset)
	if err != nil {
		return err
	}
	encodedBody, err := encodeBody([]byte(bodyText), encoding)
	if err != nil {
		return err
	}

	writeHeader(buf, "Content-Type", ctHeader)
	writeHeader(buf, "Content-Transfer-Encoding", string(encoding))
	buf.WriteString("\r\n")
	buf.Write(encodedBody)
	return nil
}

func newRandomBoundary() string {
	return multipart.NewWriter(io.Discard).Boundary()
}

func formatMultipartHeader(subType string, params map[string]string) string {
	return mime.FormatMediaType("multipart/"+subType, params)
}

func (m *Message) writeAlternativePart(buf *bytes.Buffer, encoding Encoding, charset string) error {
	mw := multipart.NewWriter(buf)
	writeHeader(buf, "Content-Type", formatMultipartHeader("alternative", map[string]string{"boundary": mw.Boundary()}))
	buf.WriteString("\r\n")

	if err := writeTextMIMEPart(mw, string(ContentTypeTextPlain), charset, encoding, m.Body); err != nil {
		return err
	}
	if err := writeTextMIMEPart(mw, string(ContentTypeTextHTML), charset, encoding, m.HTMLBody); err != nil {
		return err
	}
	return mw.Close()
}

func (m *Message) writeAlternativeWithRelated(buf *bytes.Buffer, encoding Encoding, charset string, inline []Attachment) error {
	altWriter := multipart.NewWriter(buf)
	writeHeader(buf, "Content-Type", formatMultipartHeader("alternative", map[string]string{"boundary": altWriter.Boundary()}))
	buf.WriteString("\r\n")

	if err := writeTextMIMEPart(altWriter, string(ContentTypeTextPlain), charset, encoding, m.Body); err != nil {
		return err
	}
	if err := writeNestedRelatedPart(altWriter, string(ContentTypeTextHTML), charset, encoding, m.HTMLBody, inline); err != nil {
		return err
	}
	return altWriter.Close()
}

func (m *Message) writeRelatedBody(buf *bytes.Buffer, encoding Encoding, charset string, inline []Attachment) error {
	contentType, bodyText, err := m.singleBodyParams()
	if err != nil {
		return err
	}

	relWriter := multipart.NewWriter(buf)
	writeHeader(buf, "Content-Type", formatMultipartHeader("related", map[string]string{
		"boundary": relWriter.Boundary(),
		"type":     string(contentType),
	}))
	buf.WriteString("\r\n")

	if err := writeTextMIMEPart(relWriter, string(contentType), charset, encoding, bodyText); err != nil {
		return err
	}
	for _, att := range inline {
		if err := writeAttachmentPart(relWriter, att); err != nil {
			return err
		}
	}
	return relWriter.Close()
}

func (m *Message) writeMixedBody(buf *bytes.Buffer, encoding Encoding, charset string, regular, inline []Attachment) error {
	mixedWriter := multipart.NewWriter(buf)
	writeHeader(buf, "Content-Type", formatMultipartHeader("mixed", map[string]string{"boundary": mixedWriter.Boundary()}))
	buf.WriteString("\r\n")

	hasBothBodies := m.Body != "" && m.HTMLBody != ""
	switch {
	case hasBothBodies && len(inline) > 0:
		if err := writeNestedAlternativeWithRelated(mixedWriter, charset, encoding, m.Body, m.HTMLBody, inline); err != nil {
			return err
		}
	case hasBothBodies:
		if err := writeNestedAlternative(mixedWriter, charset, encoding, m.Body, m.HTMLBody); err != nil {
			return err
		}
	case len(inline) > 0:
		contentType, bodyText, err := m.singleBodyParams()
		if err != nil {
			return err
		}
		if err := writeNestedRelatedPart(mixedWriter, string(contentType), charset, encoding, bodyText, inline); err != nil {
			return err
		}
	default:
		contentType, bodyText, err := m.singleBodyParams()
		if err != nil {
			return err
		}
		if err := writeTextMIMEPart(mixedWriter, string(contentType), charset, encoding, bodyText); err != nil {
			return err
		}
	}

	for _, att := range regular {
		if err := writeAttachmentPart(mixedWriter, att); err != nil {
			return err
		}
	}
	return mixedWriter.Close()
}

func writeNestedAlternative(parent *multipart.Writer, charset string, encoding Encoding, plainBody, htmlBody string) error {
	boundary := newRandomBoundary()
	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", formatMultipartHeader("alternative", map[string]string{"boundary": boundary}))
	pw, err := parent.CreatePart(h)
	if err != nil {
		return err
	}
	altWriter := multipart.NewWriter(pw)
	if err := altWriter.SetBoundary(boundary); err != nil {
		return err
	}
	if err := writeTextMIMEPart(altWriter, string(ContentTypeTextPlain), charset, encoding, plainBody); err != nil {
		return err
	}
	if err := writeTextMIMEPart(altWriter, string(ContentTypeTextHTML), charset, encoding, htmlBody); err != nil {
		return err
	}
	return altWriter.Close()
}

func writeNestedAlternativeWithRelated(parent *multipart.Writer, charset string, encoding Encoding, plainBody, htmlBody string, inline []Attachment) error {
	boundary := newRandomBoundary()
	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", formatMultipartHeader("alternative", map[string]string{"boundary": boundary}))
	pw, err := parent.CreatePart(h)
	if err != nil {
		return err
	}
	altWriter := multipart.NewWriter(pw)
	if err := altWriter.SetBoundary(boundary); err != nil {
		return err
	}
	if err := writeTextMIMEPart(altWriter, string(ContentTypeTextPlain), charset, encoding, plainBody); err != nil {
		return err
	}
	if err := writeNestedRelatedPart(altWriter, string(ContentTypeTextHTML), charset, encoding, htmlBody, inline); err != nil {
		return err
	}
	return altWriter.Close()
}

func writeNestedRelatedPart(parent *multipart.Writer, mediaType, charset string, encoding Encoding, body string, inline []Attachment) error {
	boundary := newRandomBoundary()
	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", formatMultipartHeader("related", map[string]string{
		"boundary": boundary,
		"type":     mediaType,
	}))
	pw, err := parent.CreatePart(h)
	if err != nil {
		return err
	}
	relWriter := multipart.NewWriter(pw)
	if err := relWriter.SetBoundary(boundary); err != nil {
		return err
	}
	if err := writeTextMIMEPart(relWriter, mediaType, charset, encoding, body); err != nil {
		return err
	}
	for _, att := range inline {
		if err := writeAttachmentPart(relWriter, att); err != nil {
			return err
		}
	}
	return relWriter.Close()
}

func writeTextMIMEPart(mw *multipart.Writer, mediaType, charset string, encoding Encoding, body string) error {
	ctHeader, err := formatBodyContentType(mediaType, charset)
	if err != nil {
		return err
	}
	encodedBody, err := encodeBody([]byte(body), encoding)
	if err != nil {
		return err
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", ctHeader)
	h.Set("Content-Transfer-Encoding", string(encoding))
	pw, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = pw.Write(encodedBody)
	return err
}

func writeAttachmentPart(mw *multipart.Writer, att Attachment) error {
	if containsControlChar(att.Filename) || containsControlChar(att.ContentType) || containsControlChar(att.ContentID) {
		return fmt.Errorf("%w: %w: attachment metadata must not contain control characters", ErrInvalidAttachment, ErrHeaderInjection)
	}
	if strings.TrimSpace(att.Filename) == "" {
		return fmt.Errorf("%w: attachment filename is required", ErrInvalidAttachment)
	}
	ct := strings.TrimSpace(att.ContentType)
	if ct == "" {
		ct = detectAttachmentContentType(att.Filename, att.Data)
	}

	disposition := "attachment"
	if att.Inline {
		disposition = "inline"
	}

	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return fmt.Errorf("%w: invalid attachment content type %q: %w", ErrInvalidAttachment, ct, err)
	}
	if params == nil {
		params = make(map[string]string)
	}
	params["name"] = att.Filename

	formattedCT := mime.FormatMediaType(mediaType, params)
	if formattedCT == "" {
		return fmt.Errorf("%w: failed to format attachment content type %q", ErrInvalidAttachment, ct)
	}
	formattedDisp := mime.FormatMediaType(disposition, map[string]string{"filename": att.Filename})
	if formattedDisp == "" {
		return fmt.Errorf("%w: failed to format attachment disposition for %q", ErrInvalidAttachment, att.Filename)
	}

	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", formattedCT)
	h.Set("Content-Transfer-Encoding", "base64")
	h.Set("Content-Disposition", formattedDisp)
	if att.Inline && strings.TrimSpace(att.ContentID) != "" {
		cid := strings.TrimSpace(strings.Trim(strings.TrimSpace(att.ContentID), "<>"))
		if cid == "" || strings.ContainsAny(cid, " \t<>") {
			return fmt.Errorf("%w: invalid attachment content ID %q", ErrInvalidAttachment, att.ContentID)
		}
		h.Set("Content-ID", fmt.Sprintf("<%s>", cid))
	}

	pw, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = pw.Write(encodeBase64Wrapped(att.Data))
	return err
}

func writeHeader(buf *bytes.Buffer, key, value string) {
	buf.WriteString(key)
	buf.WriteString(": ")
	buf.WriteString(value)
	buf.WriteString("\r\n")
}

// encodeHeaderValue encodes a Go UTF-8 string using RFC 2047 UTF-8 Q- or B-encoding.
func encodeHeaderValue(val string, encoding Encoding) string {
	if val == "" {
		return ""
	}
	if encoding == EncodingBase64 {
		return mime.BEncoding.Encode("utf-8", val)
	}
	return mime.QEncoding.Encode("utf-8", val)
}

func encodeHeaderSubject(subject string, encoding Encoding) string {
	if subject == "" {
		return ""
	}
	encoded := encodeHeaderValue(subject, encoding)
	if len(encoded) > 900 && !hasNonASCII(encoded) {
		return foldLongASCIIHeader(encoded, 76)
	}
	return encoded
}

// foldLongASCIIHeader folds a long pure-ASCII header value on spaces per RFC 5322,
// or chunks long spaceless tokens using RFC 2047 UTF-8 encoding.
func foldLongASCIIHeader(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	var out strings.Builder
	lineLen := 0
	words := strings.Split(s, " ")
	for idx, w := range words {
		if idx > 0 {
			if lineLen+1+len(w) > maxLen {
				out.WriteString("\r\n ")
				lineLen = 1
			} else {
				out.WriteByte(' ')
				lineLen++
			}
		}
		if len(w) > maxLen {
			// Spaceless long token: encode chunk-by-chunk in base64 RFC 2047 so every line <= 76 bytes.
			const rawChunk = 36
			for off := 0; off < len(w); off += rawChunk {
				end := off + rawChunk
				if end > len(w) {
					end = len(w)
				}
				if off > 0 {
					out.WriteString("\r\n ")
				}
				word := "=?utf-8?b?" + base64.StdEncoding.EncodeToString([]byte(w[off:end])) + "?="
				out.WriteString(word)
				lineLen = len(word) + 1
			}
			continue
		}
		out.WriteString(w)
		lineLen += len(w)
	}
	return out.String()
}

func encodeBody(data []byte, encoding Encoding) ([]byte, error) {
	switch encoding {
	case EncodingQuotedPrintable:
		var buf bytes.Buffer
		qw := quotedprintable.NewWriter(&buf)
		if _, err := qw.Write(data); err != nil {
			return nil, err
		}
		if err := qw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case EncodingBase64:
		return encodeBase64Wrapped(data), nil
	case Encoding8Bit:
		normalized := normalizeCRLFBytes(data)
		if err := validateLineLengths(normalized, 998); err != nil {
			return nil, err
		}
		return normalized, nil
	case Encoding7Bit:
		for _, b := range data {
			if b > 127 {
				return nil, fmt.Errorf("%w: 7bit encoding cannot represent non-ASCII bytes", ErrInvalidEncoding)
			}
		}
		normalized := normalizeCRLFBytes(data)
		if err := validateLineLengths(normalized, 998); err != nil {
			return nil, err
		}
		return normalized, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidEncoding, encoding)
	}
}

func validateLineLengths(data []byte, maxLen int) error {
	lineStart := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' || data[i] == '\n' {
			if i-lineStart > maxLen {
				return fmt.Errorf("%w: line length %d exceeds RFC 5322 limit of %d bytes", ErrLineTooLong, i-lineStart, maxLen)
			}
			if data[i] == '\r' && i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
			lineStart = i + 1
		}
	}
	if len(data)-lineStart > maxLen {
		return fmt.Errorf("%w: line length %d exceeds RFC 5322 limit of %d bytes", ErrLineTooLong, len(data)-lineStart, maxLen)
	}
	return nil
}

func encodeBase64Wrapped(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	const lineLen = 76
	var buf bytes.Buffer
	for i := 0; i < len(encoded); i += lineLen {
		end := i + lineLen
		if end > len(encoded) {
			end = len(encoded)
		}
		buf.WriteString(encoded[i:end])
		buf.WriteString("\r\n")
	}
	return buf.Bytes()
}

func normalizeCRLFBytes(data []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(data))
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '\r':
			buf.WriteString("\r\n")
			if i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
		case '\n':
			buf.WriteString("\r\n")
		default:
			buf.WriteByte(data[i])
		}
	}
	return buf.Bytes()
}
