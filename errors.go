package gosmtp

import "errors"

var (
	// ErrInvalidConfig indicates that the client Config is invalid.
	ErrInvalidConfig = errors.New("gosmtp: invalid config")
	// ErrNilMessage indicates that a nil *Message was passed.
	ErrNilMessage = errors.New("gosmtp: message is nil")
	// ErrMissingFrom indicates that neither the message nor the client specifies a sender address.
	ErrMissingFrom = errors.New("gosmtp: From address is required")
	// ErrInvalidAddress indicates a malformed email address or address list.
	ErrInvalidAddress = errors.New("gosmtp: invalid email address")
	// ErrNoRecipients indicates that a message has no To, CC, CCI, or BCC recipients.
	ErrNoRecipients = errors.New("gosmtp: at least one recipient (To, CC, CCI, or BCC) is required")
	// ErrHeaderInjection indicates that a header name, value, or metadata contains disallowed control characters or CR/LF.
	ErrHeaderInjection = errors.New("gosmtp: header injection or invalid control characters")
	// ErrInvalidAttachment indicates invalid attachment metadata, content type, or source.
	ErrInvalidAttachment = errors.New("gosmtp: invalid attachment")
	// ErrInvalidEncoding indicates an unsupported transfer encoding or unencodable content (such as non-ASCII in 7bit).
	ErrInvalidEncoding = errors.New("gosmtp: invalid encoding")
	// ErrLineTooLong indicates a line exceeding the RFC 5322 998-byte limit for 7bit/8bit encodings.
	ErrLineTooLong = errors.New("gosmtp: line length exceeds RFC 5322 limit")
	// ErrSTARTTLSUnsupported indicates that EncryptionSTARTTLS was configured but the server does not advertise STARTTLS.
	ErrSTARTTLSUnsupported = errors.New("gosmtp: server does not support STARTTLS")
	// ErrAuthFailed indicates an SMTP authentication failure or unsupported auth setup.
	ErrAuthFailed = errors.New("gosmtp: authentication failed")
	// ErrSessionClosed indicates an operation was attempted on an already-closed Session.
	ErrSessionClosed = errors.New("gosmtp: session is closed")
)
