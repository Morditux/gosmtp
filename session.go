package gosmtp

import (
	"context"
	"fmt"
	"net"
	"net/smtp"
	"sync"
	"time"
)

// Session represents an open, authenticated SMTP connection that can transmit multiple messages.
type Session struct {
	client     *Client
	conn       net.Conn
	smtpClient *smtp.Client

	mu     sync.Mutex
	closed bool
}

// Send transmits msg over the open SMTP session.
func (s *Session) Send(msg *Message) error {
	return s.SendContext(context.Background(), msg)
}

// SendContext transmits msg over the open SMTP session using ctx for cancellation and deadlines.
func (s *Session) SendContext(ctx context.Context, msg *Message) error {
	if s == nil {
		return ErrSessionClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	prep, err := s.client.prepareMessage(msg)
	if err != nil {
		return err
	}
	return s.sendPreparedContext(ctx, prep)
}

func (s *Session) sendPreparedContext(ctx context.Context, prep preparedMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.smtpClient == nil {
		return ErrSessionClosed
	}

	deadline := computeDeadline(ctx, s.client.config.Timeout)
	if !deadline.IsZero() {
		if err := s.conn.SetDeadline(deadline); err != nil {
			s.markClosedLocked()
			return wrapCtxError("gosmtp: failed to set connection deadline", err, ctx.Err())
		}
	}

	stop := context.AfterFunc(ctx, func() {
		_ = s.conn.Close()
	})
	defer func() {
		stop()
		if !s.closed {
			_ = s.conn.SetDeadline(time.Time{})
		}
	}()

	if err := s.smtpClient.Mail(prep.envelopeFrom); err != nil {
		if ctx.Err() == nil {
			_ = s.smtpClient.Reset()
		} else {
			s.markClosedLocked()
		}
		return wrapCtxError("gosmtp: MAIL FROM failed", err, ctx.Err())
	}
	for _, rcpt := range prep.recipients {
		if err := s.smtpClient.Rcpt(rcpt); err != nil {
			if ctx.Err() == nil {
				_ = s.smtpClient.Reset()
			} else {
				s.markClosedLocked()
			}
			return wrapCtxError(fmt.Sprintf("gosmtp: RCPT TO %q failed", rcpt), err, ctx.Err())
		}
	}

	w, err := s.smtpClient.Data()
	if err != nil {
		if ctx.Err() == nil {
			_ = s.smtpClient.Reset()
		} else {
			s.markClosedLocked()
		}
		return wrapCtxError("gosmtp: DATA command failed", err, ctx.Err())
	}
	if _, err := w.Write(prep.payload); err != nil {
		s.markClosedLocked()
		return wrapCtxError("gosmtp: failed to write message body", err, ctx.Err())
	}
	if err := w.Close(); err != nil {
		s.markClosedLocked()
		return wrapCtxError("gosmtp: failed to finalize message data", err, ctx.Err())
	}
	return nil
}

// Reset sends an SMTP RSET command to abort any active mail transaction while keeping the session open.
func (s *Session) Reset() error {
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.smtpClient == nil {
		return ErrSessionClosed
	}
	if s.client.config.Timeout > 0 {
		_ = s.conn.SetDeadline(time.Now().Add(s.client.config.Timeout))
		defer func() { _ = s.conn.SetDeadline(time.Time{}) }()
	}
	return s.smtpClient.Reset()
}

// Noop sends an SMTP NOOP command to check that the session is alive.
func (s *Session) Noop() error {
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.smtpClient == nil {
		return ErrSessionClosed
	}
	if s.client.config.Timeout > 0 {
		_ = s.conn.SetDeadline(time.Now().Add(s.client.config.Timeout))
		defer func() { _ = s.conn.SetDeadline(time.Time{}) }()
	}
	return s.smtpClient.Noop()
}

// Close sends QUIT and closes the underlying SMTP connection. Close is idempotent.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true
	if s.client != nil && s.client.config.Timeout > 0 && s.conn != nil {
		_ = s.conn.SetDeadline(time.Now().Add(s.client.config.Timeout))
	}
	var err error
	if s.smtpClient != nil {
		err = s.smtpClient.Quit()
		_ = s.smtpClient.Close()
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
	return err
}

func (s *Session) abort() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markClosedLocked()
}

func (s *Session) markClosedLocked() {
	if s.closed {
		return
	}
	s.closed = true
	if s.smtpClient != nil {
		_ = s.smtpClient.Close()
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
}
