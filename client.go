package gosmtp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Client is an SMTP email client configured with a Config struct.
type Client struct {
	config Config
}

type preparedMessage struct {
	envelopeFrom string
	recipients   []string
	payload      []byte
}

// New validates cfg and returns a new SMTP Client.
func New(cfg Config) (*Client, error) {
	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
	}
	return &Client{config: cfg}, nil
}

// NewClient is an alias for New.
func NewClient(cfg Config) (*Client, error) {
	return New(cfg)
}

// Config returns a copy of the normalized Client configuration.
func (c *Client) Config() Config {
	cfg := c.config
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
	}
	return cfg
}

// Dial opens an authenticated SMTP session using a background context.
func (c *Client) Dial() (*Session, error) {
	return c.DialContext(context.Background())
}

// DialContext opens and authenticates a reusable SMTP session.
func (c *Client) DialContext(ctx context.Context) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(c.config.Host, strconv.Itoa(c.config.Port))
	dialer := &net.Dialer{Timeout: c.config.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, wrapCtxError(fmt.Sprintf("gosmtp: failed to dial %s", addr), err, ctx.Err())
	}

	deadline := computeDeadline(ctx, c.config.Timeout)
	if !deadline.IsZero() {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("gosmtp: failed to set connection deadline: %w", err)
		}
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})

	smtpClient, err := c.openSMTPClient(ctx, conn)
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, err
	}

	auth, err := resolveAuth(c.config, smtpClient)
	if err != nil {
		stop()
		_ = smtpClient.Close()
		_ = conn.Close()
		return nil, err
	}
	if auth != nil {
		if err := smtpClient.Auth(auth); err != nil {
			stop()
			_ = smtpClient.Close()
			_ = conn.Close()
			return nil, wrapCtxError("gosmtp: SMTP authentication failed", fmt.Errorf("%w: %w", ErrAuthFailed, err), ctx.Err())
		}
	}

	stop()
	if err := ctx.Err(); err != nil {
		_ = smtpClient.Close()
		_ = conn.Close()
		return nil, err
	}
	// Clear the dial deadline so idle sessions are not bound by the handshake deadline.
	_ = conn.SetDeadline(time.Time{})

	return &Session{
		client:     c,
		conn:       conn,
		smtpClient: smtpClient,
	}, nil
}

// Send transmits msg using the client's SMTP configuration.
func (c *Client) Send(msg *Message) error {
	return c.SendContext(context.Background(), msg)
}

// SendContext transmits msg using the provided context for cancellation and deadlines.
func (c *Client) SendContext(ctx context.Context, msg *Message) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	prep, err := c.prepareMessage(msg)
	if err != nil {
		return err
	}

	if c.config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.config.Timeout)
		defer cancel()
	}

	sess, err := c.DialContext(ctx)
	if err != nil {
		return err
	}
	if err := sess.sendPreparedContext(ctx, prep); err != nil {
		sess.abort()
		return err
	}
	if err := sess.Close(); err != nil {
		return wrapCtxError("gosmtp: QUIT failed", err, ctx.Err())
	}
	return nil
}

// SendBatch transmits multiple messages sequentially over a single SMTP session.
func (c *Client) SendBatch(ctx context.Context, msgs ...*Message) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(msgs) == 0 {
		return nil
	}

	preps := make([]preparedMessage, 0, len(msgs))
	for _, msg := range msgs {
		prep, err := c.prepareMessage(msg)
		if err != nil {
			return err
		}
		preps = append(preps, prep)
	}

	sess, err := c.DialContext(ctx)
	if err != nil {
		return err
	}
	for _, prep := range preps {
		if err := sess.sendPreparedContext(ctx, prep); err != nil {
			sess.abort()
			return err
		}
	}
	if err := sess.Close(); err != nil {
		return wrapCtxError("gosmtp: QUIT failed", err, ctx.Err())
	}
	return nil
}

// Ping verifies connectivity, TLS negotiation, and authentication using an SMTP NOOP command.
func (c *Client) Ping(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.config.Timeout)
		defer cancel()
	}

	sess, err := c.DialContext(ctx)
	if err != nil {
		return err
	}
	if err := sess.Noop(); err != nil {
		sess.abort()
		return wrapCtxError("gosmtp: NOOP failed", err, ctx.Err())
	}
	if err := sess.Close(); err != nil {
		return wrapCtxError("gosmtp: QUIT failed", err, ctx.Err())
	}
	return nil
}

func (c *Client) prepareMessage(msg *Message) (preparedMessage, error) {
	if msg == nil {
		return preparedMessage{}, ErrNilMessage
	}

	envelopeRaw := strings.TrimSpace(msg.EnvelopeFrom)
	if envelopeRaw == "" {
		envelopeRaw = strings.TrimSpace(msg.From)
	}
	if envelopeRaw == "" {
		envelopeRaw = strings.TrimSpace(c.config.From)
	}
	if envelopeRaw == "" {
		return preparedMessage{}, ErrMissingFrom
	}
	envelopeFrom, err := extractEmail(envelopeRaw)
	if err != nil {
		return preparedMessage{}, fmt.Errorf("gosmtp: invalid From address: %w", err)
	}

	recipients, err := msg.Recipients()
	if err != nil {
		return preparedMessage{}, err
	}

	payload, err := msg.Build(c.config.From, c.config.Encoding, c.config.Charset)
	if err != nil {
		return preparedMessage{}, err
	}

	return preparedMessage{
		envelopeFrom: envelopeFrom,
		recipients:   recipients,
		payload:      payload,
	}, nil
}

func (c *Client) openSMTPClient(ctx context.Context, conn net.Conn) (*smtp.Client, error) {
	tlsCfg := c.config.buildTLSConfig()

	switch c.config.Encryption {
	case EncryptionTLS, EncryptionSSL:
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, wrapCtxError("gosmtp: TLS handshake failed", err, ctx.Err())
		}
		client, err := smtp.NewClient(tlsConn, c.config.Host)
		if err != nil {
			return nil, wrapCtxError("gosmtp: failed to initialize TLS SMTP client", err, ctx.Err())
		}
		if err := client.Hello(c.config.LocalName); err != nil {
			_ = client.Close()
			return nil, wrapCtxError("gosmtp: EHLO/HELO failed", err, ctx.Err())
		}
		return client, nil

	case EncryptionSTARTTLS:
		client, err := c.openPlainSMTPClient(ctx, conn)
		if err != nil {
			return nil, err
		}
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			_ = client.Close()
			return nil, ErrSTARTTLSUnsupported
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			_ = client.Close()
			return nil, wrapCtxError("gosmtp: STARTTLS negotiation failed", err, ctx.Err())
		}
		return client, nil

	case EncryptionNone:
		return c.openPlainSMTPClient(ctx, conn)

	default:
		return nil, fmt.Errorf("%w: unsupported Encryption %q", ErrInvalidConfig, c.config.Encryption)
	}
}

func (c *Client) openPlainSMTPClient(ctx context.Context, conn net.Conn) (*smtp.Client, error) {
	client, err := smtp.NewClient(conn, c.config.Host)
	if err != nil {
		return nil, wrapCtxError("gosmtp: failed to initialize SMTP client", err, ctx.Err())
	}
	if err := client.Hello(c.config.LocalName); err != nil {
		_ = client.Close()
		return nil, wrapCtxError("gosmtp: EHLO/HELO failed", err, ctx.Err())
	}
	return client, nil
}

func computeDeadline(ctx context.Context, timeout time.Duration) time.Time {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok {
		if deadline.IsZero() || ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
	}
	return deadline
}

func wrapCtxError(prefix string, err, ctxErr error) error {
	if ctxErr != nil {
		return fmt.Errorf("%s: %w: %w", prefix, ctxErr, err)
	}
	return fmt.Errorf("%s: %w", prefix, err)
}
