package gosmtp

import (
	"errors"
	"fmt"
	"net/smtp"
	"strings"
)

// resolveAuth selects the smtp.Auth implementation matching cfg and the server's
// advertised AUTH mechanisms, or nil when authentication is disabled.
func resolveAuth(cfg Config, smtpClient *smtp.Client) (smtp.Auth, error) {
	var authExt string
	var hasExt bool
	if smtpClient != nil {
		hasExt, authExt = smtpClient.Extension("AUTH")
	}
	return resolveAuthWithExtension(cfg, authExt, hasExt)
}

func resolveAuthWithExtension(cfg Config, authExt string, hasExt bool) (smtp.Auth, error) {
	if cfg.CustomAuth != nil {
		return cfg.CustomAuth, nil
	}
	if cfg.AuthType == AuthNone {
		return nil, nil
	}
	if cfg.Username == "" && cfg.Password == "" {
		if cfg.AuthType != AuthAuto {
			return nil, fmt.Errorf("%w: AuthType %q requires Username or Password", ErrAuthFailed, cfg.AuthType)
		}
		return nil, nil
	}

	authType := cfg.AuthType
	if authType == AuthAuto {
		authType = negotiateAuthType(cfg, authExt, hasExt)
	}

	switch authType {
	case AuthPlain:
		return &plainAuth{
			username:      cfg.Username,
			password:      cfg.Password,
			host:          cfg.Host,
			allowInsecure: cfg.AllowInsecureAuth,
		}, nil
	case AuthCRAMMD5:
		return smtp.CRAMMD5Auth(cfg.Username, cfg.Password), nil
	case AuthLogin:
		return &loginAuth{
			username:      cfg.Username,
			password:      cfg.Password,
			host:          cfg.Host,
			allowInsecure: cfg.AllowInsecureAuth,
		}, nil
	case AuthXOAuth2:
		return &xoauth2Auth{
			username:      cfg.Username,
			token:         cfg.Password,
			host:          cfg.Host,
			allowInsecure: cfg.AllowInsecureAuth,
		}, nil
	case AuthOAuthBearer:
		return &oauthBearerAuth{
			username:      cfg.Username,
			token:         cfg.Password,
			host:          cfg.Host,
			port:          cfg.Port,
			allowInsecure: cfg.AllowInsecureAuth,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported AuthType %q", ErrAuthFailed, authType)
	}
}

func negotiateAuthType(cfg Config, authExt string, hasExt bool) AuthType {
	if !hasExt {
		return AuthPlain
	}
	advertised := make(map[string]struct{})
	for _, field := range strings.Fields(strings.ToUpper(authExt)) {
		advertised[field] = struct{}{}
	}

	encryptedOrTrusted := cfg.Encryption != EncryptionNone || cfg.AllowInsecureAuth || isLocalhost(cfg.Host)
	if encryptedOrTrusted {
		for _, candidate := range []struct {
			mech string
			typ  AuthType
		}{
			{"PLAIN", AuthPlain},
			{"LOGIN", AuthLogin},
			{"CRAM-MD5", AuthCRAMMD5},
		} {
			if _, ok := advertised[candidate.mech]; ok {
				return candidate.typ
			}
		}
		return AuthPlain
	}

	if _, ok := advertised["CRAM-MD5"]; ok {
		return AuthCRAMMD5
	}
	return AuthPlain
}

func validateAuthServer(server *smtp.ServerInfo, host, mech string, allowInsecure bool) error {
	if server == nil {
		return fmt.Errorf("%w: nil server info", ErrAuthFailed)
	}
	if !server.TLS && !isLocalhost(server.Name) && !allowInsecure {
		return fmt.Errorf("%w: unencrypted connection for AUTH %s", ErrAuthFailed, mech)
	}
	if server.Name != host {
		return fmt.Errorf("%w: wrong host name %q (expected %q)", ErrAuthFailed, server.Name, host)
	}
	return nil
}

// plainAuth implements the SMTP AUTH PLAIN mechanism with optional AllowInsecureAuth.
type plainAuth struct {
	username      string
	password      string
	host          string
	allowInsecure bool
}

func (a *plainAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := validateAuthServer(server, a.host, "PLAIN", a.allowInsecure); err != nil {
		return "", nil, err
	}
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("gosmtp: unexpected AUTH PLAIN server challenge")
	}
	return nil, nil
}

// loginAuth implements the SMTP AUTH LOGIN mechanism.
type loginAuth struct {
	username      string
	password      string
	host          string
	allowInsecure bool
	step          int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := validateAuthServer(server, a.host, "LOGIN", a.allowInsecure); err != nil {
		return "", nil, err
	}
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := string(fromServer)
	switch a.step {
	case 0:
		a.step++
		if strings.Contains(strings.ToLower(prompt), "password") {
			return []byte(a.password), nil
		}
		return []byte(a.username), nil
	case 1:
		a.step++
		return []byte(a.password), nil
	default:
		return nil, fmt.Errorf("%w: unexpected AUTH LOGIN server challenge %q", ErrAuthFailed, prompt)
	}
}

// xoauth2Auth implements Google's XOAUTH2 SASL mechanism.
type xoauth2Auth struct {
	username      string
	token         string
	host          string
	allowInsecure bool
}

func (a *xoauth2Auth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := validateAuthServer(server, a.host, "XOAUTH2", a.allowInsecure); err != nil {
		return "", nil, err
	}
	resp := []byte(fmt.Sprintf("user=%s\x01auth=Bearer %s\x01\x01", a.username, a.token))
	return "XOAUTH2", resp, nil
}

func (a *xoauth2Auth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		// Send empty response per Google XOAUTH2 spec so the server returns the final 535 error.
		return []byte{}, nil
	}
	return nil, nil
}

// oauthBearerAuth implements the RFC 7628 OAUTHBEARER SASL mechanism.
type oauthBearerAuth struct {
	username      string
	token         string
	host          string
	port          int
	allowInsecure bool
}

func (a *oauthBearerAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if err := validateAuthServer(server, a.host, "OAUTHBEARER", a.allowInsecure); err != nil {
		return "", nil, err
	}
	resp := []byte(fmt.Sprintf("n,a=%s,\x01host=%s\x01port=%d\x01auth=Bearer %s\x01\x01", a.username, a.host, a.port, a.token))
	return "OAUTHBEARER", resp, nil
}

func (a *oauthBearerAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		// RFC 7628 §3.2: client sends a single %x01 byte on error challenge.
		return []byte{0x01}, nil
	}
	return nil, nil
}

func isLocalhost(name string) bool {
	return name == "localhost" || name == "127.0.0.1" || name == "::1"
}
