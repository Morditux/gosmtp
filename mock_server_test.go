package gosmtp

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type capturedMail struct {
	From       string
	Recipients []string
	RawData    []byte
	TLSUsed    bool
	AuthMethod string
	Username   string
	Password   string
}

type mockSMTPServer struct {
	listener     net.Listener
	tlsConfig    *tls.Config
	implicitTLS  bool
	allowStartTL bool
	expectedUser string
	expectedPass string
	authMethods  []string

	onDataDelay time.Duration
	rejectRcpt  map[string]bool

	connCount atomic.Int64
	rsetCount atomic.Int64
	noopCount atomic.Int64

	stopCh   chan struct{}
	mu       sync.Mutex
	captured []capturedMail
	wg       sync.WaitGroup
}

func generateTestTLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "127.0.0.1",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, pool
}

func startMockSMTPServer(t *testing.T, implicitTLS, allowStartTLS bool, authMethods []string, user, pass string) (*mockSMTPServer, *x509.CertPool, int) {
	t.Helper()

	tlsCfg, pool := generateTestTLSConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := &mockSMTPServer{
		listener:     ln,
		tlsConfig:    tlsCfg,
		implicitTLS:  implicitTLS,
		allowStartTL: allowStartTLS,
		expectedUser: user,
		expectedPass: pass,
		authMethods:  authMethods,
		stopCh:       make(chan struct{}),
	}

	srv.wg.Add(1)
	go srv.serve()

	t.Cleanup(func() {
		close(srv.stopCh)
		_ = srv.listener.Close()
		srv.wg.Wait()
	})

	port := ln.Addr().(*net.TCPAddr).Port
	return srv, pool, port
}

func (s *mockSMTPServer) messages() []capturedMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]capturedMail, len(s.captured))
	copy(out, s.captured)
	return out
}

func (s *mockSMTPServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.connCount.Add(1)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *mockSMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	tlsActive := false
	if s.implicitTLS {
		tlsConn := tls.Server(conn, s.tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
		tlsActive = true
	}

	tp := textproto.NewConn(conn)
	defer func() { _ = tp.Close() }()

	_ = tp.PrintfLine("220 localhost ESMTP mock")

	var mail capturedMail
	mail.TLSUsed = tlsActive

	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO "):
			_ = tp.PrintfLine("250-localhost")
			if s.allowStartTL && !tlsActive {
				_ = tp.PrintfLine("250-STARTTLS")
			}
			if len(s.authMethods) > 0 {
				_ = tp.PrintfLine("250-AUTH %s", strings.Join(s.authMethods, " "))
			}
			_ = tp.PrintfLine("250 SIZE 10485760")

		case strings.HasPrefix(upper, "HELO "):
			_ = tp.PrintfLine("250 localhost")

		case upper == "STARTTLS":
			if !s.allowStartTL || tlsActive {
				_ = tp.PrintfLine("502 Command not implemented")
				continue
			}
			_ = tp.PrintfLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			tp = textproto.NewConn(conn)
			tlsActive = true
			mail.TLSUsed = true

		case strings.HasPrefix(upper, "AUTH "):
			if !s.handleAuth(tp, line[5:], &mail) {
				continue
			}

		case strings.HasPrefix(upper, "MAIL FROM:"):
			addr := strings.TrimSpace(line[len("MAIL FROM:"):])
			addr = strings.Trim(addr, "<>")
			mail.From = addr
			_ = tp.PrintfLine("250 OK")

		case strings.HasPrefix(upper, "RCPT TO:"):
			addr := strings.TrimSpace(line[len("RCPT TO:"):])
			addr = strings.Trim(addr, "<>")
			if s.rejectRcpt[addr] {
				_ = tp.PrintfLine("550 5.1.1 User unknown")
				continue
			}
			mail.Recipients = append(mail.Recipients, addr)
			_ = tp.PrintfLine("250 OK")

		case upper == "DATA":
			_ = tp.PrintfLine("354 End data with <CR><LF>.<CR><LF>")
			dataBytes, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			if s.onDataDelay > 0 {
				select {
				case <-time.After(s.onDataDelay):
				case <-s.stopCh:
					return
				}
			}
			mail.RawData = dataBytes
			s.mu.Lock()
			s.captured = append(s.captured, mail)
			s.mu.Unlock()
			_ = tp.PrintfLine("250 OK: queued")
			mail = capturedMail{
				TLSUsed:    tlsActive,
				AuthMethod: mail.AuthMethod,
				Username:   mail.Username,
				Password:   mail.Password,
			}

		case upper == "RSET":
			s.rsetCount.Add(1)
			mail.From = ""
			mail.Recipients = nil
			mail.RawData = nil
			_ = tp.PrintfLine("250 OK")

		case upper == "NOOP":
			s.noopCount.Add(1)
			_ = tp.PrintfLine("250 OK")

		case upper == "QUIT":
			_ = tp.PrintfLine("221 Bye")
			return

		default:
			_ = tp.PrintfLine("500 Unknown command")
		}
	}
}

func (s *mockSMTPServer) handleAuth(tp *textproto.Conn, rest string, mail *capturedMail) bool {
	parts := strings.SplitN(strings.TrimSpace(rest), " ", 2)
	mech := strings.ToUpper(parts[0])
	switch mech {
	case "PLAIN":
		var token string
		if len(parts) == 2 {
			token = parts[1]
		} else {
			_ = tp.PrintfLine("334 ")
			var err error
			token, err = tp.ReadLine()
			if err != nil {
				return false
			}
		}
		raw, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			_ = tp.PrintfLine("535 Invalid base64")
			return false
		}
		fields := bytes.Split(raw, []byte{0})
		if len(fields) != 3 {
			_ = tp.PrintfLine("535 Invalid PLAIN payload")
			return false
		}
		user := string(fields[1])
		pass := string(fields[2])
		if user != s.expectedUser || pass != s.expectedPass {
			_ = tp.PrintfLine("535 Authentication failed")
			return false
		}
		mail.AuthMethod = "PLAIN"
		mail.Username = user
		mail.Password = pass
		_ = tp.PrintfLine("235 Authentication successful")
		return true

	case "LOGIN":
		_ = tp.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte("Username:")))
		userB64, err := tp.ReadLine()
		if err != nil {
			return false
		}
		userBytes, err := base64.StdEncoding.DecodeString(userB64)
		if err != nil {
			_ = tp.PrintfLine("535 Invalid base64")
			return false
		}
		_ = tp.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte("Password:")))
		passB64, err := tp.ReadLine()
		if err != nil {
			return false
		}
		passBytes, err := base64.StdEncoding.DecodeString(passB64)
		if err != nil {
			_ = tp.PrintfLine("535 Invalid base64")
			return false
		}
		if string(userBytes) != s.expectedUser || string(passBytes) != s.expectedPass {
			_ = tp.PrintfLine("535 Authentication failed")
			return false
		}
		mail.AuthMethod = "LOGIN"
		mail.Username = string(userBytes)
		mail.Password = string(passBytes)
		_ = tp.PrintfLine("235 Authentication successful")
		return true

	case "CRAM-MD5":
		challenge := "<1234.5678@localhost>"
		_ = tp.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte(challenge)))
		respB64, err := tp.ReadLine()
		if err != nil {
			return false
		}
		respBytes, err := base64.StdEncoding.DecodeString(respB64)
		if err != nil {
			_ = tp.PrintfLine("535 Invalid base64")
			return false
		}
		respParts := strings.SplitN(string(respBytes), " ", 2)
		if len(respParts) != 2 {
			_ = tp.PrintfLine("535 Invalid CRAM-MD5 response")
			return false
		}
		mac := hmac.New(md5.New, []byte(s.expectedPass))
		mac.Write([]byte(challenge))
		expectedHex := hex.EncodeToString(mac.Sum(nil))
		if respParts[0] != s.expectedUser || respParts[1] != expectedHex {
			_ = tp.PrintfLine("535 Authentication failed")
			return false
		}
		mail.AuthMethod = "CRAM-MD5"
		mail.Username = respParts[0]
		_ = tp.PrintfLine("235 Authentication successful")
		return true

	case "XOAUTH2":
		if len(parts) < 2 {
			_ = tp.PrintfLine("535 Missing initial response")
			return false
		}
		raw, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			_ = tp.PrintfLine("535 Invalid base64")
			return false
		}
		expected := "user=" + s.expectedUser + "\x01auth=Bearer " + s.expectedPass + "\x01\x01"
		if string(raw) != expected {
			_ = tp.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte(`{"status":"400"}`)))
			_, _ = tp.ReadLine()
			_ = tp.PrintfLine("535 Authentication failed")
			return false
		}
		mail.AuthMethod = "XOAUTH2"
		mail.Username = s.expectedUser
		mail.Password = s.expectedPass
		_ = tp.PrintfLine("235 Authentication successful")
		return true

	case "OAUTHBEARER":
		if len(parts) < 2 {
			_ = tp.PrintfLine("535 Missing initial response")
			return false
		}
		raw, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			_ = tp.PrintfLine("535 Invalid base64")
			return false
		}
		if !strings.Contains(string(raw), "n,a="+s.expectedUser+",\x01") ||
			!strings.Contains(string(raw), "\x01auth=Bearer "+s.expectedPass+"\x01\x01") {
			_ = tp.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte(`{"status":"invalid_token"}`)))
			_, _ = tp.ReadLine()
			_ = tp.PrintfLine("535 Authentication failed")
			return false
		}
		mail.AuthMethod = "OAUTHBEARER"
		mail.Username = s.expectedUser
		mail.Password = s.expectedPass
		_ = tp.PrintfLine("235 Authentication successful")
		return true

	default:
		_ = tp.PrintfLine("504 Unrecognized authentication type")
		return false
	}
}
