package peer

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"fdrop/internal/protocol"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return server, client
}

func colonize(fp string) string {
	var b strings.Builder
	for i := 0; i < len(fp); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(strings.ToUpper(fp[i : i+2]))
	}
	return b.String()
}

func TestNewIdentity(t *testing.T) {
	tests := []struct {
		role byte
		eku  x509.ExtKeyUsage
	}{
		{protocol.RoleSender, x509.ExtKeyUsageServerAuth},
		{protocol.RoleReceiver, x509.ExtKeyUsageClientAuth},
	}
	for _, tt := range tests {
		id, err := NewIdentity(tt.role)
		if err != nil {
			t.Fatal(err)
		}
		if len(id.Fingerprint) != 64 {
			t.Fatalf("empreinte de %d caractères, attendu 64", len(id.Fingerprint))
		}
		if _, err := hex.DecodeString(id.Fingerprint); err != nil {
			t.Fatalf("empreinte non hexadécimale %q", id.Fingerprint)
		}
		leaf, err := x509.ParseCertificate(id.Cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != tt.eku {
			t.Fatalf("usage = %v, attendu %v", leaf.ExtKeyUsage, tt.eku)
		}
	}
}

func TestSecureRoundTrip(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	receiverID, err := NewIdentity(protocol.RoleReceiver)
	if err != nil {
		t.Fatal(err)
	}

	serverSide, clientSide := tcpPair(t)
	serverDone := make(chan error, 1)
	go func() {
		conn, _, err := Secure(serverSide, protocol.RoleSender, senderID, "")
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		if len(conn.ConnectionState().PeerCertificates) != 1 {
			serverDone <- errors.New("certificat du Receiver absent")
			return
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err != nil {
			serverDone <- err
			return
		}
		_, err = conn.Write([]byte("pong"))
		serverDone <- err
	}()

	conn, peerFP, err := Secure(clientSide, protocol.RoleReceiver, receiverID, colonize(senderID.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if peerFP != senderID.Fingerprint {
		t.Fatalf("empreinte du pair = %s, attendu %s", peerFP, senderID.Fingerprint)
	}
	if v := conn.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Fatalf("version = %s, attendu %s", tls.VersionName(v), tls.VersionName(tls.VersionTLS13))
	}
	if len(conn.ConnectionState().PeerCertificates) != 1 {
		t.Fatal("certificat du Sender absent")
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "pong" {
		t.Fatalf("réponse = %q, attendu pong", reply)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestSecureFingerprintMismatch(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	receiverID, err := NewIdentity(protocol.RoleReceiver)
	if err != nil {
		t.Fatal(err)
	}

	serverSide, clientSide := tcpPair(t)
	go func() {
		conn, _, err := Secure(serverSide, protocol.RoleSender, senderID, "")
		if err == nil {
			conn.Close()
		}
	}()

	_, _, err = Secure(clientSide, protocol.RoleReceiver, receiverID, receiverID.Fingerprint)
	if !errors.Is(err, ErrFingerprint) {
		t.Fatalf("erreur = %v, attendu %v", err, ErrFingerprint)
	}
}

func TestSecureRejectsPlaintext(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := tcpPair(t)
	done := make(chan error, 1)
	go func() {
		_, _, err := Secure(serverSide, protocol.RoleSender, senderID, "")
		done <- err
	}()

	if _, err := fmt.Fprint(clientSide, "GET / HTTP/1.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	clientSide.Close()

	if err := <-done; err == nil {
		t.Fatal("erreur attendue pour un pair non TLS")
	}
}

func TestSecureRequiresClientCert(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := tcpPair(t)
	done := make(chan error, 1)
	go func() {
		_, _, err := Secure(serverSide, protocol.RoleSender, senderID, "")
		done <- err
	}()
	go func() {
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
		conn := tls.Client(clientSide, cfg)
		conn.Handshake()
		conn.Close()
	}()

	if err := <-done; err == nil {
		t.Fatal("erreur attendue sans certificat client")
	}
}

func parseCert(t *testing.T, cert tls.Certificate) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerifyPeer(t *testing.T) {
	now := time.Now()
	serverCert, err := newCert(x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := newCert(x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	expired, err := newCert(x509.ExtKeyUsageServerAuth, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tampered := *parseCert(t, serverCert)
	tampered.Signature = append([]byte(nil), tampered.Signature...)
	tampered.Signature[0] ^= 0xff
	valid := parseCert(t, serverCert)

	tests := []struct {
		name  string
		certs []*x509.Certificate
		usage x509.ExtKeyUsage
		want  error
	}{
		{"certificat serveur valide", []*x509.Certificate{valid}, x509.ExtKeyUsageServerAuth, nil},
		{"certificat client valide", []*x509.Certificate{parseCert(t, clientCert)}, x509.ExtKeyUsageClientAuth, nil},
		{"certificat absent", nil, x509.ExtKeyUsageServerAuth, ErrPeerCert},
		{"deux certificats", []*x509.Certificate{valid, valid}, x509.ExtKeyUsageServerAuth, ErrPeerCert},
		{"expiré", []*x509.Certificate{parseCert(t, expired)}, x509.ExtKeyUsageServerAuth, ErrPeerCert},
		{"usage différent", []*x509.Certificate{parseCert(t, clientCert)}, x509.ExtKeyUsageServerAuth, ErrPeerCert},
		{"signature altérée", []*x509.Certificate{&tampered}, x509.ExtKeyUsageServerAuth, ErrPeerCert},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := verifyPeer(tt.certs, tt.usage); !errors.Is(err, tt.want) {
				t.Fatalf("erreur = %v, attendu %v", err, tt.want)
			}
		})
	}
}
