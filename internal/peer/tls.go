package peer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"fdrop/internal/protocol"
)

const tlsTimeout = 30 * time.Second

// Secure chiffre la connexion appairée en TLS 1.3.
func Secure(conn net.Conn, role byte) (*tls.Conn, error) {
	conn.SetDeadline(time.Now().Add(tlsTimeout))
	defer conn.SetDeadline(time.Time{})
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	var tconn *tls.Conn
	if role == protocol.RoleSender {
		cert, err := selfSigned()
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
		tconn = tls.Server(conn, cfg)
	} else {
		// shortcut identité non vérifiée.
		cfg.InsecureSkipVerify = true
		tconn = tls.Client(conn, cfg)
	}
	if err := tconn.Handshake(); err != nil {
		return nil, err
	}
	return tconn, nil
}

// selfSigned crée un certificat éphémère pour le Sender.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "fdrop"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
