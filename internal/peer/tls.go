package peer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"strings"
	"time"

	"fdrop/internal/protocol"
)

const tlsTimeout = 30 * time.Second

// ErrPeerCert signale un certificat de pair refusé.
var ErrPeerCert = errors.New("certificat du pair invalide")

// ErrFingerprint signale une empreinte de pair inattendue.
var ErrFingerprint = errors.New("empreinte du pair inattendue")

// Identity regroupe le certificat éphémère et son empreinte.
type Identity struct {
	Cert        tls.Certificate
	Fingerprint string
}

// NewIdentity prépare un certificat éphémère pour le rôle donné.
func NewIdentity(role byte) (Identity, error) {
	usage := x509.ExtKeyUsageClientAuth
	if role == protocol.RoleSender {
		usage = x509.ExtKeyUsageServerAuth
	}
	cert, err := selfSigned(usage)
	if err != nil {
		return Identity{}, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return Identity{}, err
	}
	return Identity{Cert: cert, Fingerprint: fingerprint(leaf)}, nil
}

// Secure chiffre la connexion et vérifie l'empreinte attendue.
func Secure(conn net.Conn, role byte, id Identity, expected string) (*tls.Conn, string, error) {
	conn.SetDeadline(time.Now().Add(tlsTimeout))
	defer conn.SetDeadline(time.Time{})
	peerUsage := x509.ExtKeyUsageServerAuth
	if role == protocol.RoleSender {
		peerUsage = x509.ExtKeyUsageClientAuth
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.Cert}}
	var tconn *tls.Conn
	if role == protocol.RoleSender {
		cfg.ClientAuth = tls.RequireAnyClientCert
		tconn = tls.Server(conn, cfg)
	} else {
		// shortcut ancre de confiance absente.
		cfg.InsecureSkipVerify = true
		tconn = tls.Client(conn, cfg)
	}
	if err := tconn.Handshake(); err != nil {
		return nil, "", err
	}
	if err := verifyPeer(tconn.ConnectionState().PeerCertificates, peerUsage); err != nil {
		return nil, "", err
	}
	peerFP := fingerprint(tconn.ConnectionState().PeerCertificates[0])
	if expected != "" && normalizeFingerprint(expected) != peerFP {
		return nil, "", ErrFingerprint
	}
	return tconn, peerFP, nil
}

// fingerprint calcule l'empreinte SHA-256 d'un certificat.
func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// normalizeFingerprint retire la casse et les séparateurs.
func normalizeFingerprint(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, ":", "")
	return strings.ReplaceAll(s, " ", "")
}

// verifyPeer contrôle le certificat unique et auto-signé du pair.
func verifyPeer(certs []*x509.Certificate, usage x509.ExtKeyUsage) error {
	if len(certs) != 1 {
		return ErrPeerCert
	}
	c := certs[0]
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		return ErrPeerCert
	}
	now := time.Now()
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return ErrPeerCert
	}
	if c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return ErrPeerCert
	}
	for _, u := range c.ExtKeyUsage {
		if u == usage {
			return nil
		}
	}
	return ErrPeerCert
}

// selfSigned crée un certificat éphémère valable une journée.
func selfSigned(usage x509.ExtKeyUsage) (tls.Certificate, error) {
	now := time.Now()
	return newCert(usage, now.Add(-time.Hour), now.Add(24*time.Hour))
}

// newCert crée un certificat auto-signé pour un usage donné.
func newCert(usage x509.ExtKeyUsage, notBefore, notAfter time.Time) (tls.Certificate, error) {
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
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
