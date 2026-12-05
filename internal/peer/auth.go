package peer

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"time"

	"fdrop/internal/protocol"
)

// ErrAuth signale une preuve d'authentification refusée.
var ErrAuth = errors.New("authentification du pair refusée")

const authTimeout = 30 * time.Second

// Authenticate lie la preuve du code à la session TLS.
func Authenticate(conn *tls.Conn, role byte, key []byte) error {
	conn.SetDeadline(time.Now().Add(authTimeout))
	defer conn.SetDeadline(time.Time{})

	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial("fdrop auth", nil, sha256.Size)
	if err != nil {
		return err
	}
	if role == protocol.RoleSender {
		proof := make([]byte, sha256.Size)
		if _, err := io.ReadFull(conn, proof); err != nil {
			return err
		}
		if !hmac.Equal(proof, authTag(key, "receiver", exporter)) {
			return ErrAuth
		}
		_, err = conn.Write(authTag(key, "sender", exporter))
		return err
	}
	if _, err := conn.Write(authTag(key, "receiver", exporter)); err != nil {
		return err
	}
	proof := make([]byte, sha256.Size)
	if _, err := io.ReadFull(conn, proof); err != nil {
		return err
	}
	if !hmac.Equal(proof, authTag(key, "sender", exporter)) {
		return ErrAuth
	}
	return nil
}

func authTag(key []byte, role string, exporter []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(role))
	m.Write(exporter)
	return m.Sum(nil)
}
