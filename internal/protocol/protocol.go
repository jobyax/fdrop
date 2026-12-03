// Package protocol définit le handshake d'appairage avec le relay.
package protocol

import (
	"crypto/rand"
	"errors"
	"io"
)

// Rôles déclarés par un client lors du join.
const (
	RoleSender   byte = 1
	RoleReceiver byte = 2
)

// Statuts renvoyés par le relay.
const (
	StatusOK byte = iota
	StatusNoSession
	StatusCodeInUse
	StatusBadRequest
	StatusExpired
)

// MaxCodeLen borne la taille d'un code de partage.
const MaxCodeLen = 32

const codeLength = 8

const codeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// ErrInvalidJoin signale un message de join mal formé.
var ErrInvalidJoin = errors.New("invalid join message")

// GenerateCode crée un code de partage aléatoire.
func GenerateCode() (string, error) {
	b := make([]byte, codeLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	return string(b), nil
}

// WriteJoin envoie [rôle][longueur][code].
func WriteJoin(w io.Writer, role byte, code string) error {
	if len(code) == 0 || len(code) > MaxCodeLen {
		return ErrInvalidJoin
	}
	buf := make([]byte, 2+len(code))
	buf[0] = role
	buf[1] = byte(len(code))
	copy(buf[2:], code)
	_, err := w.Write(buf)
	return err
}

// ReadJoin lit [rôle][longueur][code] et normalise le code en majuscules.
func ReadJoin(r io.Reader) (byte, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	role, n := hdr[0], int(hdr[1])
	if (role != RoleSender && role != RoleReceiver) || n == 0 || n > MaxCodeLen {
		return 0, "", ErrInvalidJoin
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return 0, "", err
	}
	code, ok := NormalizeCode(string(raw))
	if !ok {
		return 0, "", ErrInvalidJoin
	}
	return role, code, nil
}

// NormalizeCode accepte uniquement les lettres A-Z et les chiffres 0-9.
func NormalizeCode(s string) (string, bool) {
	if len(s) == 0 || len(s) > MaxCodeLen {
		return "", false
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		default:
			return "", false
		}
		b[i] = c
	}
	return string(b), true
}

// WriteStatus envoie un unique octet de statut.
func WriteStatus(w io.Writer, status byte) error {
	_, err := w.Write([]byte{status})
	return err
}

// ReadStatus lit un unique octet de statut.
func ReadStatus(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}
