// Package protocol définit le handshake d'appairage avec le relay.
package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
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

// WriteJoin envoie [rôle][longueur][token].
func WriteJoin(w io.Writer, role byte, token []byte) error {
	if role != RoleSender && role != RoleReceiver {
		return ErrInvalidJoin
	}
	if len(token) != sha256.Size {
		return ErrInvalidJoin
	}
	buf := make([]byte, 2+len(token))
	buf[0] = role
	buf[1] = byte(len(token))
	copy(buf[2:], token)
	_, err := w.Write(buf)
	return err
}

// ReadJoin lit [rôle][longueur][token].
func ReadJoin(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	role, n := hdr[0], int(hdr[1])
	if (role != RoleSender && role != RoleReceiver) || n != sha256.Size {
		return 0, nil, ErrInvalidJoin
	}
	token := make([]byte, n)
	if _, err := io.ReadFull(r, token); err != nil {
		return 0, nil, err
	}
	return role, token, nil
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

// ErrInvalidCode signale un code de partage invalide.
var ErrInvalidCode = errors.New("code de partage invalide")

const deriveRounds = 200000

// Derive calcule l'identifiant public et la clé secrète d'un code.
func Derive(code string) (token, key []byte, err error) {
	norm, ok := NormalizeCode(code)
	if !ok {
		return nil, nil, ErrInvalidCode
	}
	sum := sha256.Sum256([]byte("fdrop v1|" + norm))
	for i := 0; i < deriveRounds; i++ {
		sum = sha256.Sum256(sum[:])
	}
	return mac(sum[:], "pair"), mac(sum[:], "auth"), nil
}

func mac(key []byte, label string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return m.Sum(nil)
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

// MaxMetadataLen borne la taille du bloc de métadonnées.
const MaxMetadataLen = 4096

// MaxFileSize borne la taille annoncée d'un fichier.
const MaxFileSize int64 = 4 << 30

const maxNameLen = 255

// Metadata décrit le fichier annoncé par le Sender.
type Metadata struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// ErrInvalidMetadata signale des métadonnées refusées.
var ErrInvalidMetadata = errors.New("invalid metadata")

// ErrFileTooLarge signale un fichier au-delà de la limite.
var ErrFileTooLarge = errors.New("fichier trop volumineux")

// WriteMetadata envoie la longueur puis le JSON des métadonnées.
func WriteMetadata(w io.Writer, meta Metadata) error {
	if err := validateMetadata(meta); err != nil {
		return err
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if len(data) > MaxMetadataLen {
		return ErrInvalidMetadata
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// ReadMetadata lit la longueur puis le JSON des métadonnées.
func ReadMetadata(r io.Reader) (Metadata, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Metadata{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxMetadataLen {
		return Metadata{}, ErrInvalidMetadata
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return Metadata{}, err
	}
	var meta Metadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return Metadata{}, ErrInvalidMetadata
	}
	if err := validateMetadata(meta); err != nil {
		return Metadata{}, err
	}
	return meta, nil
}

func validateMetadata(meta Metadata) error {
	if meta.Size < 0 || len(meta.Name) == 0 || len(meta.Name) > maxNameLen {
		return ErrInvalidMetadata
	}
	if meta.Size > MaxFileSize {
		return ErrFileTooLarge
	}
	if meta.Name == "." || meta.Name == ".." || strings.ContainsAny(meta.Name, `/\`) {
		return ErrInvalidMetadata
	}
	for _, r := range meta.Name {
		if r < 0x20 || r == 0x7f {
			return ErrInvalidMetadata
		}
	}
	return nil
}
