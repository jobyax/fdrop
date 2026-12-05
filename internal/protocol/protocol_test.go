package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
)

func tokenOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func TestGenerateCode(t *testing.T) {
	code, err := GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != codeLength {
		t.Fatalf("longueur = %d, attendu %d", len(code), codeLength)
	}
	for _, c := range code {
		if !strings.ContainsRune(codeAlphabet, c) {
			t.Fatalf("caractère %q hors alphabet", c)
		}
	}
	if _, ok := NormalizeCode(code); !ok {
		t.Fatalf("code généré refusé par NormalizeCode")
	}
}

func TestGenerateCodeUnique(t *testing.T) {
	first, err := GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	second, err := GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("deux codes identiques générés, %q", first)
	}
}

func TestReadJoin(t *testing.T) {
	tok := tokenOf("ABC123")
	tests := []struct {
		name    string
		in      []byte
		wantErr error
		role    byte
		token   []byte
	}{
		{name: "valide", in: append([]byte{RoleSender, sha256.Size}, tok...), role: RoleSender, token: tok},
		{name: "rôle inconnu", in: append([]byte{9, sha256.Size}, tok...), wantErr: ErrInvalidJoin},
		{name: "token vide", in: []byte{RoleReceiver, 0}, wantErr: ErrInvalidJoin},
		{name: "token trop long", in: append([]byte{RoleReceiver, sha256.Size + 1}, tok...), wantErr: ErrInvalidJoin},
		{name: "corps tronqué", in: []byte{RoleReceiver, sha256.Size, 'a', 'b'}, wantErr: io.ErrUnexpectedEOF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role, token, err := ReadJoin(bytes.NewReader(tt.in))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("erreur = %v, attendu %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("erreur inattendue: %v", err)
			}
			if role != tt.role || !bytes.Equal(token, tt.token) {
				t.Fatalf("join = (%d, %x), attendu (%d, %x)", role, token, tt.role, tt.token)
			}
		})
	}
}

func TestWriteJoinRoundTrip(t *testing.T) {
	token := tokenOf("abc123")
	var buf bytes.Buffer
	if err := WriteJoin(&buf, RoleSender, token); err != nil {
		t.Fatal(err)
	}
	role, got, err := ReadJoin(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSender || !bytes.Equal(got, token) {
		t.Fatalf("join = (%d, %x), attendu (%d, %x)", role, got, RoleSender, token)
	}
	if err := WriteJoin(io.Discard, RoleSender, []byte("court")); !errors.Is(err, ErrInvalidJoin) {
		t.Fatalf("erreur = %v, attendu %v", err, ErrInvalidJoin)
	}
}

func TestDerive(t *testing.T) {
	token, key, err := Derive("abcd2345")
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != sha256.Size || len(key) != sha256.Size {
		t.Fatalf("tailles = %d et %d, attendu %d", len(token), len(key), sha256.Size)
	}
	if bytes.Equal(token, key) {
		t.Fatal("identifiant et clé identiques")
	}
	other, _, err := Derive("ABCD2346")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(token, other) {
		t.Fatal("deux codes différents ont le même identifiant")
	}
	if _, _, err := Derive("bad code"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("erreur = %v, attendu %v", err, ErrInvalidCode)
	}
}

func frameMetadata(data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(out[:4], uint32(len(data)))
	copy(out[4:], data)
	return out
}

func TestMetadataRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	meta := Metadata{Name: "archive.zip", Size: 42}
	if err := WriteMetadata(&buf, meta); err != nil {
		t.Fatal(err)
	}
	got, err := ReadMetadata(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != meta {
		t.Fatalf("métadonnées = %+v, attendu %+v", got, meta)
	}
}

func TestMetadataTooLarge(t *testing.T) {
	meta := Metadata{Name: "gros.bin", Size: MaxFileSize + 1}
	if err := WriteMetadata(io.Discard, meta); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("écriture erreur = %v, attendu %v", err, ErrFileTooLarge)
	}
	frame := frameMetadata([]byte(`{"name":"gros.bin","size":` + strconv.FormatInt(MaxFileSize+1, 10) + `}`))
	if _, err := ReadMetadata(bytes.NewReader(frame)); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("lecture erreur = %v, attendu %v", err, ErrFileTooLarge)
	}
}

func TestReadMetadataInvalid(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"longueur nulle", []byte{0, 0, 0, 0}},
		{"longueur trop grande", []byte{0, 0, 0x10, 0x01}},
		{"json invalide", frameMetadata([]byte("{"))},
		{"taille négative", frameMetadata([]byte(`{"name":"a","size":-1}`))},
		{"nom vide", frameMetadata([]byte(`{"name":"","size":1}`))},
		{"nom trop long", frameMetadata([]byte(`{"name":"` + strings.Repeat("a", maxNameLen+1) + `","size":1}`))},
		{"séparateur", frameMetadata([]byte(`{"name":"a/b","size":1}`))},
		{"anti-slash", frameMetadata([]byte(`{"name":"a\\b","size":1}`))},
		{"caractère de contrôle", frameMetadata([]byte(`{"name":"a\u0000b","size":1}`))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ReadMetadata(bytes.NewReader(tt.data)); !errors.Is(err, ErrInvalidMetadata) {
				t.Fatalf("erreur = %v, attendu %v", err, ErrInvalidMetadata)
			}
		})
	}
}
