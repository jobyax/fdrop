package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
)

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
	tests := []struct {
		name    string
		in      []byte
		wantErr error
		role    byte
		code    string
	}{
		{name: "valide", in: []byte{RoleSender, 6, 'a', 'b', 'c', '1', '2', '3'}, role: RoleSender, code: "ABC123"},
		{name: "rôle inconnu", in: []byte{9, 1, 'A'}, wantErr: ErrInvalidJoin},
		{name: "code vide", in: []byte{RoleReceiver, 0}, wantErr: ErrInvalidJoin},
		{name: "code trop long", in: []byte{RoleReceiver, MaxCodeLen + 1}, wantErr: ErrInvalidJoin},
		{name: "caractère interdit", in: []byte{RoleReceiver, 3, 'A', '-', 'B'}, wantErr: ErrInvalidJoin},
		{name: "corps tronqué", in: []byte{RoleReceiver, 5, 'a', 'b'}, wantErr: io.ErrUnexpectedEOF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role, code, err := ReadJoin(bytes.NewReader(tt.in))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("erreur = %v, attendu %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("erreur inattendue: %v", err)
			}
			if role != tt.role || code != tt.code {
				t.Fatalf("join = (%d, %q), attendu (%d, %q)", role, code, tt.role, tt.code)
			}
		})
	}
}

func TestWriteJoinRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJoin(&buf, RoleSender, "abc123"); err != nil {
		t.Fatal(err)
	}
	role, code, err := ReadJoin(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSender || code != "ABC123" {
		t.Fatalf("join = (%d, %q), attendu (%d, %q)", role, code, RoleSender, "ABC123")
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
