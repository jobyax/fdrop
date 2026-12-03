package protocol

import (
	"bytes"
	"errors"
	"io"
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
