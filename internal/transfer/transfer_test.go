package transfer

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSendStreamsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.bin")
	data := bytes.Repeat([]byte("fdrop"), 20000)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	n, err := Send(&buf, path)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(data)) {
		t.Fatalf("octets = %d, attendu %d", n, len(data))
	}
	if !bytes.Equal(buf.Bytes(), data) {
		t.Fatal("contenu reçu différent du fichier")
	}
}

func TestReceiveToWritesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "destination.bin")
	data := bytes.Repeat([]byte("fdrop"), 20000)

	n, err := ReceiveTo(bytes.NewReader(data), path)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(data)) {
		t.Fatalf("octets = %d, attendu %d", n, len(data))
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("fichier écrit différent du flux")
	}
}

func TestSendMissingFile(t *testing.T) {
	if _, err := Send(io.Discard, filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("erreur attendue pour un fichier absent")
	}
}
