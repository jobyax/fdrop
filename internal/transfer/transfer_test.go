package transfer

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"fdrop/internal/protocol"
)

func TestSendStreamsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.bin")
	data := bytes.Repeat([]byte("fdrop"), 20000)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var wire bytes.Buffer
	n, err := Send(&wire, path)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(data)) {
		t.Fatalf("octets = %d, attendu %d", n, len(data))
	}

	meta, err := protocol.ReadMetadata(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Name != "source.bin" || meta.Size != int64(len(data)) {
		t.Fatalf("métadonnées = %+v, attendu source.bin et %d octets", meta, len(data))
	}
	rest, err := io.ReadAll(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rest, data) {
		t.Fatal("contenu reçu différent du fichier")
	}
}

func TestReceiveToWritesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "destination.bin")
	data := bytes.Repeat([]byte("fdrop"), 20000)

	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "source.bin", Size: int64(len(data))}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)

	got, n, err := ReceiveTo(&wire, path)
	if err != nil {
		t.Fatal(err)
	}
	if got != meta {
		t.Fatalf("métadonnées = %+v, attendu %+v", got, meta)
	}
	if n != int64(len(data)) {
		t.Fatalf("octets = %d, attendu %d", n, len(data))
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, data) {
		t.Fatal("fichier écrit différent du flux")
	}
}

func TestReceiveToRejectsShortStream(t *testing.T) {
	data := []byte("court")
	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "court.bin", Size: int64(len(data)) + 10}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)

	if _, _, err := ReceiveTo(&wire, filepath.Join(t.TempDir(), "dest.bin")); err == nil {
		t.Fatal("erreur attendue pour un flux tronqué")
	}
}

func TestSendMissingFile(t *testing.T) {
	if _, err := Send(io.Discard, filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("erreur attendue pour un fichier absent")
	}
}

func TestSendDirectory(t *testing.T) {
	if _, err := Send(io.Discard, t.TempDir()); err == nil {
		t.Fatal("erreur attendue pour un dossier")
	}
}
