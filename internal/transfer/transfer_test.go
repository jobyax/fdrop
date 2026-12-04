package transfer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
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
	res, err := Send(&wire, path)
	if err != nil {
		t.Fatal(err)
	}
	if res.Bytes != int64(len(data)) {
		t.Fatalf("octets = %d, attendu %d", res.Bytes, len(data))
	}
	if res.Digest != sha256.Sum256(data) {
		t.Fatalf("empreinte = %x, attendu %x", res.Digest, sha256.Sum256(data))
	}

	meta, err := protocol.ReadMetadata(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Name != "source.bin" || meta.Size != int64(len(data)) {
		t.Fatalf("métadonnées = %+v, attendu source.bin et %d octets", meta, len(data))
	}
	body := make([]byte, len(data))
	if _, err := io.ReadFull(&wire, body); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, data) {
		t.Fatal("contenu reçu différent du fichier")
	}
	var digest [sha256.Size]byte
	if _, err := io.ReadFull(&wire, digest[:]); err != nil {
		t.Fatal(err)
	}
	if digest != res.Digest {
		t.Fatalf("empreinte transmise = %x, attendu %x", digest, res.Digest)
	}
	if wire.Len() != 0 {
		t.Fatalf("%d octets en trop après l'empreinte", wire.Len())
	}
}

func TestReceiveToWritesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "destination.bin")
	data := bytes.Repeat([]byte("fdrop"), 20000)
	digest := sha256.Sum256(data)

	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "source.bin", Size: int64(len(data))}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)
	wire.Write(digest[:])

	res, err := ReceiveTo(&wire, path)
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata != meta {
		t.Fatalf("métadonnées = %+v, attendu %+v", res.Metadata, meta)
	}
	if res.Bytes != int64(len(data)) {
		t.Fatalf("octets = %d, attendu %d", res.Bytes, len(data))
	}
	if res.Digest != digest {
		t.Fatalf("empreinte = %x, attendu %x", res.Digest, digest)
	}
	if res.Path != path {
		t.Fatalf("chemin écrit = %s, attendu %s", res.Path, path)
	}
	if _, err := os.Stat(path + ".part"); !os.IsNotExist(err) {
		t.Fatal("fichier temporaire laissé après le renommage")
	}
	content, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, data) {
		t.Fatal("fichier écrit différent du flux")
	}
}

func TestReceiveToReplacesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existant.bin")
	if err := os.WriteFile(path, []byte("ancien contenu"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := []byte("nouveau contenu")
	digest := sha256.Sum256(data)

	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "source.bin", Size: int64(len(data))}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)
	wire.Write(digest[:])

	if _, err := ReceiveTo(&wire, path); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "nouveau contenu" {
		t.Fatalf("fichier final = %q, attendu le nouveau contenu", content)
	}
}

func TestReceiveToKeepsPartOnRenameFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dossier")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("contenu")
	digest := sha256.Sum256(data)

	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "source.bin", Size: int64(len(data))}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)
	wire.Write(digest[:])

	if _, err := ReceiveTo(&wire, path); err == nil {
		t.Fatal("erreur attendue quand le renommage échoue")
	}
	if _, err := os.Stat(path + ".part"); err != nil {
		t.Fatalf("fichier temporaire perdu après un renommage impossible %v", err)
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

	if _, err := ReceiveTo(&wire, filepath.Join(t.TempDir(), "dest.bin")); !errors.Is(err, io.EOF) {
		t.Fatalf("erreur = %v, attendu un flux tronqué", err)
	}
}

func TestReceiveToRejectsMissingDigest(t *testing.T) {
	data := []byte("court")
	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "court.bin", Size: int64(len(data))}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)

	if _, err := ReceiveTo(&wire, filepath.Join(t.TempDir(), "dest.bin")); err == nil {
		t.Fatal("erreur attendue sans empreinte")
	}
}

func TestReceiveToRejectsCorruptDigest(t *testing.T) {
	data := []byte("données corrompues")
	var wire bytes.Buffer
	meta := protocol.Metadata{Name: "corrompu.bin", Size: int64(len(data))}
	if err := protocol.WriteMetadata(&wire, meta); err != nil {
		t.Fatal(err)
	}
	wire.Write(data)
	wire.Write(make([]byte, sha256.Size))

	path := filepath.Join(t.TempDir(), "dest.bin")
	if err := os.WriteFile(path, []byte("ancien contenu"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ReceiveTo(&wire, path)
	if !errors.Is(err, ErrIntegrity) {
		t.Fatalf("erreur = %v, attendu %v", err, ErrIntegrity)
	}
	if _, err := os.Stat(path + ".part"); !os.IsNotExist(err) {
		t.Fatal("fichier corrompu conservé sur disque")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "ancien contenu" {
		t.Fatalf("fichier final modifié malgré l'échec")
	}
}

func TestSendMissingFile(t *testing.T) {
	_, err := Send(io.Discard, filepath.Join(t.TempDir(), "absent"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("erreur = %v, attendu un fichier absent", err)
	}
}

func TestSendDirectory(t *testing.T) {
	if _, err := Send(io.Discard, t.TempDir()); err == nil {
		t.Fatal("erreur attendue pour un dossier")
	}
}
