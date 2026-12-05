// Package transfer stream les fichiers sur une connexion.
package transfer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"fdrop/internal/protocol"
)

var errNotRegular = errors.New("fichier non régulier")

// ErrIntegrity signale une empreinte de fichier incorrecte.
var ErrIntegrity = errors.New("empreinte du fichier incorrecte")

// ErrDestExists signale une destination déjà présente.
var ErrDestExists = errors.New("fichier de destination existant")

// Result résume un transfert terminé.
type Result struct {
	Metadata protocol.Metadata
	Bytes    int64
	Digest   [sha256.Size]byte
	Path     string
}

// Send annonce les métadonnées, copie le fichier puis son empreinte.
func Send(w io.Writer, path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("ouverture %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Result{}, fmt.Errorf("taille %w", err)
	}
	if !info.Mode().IsRegular() {
		return Result{}, errNotRegular
	}
	meta := protocol.Metadata{Name: filepath.Base(path), Size: info.Size()}
	if err := protocol.WriteMetadata(w, meta); err != nil {
		return Result{}, fmt.Errorf("métadonnées %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), f)
	if err != nil {
		return Result{}, fmt.Errorf("copie %w", err)
	}
	var res Result
	copy(res.Digest[:], h.Sum(nil))
	if _, err := w.Write(res.Digest[:]); err != nil {
		return Result{}, fmt.Errorf("empreinte %w", err)
	}
	res.Metadata = meta
	res.Bytes = n
	return res, nil
}

// CheckDest refuse une destination déjà présente.
func CheckDest(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return ErrDestExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("destination %w", err)
	}
	return nil
}

// ReceiveTo écrit dans un .part puis le renomme après vérification.
func ReceiveTo(r io.Reader, path string) (Result, error) {
	if err := CheckDest(path); err != nil {
		return Result{}, err
	}
	meta, err := protocol.ReadMetadata(r)
	if err != nil {
		return Result{}, fmt.Errorf("métadonnées %w", err)
	}
	part := path + ".part"
	f, err := os.Create(part)
	if err != nil {
		return Result{}, fmt.Errorf("création %w", err)
	}
	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(f, h), r, meta.Size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(part)
		return Result{}, fmt.Errorf("copie %w", err)
	}
	var res Result
	if _, err := io.ReadFull(r, res.Digest[:]); err != nil {
		os.Remove(part)
		return Result{}, fmt.Errorf("empreinte %w", err)
	}
	if !bytes.Equal(h.Sum(nil), res.Digest[:]) {
		os.Remove(part)
		return Result{}, ErrIntegrity
	}
	// shortcut, une création concurrente après le contrôle peut encore être écrasée.
	if err := os.Rename(part, path); err != nil {
		os.Remove(part)
		return Result{}, fmt.Errorf("renommage %w", err)
	}
	res.Metadata = meta
	res.Bytes = n
	res.Path = path
	return res, nil
}
