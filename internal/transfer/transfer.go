// Package transfer stream les fichiers sur une connexion.
package transfer

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"fdrop/internal/protocol"
)

var errNotRegular = errors.New("fichier non régulier")

// Send annonce les métadonnées puis copie le fichier dans w.
func Send(w io.Writer, path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, errNotRegular
	}
	meta := protocol.Metadata{Name: filepath.Base(path), Size: info.Size()}
	if err := protocol.WriteMetadata(w, meta); err != nil {
		return 0, err
	}
	return io.Copy(w, f)
}

// ReceiveTo lit les métadonnées puis écrit le flux dans path.
func ReceiveTo(r io.Reader, path string) (protocol.Metadata, int64, error) {
	meta, err := protocol.ReadMetadata(r)
	if err != nil {
		return protocol.Metadata{}, 0, err
	}
	f, err := os.Create(path)
	if err != nil {
		return meta, 0, err
	}
	n, err := io.CopyN(f, r, meta.Size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return meta, n, err
}
