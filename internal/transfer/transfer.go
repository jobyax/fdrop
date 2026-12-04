// Package transfer stream les fichiers sur une connexion.
package transfer

import (
	"io"
	"os"
)

// Send copie le fichier dans w sans le charger entièrement.
func Send(w io.Writer, path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return io.Copy(w, f)
}

// ReceiveTo lit le flux et l'écrit dans path.
func ReceiveTo(r io.Reader, path string) (int64, error) {
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, err
}
