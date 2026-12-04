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

// Receive lit le flux jusqu'à la fermeture et renvoie le nombre d'octets.
func Receive(r io.Reader) (int64, error) {
	return io.Copy(io.Discard, r)
}
