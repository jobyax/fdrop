package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"fdrop/internal/peer"
	"fdrop/internal/protocol"
	"fdrop/internal/relay"
	"fdrop/internal/transfer"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "relay":
		runRelay(os.Args[2:])
	case "send":
		runJoin("send", protocol.RoleSender, os.Args[2:])
	case "receive":
		runJoin("receive", protocol.RoleReceiver, os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: %s relay [options]\n", os.Args[0])
	fmt.Fprintf(os.Stderr, "       %s send -file PATH [-code CODE] [-relay addr] [-join-timeout 15m]\n", os.Args[0])
	fmt.Fprintf(os.Stderr, "       %s receive -code CODE -out PATH [-fingerprint HEX] [-relay addr] [-join-timeout 15m]\n", os.Args[0])
	os.Exit(2)
}

func runJoin(name string, role byte, args []string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	addr := fs.String("relay", "127.0.0.1:7000", "adresse du relay")
	code := fs.String("code", "", "code de partage")
	joinTimeout := fs.Duration("join-timeout", peer.DefaultJoinTimeout, "attente du pair, doit dépasser le session-ttl du relay")
	var file, out, expected *string
	if role == protocol.RoleSender {
		file = fs.String("file", "", "fichier à envoyer")
	} else {
		out = fs.String("out", "", "fichier de destination")
		expected = fs.String("fingerprint", "", "empreinte attendue du Sender")
	}
	fs.Parse(args)
	if file != nil && *file == "" {
		fmt.Fprintf(os.Stderr, "%s: -file requis\n", name)
		os.Exit(2)
	}
	if out != nil && *out == "" {
		fmt.Fprintf(os.Stderr, "%s: -out requis\n", name)
		os.Exit(2)
	}
	if *joinTimeout <= 0 {
		fmt.Fprintf(os.Stderr, "%s: -join-timeout doit être positif\n", name)
		os.Exit(2)
	}
	if out != nil {
		if err := transfer.CheckDest(*out); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
	}
	identity, err := peer.NewIdentity(role)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
	if *code == "" && role == protocol.RoleSender {
		generated, err := protocol.GenerateCode()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
		*code = generated
		fmt.Printf("Code de partage — %s\n", *code)
	}
	if *code == "" {
		fmt.Fprintf(os.Stderr, "%s: -code requis\n", name)
		os.Exit(2)
	}
	norm, ok := protocol.NormalizeCode(*code)
	if !ok {
		fmt.Fprintf(os.Stderr, "%s: code invalide\n", name)
		os.Exit(2)
	}
	token, key, err := protocol.Derive(norm)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
	*code = norm
	if role == protocol.RoleSender {
		fmt.Printf("Empreinte — %s\n", identity.Fingerprint)
	}

	conn, status, err := peer.Join(*addr, token, role, *joinTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
	if conn == nil {
		fmt.Fprintf(os.Stderr, "%s: %s\n", name, statusMessage(status))
		os.Exit(1)
	}
	fp := ""
	if expected != nil {
		fp = *expected
	}
	secure, peerFP, err := peer.Secure(conn, role, identity, fp)
	if err != nil {
		conn.Close()
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
	defer secure.Close()
	if err := peer.Authenticate(secure, role, key); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}

	if role == protocol.RoleSender {
		fmt.Println("Receiver connecté, prêt pour le transfert")
	} else {
		fmt.Println("Sender connecté, prêt pour la réception")
	}
	fmt.Printf("Canal chiffré — %s\n", tls.VersionName(secure.ConnectionState().Version))
	if expected != nil {
		state := "non vérifiée"
		if *expected != "" {
			state = "vérifiée"
		}
		fmt.Printf("Empreinte du Sender — %s (%s)\n", peerFP, state)
	}

	switch {
	case file != nil:
		res, err := transfer.Send(secure, *file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
		fmt.Printf("Fichier envoyé — %d octets\n", res.Bytes)
		fmt.Printf("SHA-256 — %x\n", res.Digest)
	case role == protocol.RoleReceiver:
		res, err := transfer.ReceiveTo(secure, *out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
		ext := filepath.Ext(res.Metadata.Name)
		if ext == "" {
			ext = "sans extension"
		}
		fmt.Printf("Fichier reçu — %s (%s), %d octets\n", res.Metadata.Name, ext, res.Bytes)
		fmt.Printf("SHA-256 — %x\n", res.Digest)
		fmt.Println("Intégrité vérifiée")
		fmt.Printf("Fichier écrit — %s\n", res.Path)
	}
}

func statusMessage(status byte) string {
	switch status {
	case protocol.StatusNoSession:
		return "aucune session pour ce code"
	case protocol.StatusCodeInUse:
		return "code déjà utilisé"
	case protocol.StatusBadRequest:
		return "requête invalide"
	case protocol.StatusExpired:
		return "session expirée"
	default:
		return fmt.Sprintf("statut relay inconnu (%d)", status)
	}
}

func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	addr := fs.String("addr", ":7000", "adresse d'écoute TCP")
	maxConns := fs.Int("max-conns", 256, "connexions simultanées maximales")
	ttl := fs.Duration("session-ttl", 10*time.Minute, "attente maximale d'un pair")
	fs.Parse(args)
	if *addr == "" || *maxConns < 1 || *ttl <= 0 {
		fmt.Fprintln(os.Stderr, "relay: -addr, -max-conns et -session-ttl doivent être valides")
		os.Exit(2)
	}

	logger := log.New(os.Stderr, "relay: ", log.LstdFlags|log.Lmsgprefix)
	r := relay.New(relay.Config{MaxConns: *maxConns, SessionTTL: *ttl})

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Fatal(err)
	}
	logger.Printf("écoute sur %s", ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		logger.Print("arrêt en cours")
		r.Shutdown()
		ln.Close()
	}()

	if err := r.Serve(ln); err != nil {
		logger.Printf("serveur: %v", err)
	}
	r.Shutdown()
	r.Wait()
	logger.Print("arrêté")
}
