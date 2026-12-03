package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fdrop/internal/relay"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "relay":
		runRelay(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: %s relay [-addr host:port]\n", os.Args[0])
	os.Exit(2)
}

func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	addr := fs.String("addr", ":7000", "adresse d'écoute TCP")
	maxConns := fs.Int("max-conns", 256, "connexions simultanées maximales")
	ttl := fs.Duration("session-ttl", 2*time.Minute, "attente maximale d'un pair")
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
