package peer

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"testing"

	"fdrop/internal/protocol"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return server, client
}

func TestSecureRoundTrip(t *testing.T) {
	serverSide, clientSide := tcpPair(t)
	done := make(chan error, 1)
	go func() {
		conn, err := Secure(serverSide, protocol.RoleSender)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err != nil {
			done <- err
			return
		}
		_, err = conn.Write([]byte("pong"))
		done <- err
	}()

	conn, err := Secure(clientSide, protocol.RoleReceiver)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if v := conn.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Fatalf("version = %s, attendu %s", tls.VersionName(v), tls.VersionName(tls.VersionTLS13))
	}
	if len(conn.ConnectionState().PeerCertificates) != 1 {
		t.Fatal("certificat du Sender absent")
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "pong" {
		t.Fatalf("réponse = %q, attendu pong", reply)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSecureRejectsPlaintext(t *testing.T) {
	serverSide, clientSide := tcpPair(t)
	done := make(chan error, 1)
	go func() {
		_, err := Secure(serverSide, protocol.RoleSender)
		done <- err
	}()

	if _, err := fmt.Fprint(clientSide, "GET / HTTP/1.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	clientSide.Close()

	if err := <-done; err == nil {
		t.Fatal("erreur attendue pour un pair non TLS")
	}
}
