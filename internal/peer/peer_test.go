package peer

import (
	"errors"
	"net"
	"testing"
	"time"

	"fdrop/internal/protocol"
)

type joinInfo struct {
	role byte
	code string
}

func startStub(t *testing.T, reply byte) (string, <-chan joinInfo) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	info := make(chan joinInfo, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		role, code, err := protocol.ReadJoin(c)
		if err != nil {
			return
		}
		info <- joinInfo{role: role, code: code}
		protocol.WriteStatus(c, reply)
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), info
}

func TestJoinOK(t *testing.T) {
	addr, info := startStub(t, protocol.StatusOK)

	conn, status, err := Join(addr, "abc123", protocol.RoleSender, DefaultJoinTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatalf("connexion nil pour le statut %d", status)
	}
	defer conn.Close()
	if status != protocol.StatusOK {
		t.Fatalf("statut = %d, attendu %d", status, protocol.StatusOK)
	}

	select {
	case got := <-info:
		if got.role != protocol.RoleSender || got.code != "ABC123" {
			t.Fatalf("join = (%d, %q), attendu (%d, %q)", got.role, got.code, protocol.RoleSender, "ABC123")
		}
	case <-time.After(time.Second):
		t.Fatal("join non reçu par le relay")
	}
}

func TestJoinTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		protocol.ReadJoin(c)
		time.Sleep(200 * time.Millisecond)
	}()

	if _, _, err := Join(ln.Addr().String(), "ABC123", protocol.RoleSender, 50*time.Millisecond); !isTimeout(err) {
		t.Fatalf("erreur = %v, attendu un timeout", err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestJoinRefused(t *testing.T) {
	addr, _ := startStub(t, protocol.StatusNoSession)

	conn, status, err := Join(addr, "NOPE", protocol.RoleReceiver, DefaultJoinTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if conn != nil {
		conn.Close()
		t.Fatal("connexion non nil pour un statut refusé")
	}
	if status != protocol.StatusNoSession {
		t.Fatalf("statut = %d, attendu %d", status, protocol.StatusNoSession)
	}
}
