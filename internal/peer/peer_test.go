package peer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net"
	"testing"
	"time"

	"fdrop/internal/protocol"
)

func tokenOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

type joinInfo struct {
	role  byte
	token []byte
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
		role, token, err := protocol.ReadJoin(c)
		if err != nil {
			return
		}
		info <- joinInfo{role: role, token: token}
		protocol.WriteStatus(c, reply)
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), info
}

func TestJoinOK(t *testing.T) {
	addr, info := startStub(t, protocol.StatusOK)
	token := tokenOf("abc123")

	conn, status, err := Join(addr, token, protocol.RoleSender, DefaultJoinTimeout)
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
		if got.role != protocol.RoleSender || !bytes.Equal(got.token, token) {
			t.Fatalf("join = (%d, %x), attendu (%d, %x)", got.role, got.token, protocol.RoleSender, token)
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

	if _, _, err := Join(ln.Addr().String(), tokenOf("ABC123"), protocol.RoleSender, 50*time.Millisecond); !isTimeout(err) {
		t.Fatalf("erreur = %v, attendu un timeout", err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestJoinRefused(t *testing.T) {
	addr, _ := startStub(t, protocol.StatusNoSession)

	conn, status, err := Join(addr, tokenOf("NOPE"), protocol.RoleReceiver, DefaultJoinTimeout)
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
