package relay

import (
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"fdrop/internal/protocol"
)

func testToken(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func testKey(s string) string {
	return string(testToken(s))
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func startTestRelay(t *testing.T, cfg Config) (string, *Relay) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := New(cfg)

	served := make(chan struct{})
	go func() {
		r.Serve(ln)
		close(served)
	}()
	t.Cleanup(func() {
		r.Shutdown()
		ln.Close()
		<-served
		r.Wait()
	})
	return ln.Addr().String(), r
}

func dialRelay(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition non remplie avant expiration")
}

func assertStatus(t *testing.T, c net.Conn, want byte) {
	t.Helper()
	got, err := protocol.ReadStatus(c)
	if err != nil {
		t.Fatalf("lecture du statut: %v", err)
	}
	if got != want {
		t.Fatalf("statut = %d, attendu %d", got, want)
	}
}

func TestRelayPairsAndTunnels(t *testing.T) {
	addr, r := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 2 * time.Second})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("ABC123")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.waiting[testKey("ABC123")] != nil
	})

	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("ABC123")); err != nil {
		t.Fatal(err)
	}

	assertStatus(t, sender, protocol.StatusOK)
	assertStatus(t, receiver, protocol.StatusOK)

	if _, err := sender.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(receiver, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("reçu %q, attendu %q", buf, "ping")
	}

	if _, err := receiver.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(sender, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("reçu %q, attendu %q", buf, "pong")
	}
}

func TestRelayClosesIdleTunnel(t *testing.T) {
	old := transferIdle
	transferIdle = 100 * time.Millisecond
	t.Cleanup(func() { transferIdle = old })

	addr, _ := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 2 * time.Second})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("IDLE1")); err != nil {
		t.Fatal(err)
	}
	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("IDLE1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, sender, protocol.StatusOK)
	assertStatus(t, receiver, protocol.StatusOK)

	if _, err := sender.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("tunnel inactif toujours ouvert, erreur %v", err)
	}
}

func TestRelayClosesSlowTunnel(t *testing.T) {
	old := transferIdle
	transferIdle = 300 * time.Millisecond
	t.Cleanup(func() { transferIdle = old })

	addr, _ := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 2 * time.Second})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("SLOW1")); err != nil {
		t.Fatal(err)
	}
	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("SLOW1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, sender, protocol.StatusOK)
	assertStatus(t, receiver, protocol.StatusOK)

	one := make([]byte, 1)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := sender.Write([]byte("x")); err != nil {
			return
		}
		if _, err := receiver.Read(one); err != nil {
			if isTimeout(err) {
				t.Fatalf("tunnel lent toujours ouvert, %v", err)
			}
			return
		}
		if _, err := receiver.Write([]byte("y")); err != nil {
			return
		}
		if _, err := sender.Read(one); err != nil {
			if isTimeout(err) {
				t.Fatalf("tunnel lent toujours ouvert, %v", err)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("tunnel lent toujours ouvert")
}

func TestRelayUnknownSession(t *testing.T) {
	addr, _ := startTestRelay(t, Config{MaxConns: 10, SessionTTL: time.Second})

	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("NOPE")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, receiver, protocol.StatusNoSession)
}

func TestRelayRejectsDuplicateCode(t *testing.T) {
	addr, r := startTestRelay(t, Config{MaxConns: 10, SessionTTL: time.Second})

	first := dialRelay(t, addr)
	if err := protocol.WriteJoin(first, protocol.RoleSender, testToken("SAME1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.waiting[testKey("SAME1")] != nil
	})

	second := dialRelay(t, addr)
	if err := protocol.WriteJoin(second, protocol.RoleSender, testToken("SAME1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, second, protocol.StatusCodeInUse)
}

func TestRelayDropsWaitingSenderOnDisconnect(t *testing.T) {
	addr, r := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 10 * time.Second})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("GONE1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.waiting[testKey("GONE1")] != nil
	})

	sender.Close()
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.waiting[testKey("GONE1")] == nil
	})

	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("GONE1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, receiver, protocol.StatusNoSession)
}

func TestRelayRejectsConsumedCode(t *testing.T) {
	addr, _ := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 5 * time.Second})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("ONCE1")); err != nil {
		t.Fatal(err)
	}
	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("ONCE1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, sender, protocol.StatusOK)
	assertStatus(t, receiver, protocol.StatusOK)

	again := dialRelay(t, addr)
	if err := protocol.WriteJoin(again, protocol.RoleSender, testToken("ONCE1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, again, protocol.StatusCodeInUse)
}

func TestRelayReleasesConsumedCodeAfterTTL(t *testing.T) {
	addr, r := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 300 * time.Millisecond})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("ONCE2")); err != nil {
		t.Fatal(err)
	}
	receiver := dialRelay(t, addr)
	if err := protocol.WriteJoin(receiver, protocol.RoleReceiver, testToken("ONCE2")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, sender, protocol.StatusOK)
	assertStatus(t, receiver, protocol.StatusOK)

	time.Sleep(400 * time.Millisecond)
	again := dialRelay(t, addr)
	if err := protocol.WriteJoin(again, protocol.RoleSender, testToken("ONCE2")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.waiting[testKey("ONCE2")] != nil
	})
}

func TestRelayExpiresWaitingSession(t *testing.T) {
	addr, r := startTestRelay(t, Config{MaxConns: 10, SessionTTL: 50 * time.Millisecond})

	sender := dialRelay(t, addr)
	if err := protocol.WriteJoin(sender, protocol.RoleSender, testToken("TTL1")); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, sender, protocol.StatusExpired)

	r.mu.Lock()
	_, exists := r.waiting[testKey("TTL1")]
	r.mu.Unlock()
	if exists {
		t.Fatal("la session expirée est toujours dans la table")
	}
}

func TestRelayRateLimitsAttempts(t *testing.T) {
	addr, r := startTestRelay(t, Config{MaxConns: 10, SessionTTL: time.Second})

	for i := 1; i <= maxAttempts; i++ {
		c := dialRelay(t, addr)
		if err := protocol.WriteJoin(c, protocol.RoleSender, testToken("LIMIT")); err != nil {
			t.Fatalf("tentative %d: write join: %v", i, err)
		}
		c.Close()
		time.Sleep(1 * time.Millisecond)
	}

	r.mu.Lock()
	if got := len(r.attempts["127.0.0.1"]); got != maxAttempts {
		t.Fatalf("tentatives = %d, attendu %d", got, maxAttempts)
	}
	r.mu.Unlock()

	c := dialRelay(t, addr)
	if err := protocol.WriteJoin(c, protocol.RoleSender, testToken("LIMIT")); err != nil {
	}
	c.Close()

	r.mu.Lock()
	defer r.mu.Unlock()
	if got := len(r.attempts["127.0.0.1"]); got != maxAttempts {
		t.Fatalf("tentatives après refus = %d, attendu %d", got, maxAttempts)
	}
}
