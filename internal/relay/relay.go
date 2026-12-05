// Package relay associe deux clients et copie leurs octets sans les lire.
package relay

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"fdrop/internal/protocol"
)

const (
	joinTimeout   = 30 * time.Second
	statusTimeout = 10 * time.Second
	// maxAttempts 10 essais IP
	maxAttempts = 10
	// attemptWindow 1 min fenetre
	attemptWindow = time.Minute
	// blockDuration blocage 10 min
	blockDuration = 10 * time.Minute
)

// transferIdle coupe un tunnel sans octets échangés.
var transferIdle = 5 * time.Minute

// minRateBps impose un débit minimal par tunnel.
const minRateBps = 1024

// Config règle les limites du relay.
type Config struct {
	MaxConns   int
	SessionTTL time.Duration
}

// Relay associe les pairs et relaie leurs flux.
type Relay struct {
	cfg Config

	mu       sync.Mutex
	waiting  map[string]*session
	used     map[string]time.Time
	conns    map[net.Conn]struct{}
	attempts map[string][]time.Time
	blocked  map[string]time.Time
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup
}

type session struct {
	token   string
	conn    net.Conn
	matched chan net.Conn
	done    chan struct{}
}

// New crée un relay avec la configuration donnée.
func New(cfg Config) *Relay {
	return &Relay{
		cfg:      cfg,
		waiting:  make(map[string]*session),
		used:     make(map[string]time.Time),
		conns:    make(map[net.Conn]struct{}),
		attempts: make(map[string][]time.Time),
		blocked:  make(map[string]time.Time),
		done:     make(chan struct{}),
	}
}

// Serve accepte les connexions jusqu'à la fermeture du listener ou un arrêt.
func (r *Relay) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		ip := c.RemoteAddr().String()
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		if !r.allow(ip) {
			c.Close()
			continue
		}
		if !r.track(c) {
			// Limite atteinte et rôle encore inconnu, donc aucun statut à envoyer.
			c.Close()
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.handle(c)
		}()
	}
}

// Shutdown ferme toutes les connexions suivies. Idempotent.
func (r *Relay) Shutdown() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	close(r.done)
	conns := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()

	for _, c := range conns {
		c.Close()
	}
}

// Wait attend la fin de tous les handlers.
func (r *Relay) Wait() {
	r.wg.Wait()
}

func (r *Relay) handle(c net.Conn) {
	defer r.untrack(c)
	defer c.Close()

	// Le join doit arriver vite pour ne pas immobiliser une place.
	c.SetReadDeadline(time.Now().Add(joinTimeout))
	role, token, err := protocol.ReadJoin(c)
	if err != nil {
		if err == protocol.ErrInvalidJoin {
			r.reply(c, protocol.StatusBadRequest)
		}
		return
	}
	c.SetReadDeadline(time.Time{})

	switch role {
	case protocol.RoleSender:
		r.handleSender(c, string(token))
	case protocol.RoleReceiver:
		r.handleReceiver(c, string(token))
	}
}

func (r *Relay) handleSender(c net.Conn, token string) {
	s := &session{token: token, conn: c, matched: make(chan net.Conn, 1), done: make(chan struct{})}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.pruneUsedLocked(time.Now())
	if _, used := r.used[token]; used {
		r.mu.Unlock()
		r.reply(c, protocol.StatusCodeInUse)
		return
	}
	if _, exists := r.waiting[token]; exists {
		r.mu.Unlock()
		r.reply(c, protocol.StatusCodeInUse)
		return
	}
	r.waiting[token] = s
	r.mu.Unlock()
	// Ce done libère un Receiver qui attend la fin du tunnel.
	defer close(s.done)

	gone, stopWatch := watchClosed(c)
	peer, ok := r.awaitReceiver(s, gone)
	stopWatch()
	if !ok {
		r.reply(c, protocol.StatusExpired)
		return
	}
	if err := r.reply(c, protocol.StatusOK); err != nil {
		peer.Close()
		return
	}
	bridge(c, peer)
}

// awaitReceiver attend un Receiver, l'expiration, l'arrêt ou la perte du Sender.
func (r *Relay) awaitReceiver(s *session, gone <-chan struct{}) (net.Conn, bool) {
	timer := time.NewTimer(r.cfg.SessionTTL)
	defer timer.Stop()

	select {
	case peer := <-s.matched:
		return peer, true
	case <-timer.C:
		r.mu.Lock()
		if r.waiting[s.token] == s {
			delete(r.waiting, s.token)
			r.mu.Unlock()
			return nil, false
		}
		r.mu.Unlock()
		// Un Receiver a pris la session entre-temps, on l'accepte.
		return <-s.matched, true
	case <-gone:
		r.mu.Lock()
		if r.waiting[s.token] == s {
			delete(r.waiting, s.token)
			r.mu.Unlock()
			return nil, false
		}
		r.mu.Unlock()
		// Un Receiver a pris la session juste avant la déconnexion.
		return <-s.matched, true
	case <-r.done:
		return nil, false
	}
}

// watchClosed signale la fermeture d'une connexion en attente de pair.
func watchClosed(c net.Conn) (<-chan struct{}, func()) {
	gone := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [1]byte
		// shortcut, un octet envoyé avant l'appairage est perdu, à revoir si le protocole change.
		if _, err := c.Read(b[:]); err != nil {
			close(gone)
		}
	}()
	stop := func() {
		c.SetReadDeadline(time.Now())
		<-done
		c.SetReadDeadline(time.Time{})
	}
	return gone, stop
}

// pruneUsedLocked oublie les identifiants consommés depuis plus que le TTL.
func (r *Relay) pruneUsedLocked(now time.Time) {
	for token, exp := range r.used {
		if now.After(exp) {
			delete(r.used, token)
		}
	}
}

// allow autorise une tentative depuis l'adresse ip si elle n'est pas bloquée.
func (r *Relay) allow(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if until, blocked := r.blocked[ip]; blocked && now.Before(until) {
		return false
	}
	if until, blocked := r.blocked[ip]; blocked && !now.Before(until) {
		delete(r.blocked, ip)
	}
	stamps := r.attempts[ip]
	kept := stamps[:0]
	for _, t := range stamps {
		if now.Sub(t) < attemptWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxAttempts {
		r.attempts[ip] = kept
		r.blocked[ip] = now.Add(blockDuration)
		return false
	}
	r.attempts[ip] = append(kept, now)
	return true
}

func (r *Relay) handleReceiver(c net.Conn, token string) {
	// Le retrait de la table sous verrou garantit un seul Receiver gagnant.
	r.mu.Lock()
	s := r.waiting[token]
	if s == nil {
		r.mu.Unlock()
		r.reply(c, protocol.StatusNoSession)
		return
	}
	delete(r.waiting, token)
	r.used[token] = time.Now().Add(r.cfg.SessionTTL)
	r.mu.Unlock()

	s.matched <- c
	if err := r.reply(c, protocol.StatusOK); err != nil {
		s.conn.Close()
		return
	}
	<-s.done
}

func (r *Relay) reply(c net.Conn, status byte) error {
	c.SetWriteDeadline(time.Now().Add(statusTimeout))
	defer c.SetWriteDeadline(time.Time{})
	return protocol.WriteStatus(c, status)
}

func (r *Relay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || len(r.conns) >= r.cfg.MaxConns {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *Relay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

// bridge copie dans les deux sens et propage les demi-fermetures.
func bridge(a, b net.Conn) {
	var moved atomic.Int64
	idle := transferIdle
	ia := idleConn{Conn: a, idle: idle, moved: &moved}
	ib := idleConn{Conn: b, idle: idle, moved: &moved}
	stop := make(chan struct{})
	rateDone := make(chan struct{})
	go func() {
		defer close(rateDone)
		watchRate(a, b, &moved, stop, idle)
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(ia, ib)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		io.Copy(ib, ia)
		closeWrite(b)
	}()
	wg.Wait()
	close(stop)
	<-rateDone
	a.Close()
	b.Close()
}

// watchRate coupe un tunnel dont le débit moyen reste trop faible.
func watchRate(a, b net.Conn, moved *atomic.Int64, stop <-chan struct{}, idle time.Duration) {
	floor := int64(minRateBps) * idle.Nanoseconds() / int64(time.Second)
	ticker := time.NewTicker(idle)
	defer ticker.Stop()
	last := moved.Load()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			now := moved.Load()
			if now-last < floor {
				a.Close()
				b.Close()
				return
			}
			last = now
		}
	}
}

// idleConn arme un délai avant chaque lecture et chaque écriture.
type idleConn struct {
	net.Conn
	idle  time.Duration
	moved *atomic.Int64
}

func (c idleConn) Read(p []byte) (int, error) {
	c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	n, err := c.Conn.Read(p)
	c.moved.Add(int64(n))
	return n, err
}

func (c idleConn) Write(p []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(p)
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}
