// Package peer ouvre les connexions des clients vers le relay.
package peer

import (
	"net"
	"time"

	"fdrop/internal/protocol"
)

const (
	dialTimeout = 30 * time.Second
	// DefaultJoinTimeout borne l'attente du pair après le join.
	DefaultJoinTimeout = 15 * time.Minute
)

// Join ouvre une connexion et renvoie le statut du relay.
func Join(addr string, token []byte, role byte, wait time.Duration) (net.Conn, byte, error) {
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, 0, err
	}
	conn.SetDeadline(time.Now().Add(wait))
	if err := protocol.WriteJoin(conn, role, token); err != nil {
		conn.Close()
		return nil, 0, err
	}
	status, err := protocol.ReadStatus(conn)
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	if status != protocol.StatusOK {
		conn.Close()
		return nil, status, nil
	}
	conn.SetDeadline(time.Time{})
	return conn, status, nil
}
