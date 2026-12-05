package peer

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"testing"

	"fdrop/internal/protocol"
)

func TestAuthenticateRoundTrip(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	receiverID, err := NewIdentity(protocol.RoleReceiver)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, sha256.Size)

	serverSide, clientSide := tcpPair(t)
	senderDone := make(chan error, 1)
	go func() {
		conn, _, err := Secure(serverSide, protocol.RoleSender, senderID, "")
		if err != nil {
			senderDone <- err
			return
		}
		defer conn.Close()
		senderDone <- Authenticate(conn, protocol.RoleSender, key)
	}()

	conn, _, err := Secure(clientSide, protocol.RoleReceiver, receiverID, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := Authenticate(conn, protocol.RoleReceiver, key); err != nil {
		t.Fatal(err)
	}
	if err := <-senderDone; err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticateRejectsDifferentKey(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	receiverID, err := NewIdentity(protocol.RoleReceiver)
	if err != nil {
		t.Fatal(err)
	}

	serverSide, clientSide := tcpPair(t)
	senderDone := make(chan error, 1)
	go func() {
		conn, _, err := Secure(serverSide, protocol.RoleSender, senderID, "")
		if err != nil {
			senderDone <- err
			return
		}
		defer conn.Close()
		senderDone <- Authenticate(conn, protocol.RoleSender, bytes.Repeat([]byte{1}, sha256.Size))
	}()

	conn, _, err := Secure(clientSide, protocol.RoleReceiver, receiverID, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	receiverErr := Authenticate(conn, protocol.RoleReceiver, bytes.Repeat([]byte{2}, sha256.Size))

	if err := <-senderDone; !errors.Is(err, ErrAuth) {
		t.Fatalf("sender erreur = %v, attendu %v", err, ErrAuth)
	}
	if receiverErr == nil {
		t.Fatal("receiver a accepté une clé différente")
	}
}

func TestAuthenticateRejectsTerminatedTLS(t *testing.T) {
	senderID, err := NewIdentity(protocol.RoleSender)
	if err != nil {
		t.Fatal(err)
	}
	receiverID, err := NewIdentity(protocol.RoleReceiver)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{9}, sha256.Size)

	senderNet, midClientNet := tcpPair(t)
	midServerNet, receiverNet := tcpPair(t)

	senderDone := make(chan error, 1)
	go func() {
		conn, _, err := Secure(senderNet, protocol.RoleSender, senderID, "")
		if err != nil {
			senderDone <- err
			return
		}
		defer conn.Close()
		senderDone <- Authenticate(conn, protocol.RoleSender, key)
	}()

	receiverDone := make(chan error, 1)
	go func() {
		conn, _, err := Secure(receiverNet, protocol.RoleReceiver, receiverID, "")
		if err != nil {
			receiverDone <- err
			return
		}
		defer conn.Close()
		receiverDone <- Authenticate(conn, protocol.RoleReceiver, key)
	}()

	go func() {
		upID, err := NewIdentity(protocol.RoleReceiver)
		if err != nil {
			return
		}
		downID, err := NewIdentity(protocol.RoleSender)
		if err != nil {
			return
		}
		upCfg := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, Certificates: []tls.Certificate{upID.Cert}}
		up := tls.Client(midClientNet, upCfg)
		if err := up.Handshake(); err != nil {
			return
		}
		defer up.Close()
		downCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{downID.Cert}}
		down := tls.Server(midServerNet, downCfg)
		if err := down.Handshake(); err != nil {
			return
		}
		defer down.Close()
		go io.Copy(up, down)
		io.Copy(down, up)
	}()

	if err := <-senderDone; !errors.Is(err, ErrAuth) {
		t.Fatalf("sender erreur = %v, attendu %v", err, ErrAuth)
	}
	if err := <-receiverDone; err == nil {
		t.Fatal("receiver a accepté un tunnel terminé")
	}
}
