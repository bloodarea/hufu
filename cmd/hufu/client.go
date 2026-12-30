// Client assembly uses the existing pin verifier and defaults to OS secure storage.
// Remote errors and payloads must never be interpolated into diagnostics.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

const clientIdentityAccount = "hufu-client"

type clientDependencies struct {
	store identity.SecureStore
	dial  func(context.Context, string, *identity.Device, *tunnel.TrustStore, tunnel.ClientOptions) (*tls.Conn, error)
}
type clientConfig struct {
	dataDir, server              string
	identityFile, passphraseFile string
	timeout                      time.Duration
	pinOnly                      bool
	deps                         clientDependencies
}

func defaultDependencies() clientDependencies {
	return clientDependencies{store: identity.NewKeyringStore("hufu"), dial: tunnel.DialTLS}
}
func (c *clientConfig) loadDevice(create bool) (*identity.Device, error) {
	if c.usesEncryptedIdentity() {
		return c.encryptedDevice(create)
	}
	device, err := identity.LoadDevice(c.deps.store, clientIdentityAccount)
	if err == nil {
		return device, nil
	}
	if errors.Is(err, identity.ErrSecureStoreUnavailable) {
		return nil, errors.New(identity.SecureStorageUnavailableMessage)
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return nil, errors.New("cannot load device identity")
	}
	if !create {
		return nil, errors.New("device identity not found; run hufu bind first")
	}
	device, err = identity.GenerateDevice(clientIdentityAccount, identity.DefaultCertificateValidity)
	if err != nil {
		return nil, errors.New("cannot generate device identity")
	}
	if _, err = identity.SaveDevice(c.deps.store, clientIdentityAccount, device, nil); err != nil {
		return nil, errors.New(identity.SecureStorageUnavailableMessage)
	}
	return device, nil
}
func (c *clientConfig) connect(ctx context.Context, create bool) (*tunnel.Session, error) {
	session, _, err := c.connectDevice(ctx, create)
	return session, err
}
func (c *clientConfig) connectDevice(ctx context.Context, create bool) (*tunnel.Session, *identity.Device, error) {
	if c.server == "" {
		return nil, nil, errors.New("requires --server host:port or HUFU_SERVER")
	}
	root, err := clientDataDir(c.dataDir)
	if err != nil {
		return nil, nil, err
	}
	trust := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: filepath.Join(root, "trust")})
	if _, err = trust.Pins(ctx, c.server); err != nil {
		return nil, nil, errors.New("server trust unavailable; run hufu trust add --server host:port --pin sha256:<hex>")
	}
	device, err := c.loadDevice(create)
	if err != nil {
		return nil, nil, err
	}
	conn, err := c.deps.dial(ctx, c.server, device, trust, tunnel.ClientOptions{SPKIPinOnly: c.pinOnly})
	if err != nil {
		return nil, nil, errors.New("cannot connect to pinned Hufu server (network, TLS, or device admission failed)")
	}
	session, err := tunnel.NewClientSession(conn, tunnel.SessionOptions{})
	if err != nil {
		_ = conn.Close()
		return nil, nil, errors.New("cannot open Hufu tunnel session")
	}
	return session, device, nil
}

var requestSequence atomic.Uint64

func controlCall(ctx context.Context, session *tunnel.Session, method string, payload any) (json.RawMessage, error) {
	stream, err := session.OpenControl(ctx)
	if err != nil {
		return nil, errors.New("control connection unavailable")
	}
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("invalid control request")
	}
	id := fmt.Sprintf("client-%d", requestSequence.Add(1))
	if protocol.WriteControlFrame(stream, protocol.ControlFrame{ID: id, Method: method, Payload: raw}) != nil {
		return nil, errors.New("cannot send control request")
	}
	response, err := protocol.ReadControlFrame(stream)
	if err != nil {
		return nil, errors.New("cannot read control response")
	}
	if response.ID != id || response.Method != method || response.Error.Failed() {
		return nil, errors.New("server rejected control request")
	}
	return response.Payload, nil
}
