//go:build with_utls

package tls

import (
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func TestIsRealityVerificationFailed(t *testing.T) {
	t.Parallel()
	require.True(t, IsRealityVerificationFailed(errRealityVerificationFailed))
	require.True(t, IsRealityVerificationFailed(E.Cause(errRealityVerificationFailed, "TLS handshake")))
	require.False(t, IsRealityVerificationFailed(nil))
	require.False(t, IsRealityVerificationFailed(io.EOF))
	require.False(t, IsRealityVerificationFailed(E.New("reality verification failed")))
}

// A server that is no REALITY server fails verification; the decoy HTTP/2 request then runs on the same
// connection after ClientHandshake has returned, so the connection must stay open for it.
func TestRealityClient_VerificationFailureLeavesTheConnectionToTheDecoyRequest(t *testing.T) {
	t.Parallel()
	serverConfig, options := newRealityDecoyTestConfigs(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	preface := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			preface <- err
			return
		}
		defer conn.Close()
		preface <- readRealityDecoyRequest(conn, serverConfig)
	}()
	config, err := NewRealityClient(context.Background(), logger.NOP(), "www.example.com", options)
	require.NoError(t, err)
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	_, err = ClientHandshake(context.Background(), conn, config)
	require.True(t, IsRealityVerificationFailed(err), "handshake error: %v", err)
	select {
	case err = <-preface:
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("the decoy request never arrived")
	}
}

// newRealityDecoyTestConfigs returns a plain TLS server for www.example.com and REALITY client options that trust
// its certificate, so the handshake completes and verification fails.
func newRealityDecoyTestConfigs(t testing.TB) (*stdTLS.Config, option.OutboundTLSOptions) {
	t.Helper()
	privateKey, publicKey, err := GenerateCertificate(nil, nil, time.Now, "www.example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	certificate, err := stdTLS.X509KeyPair(publicKey, privateKey)
	require.NoError(t, err)
	return &stdTLS.Config{Certificates: []stdTLS.Certificate{certificate}, NextProtos: []string{http2.NextProtoTLS, "http/1.1"}},
		option.OutboundTLSOptions{
			Enabled:     true,
			ServerName:  "www.example.com",
			Certificate: badoption.Listable[string]{string(publicKey)},
			UTLS:        &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
			Reality:     &option.OutboundRealityOptions{Enabled: true, PublicKey: "yAnz5TF-lXXJte14tji3zlMNq-hd2rYUIgJBgB3fBmk", ShortID: "ab"},
		}
}

// readRealityDecoyRequest completes the TLS handshake on conn and waits for the HTTP/2 client preface.
func readRealityDecoyRequest(conn net.Conn, config *stdTLS.Config) error {
	server := stdTLS.Server(conn, config)
	err := server.SetDeadline(time.Now().Add(15 * time.Second))
	if err != nil {
		return err
	}
	line := make([]byte, len(http2.ClientPreface))
	_, err = io.ReadFull(server, line)
	if err != nil {
		return E.Cause(err, "read the decoy request")
	}
	if string(line) != http2.ClientPreface {
		return E.New("not an HTTP/2 preface: ", line)
	}
	return nil
}
