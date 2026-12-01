//go:build with_utls

package v2raykcp

import (
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

// decoyHandler is a plain TLS server behind mKCP: it reports whether the REALITY decoy request (an HTTP/2 preface)
// arrives after the handshake.
type decoyHandler struct {
	config  *stdTLS.Config
	preface chan error
}

func (h decoyHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	server := stdTLS.Server(conn, h.config)
	_ = server.SetDeadline(time.Now().Add(15 * time.Second))
	line := make([]byte, len(http2.ClientPreface))
	_, err := io.ReadFull(server, line)
	if err == nil && string(line) != http2.ClientPreface {
		err = E.New("not an HTTP/2 preface: ", line)
	}
	h.preface <- err
}

// A failed REALITY verification over mKCP returns from the dial while the decoy request still runs on the
// connection; the dial must leave the connection open so the request reaches the server, as the TCP dialer does.
func TestKCPRealityVerificationFailureKeepsTheDecoyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	privateKey, publicKey, err := tls.GenerateCertificate(nil, nil, time.Now, "www.example.com", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := stdTLS.X509KeyPair(publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := decoyHandler{
		config:  &stdTLS.Config{Certificates: []stdTLS.Certificate{certificate}, NextProtos: []string{http2.NextProtoTLS, "http/1.1"}},
		preface: make(chan error, 1),
	}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(ctx, log.NewNOPFactory().Logger(), option.V2RayKCPOptions{}, nil, handler)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.ServePacket(packetConn)

	tlsConfig, err := tls.NewRealityClient(ctx, logger.NOP(), "www.example.com", option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "www.example.com",
		Certificate: badoption.Listable[string]{string(publicKey)},
		UTLS:        &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		Reality:     &option.OutboundRealityOptions{Enabled: true, PublicKey: "yAnz5TF-lXXJte14tji3zlMNq-hd2rYUIgJBgB3fBmk", ShortID: "ab"},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ctx, N.SystemDialer, M.SocksaddrFromNet(packetConn.LocalAddr()), option.V2RayKCPOptions{}, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.DialContext(ctx)
	if err == nil {
		conn.Close()
		t.Fatal("REALITY verification passed against a plain TLS server")
	}
	if !tls.IsRealityVerificationFailed(err) {
		t.Fatal("expected a REALITY verification failure, got ", err)
	}
	select {
	case err = <-handler.preface:
		if err != nil {
			t.Fatal("the decoy request did not complete: ", err)
		}
	case <-ctx.Done():
		t.Fatal("the decoy request never arrived")
	}
}
