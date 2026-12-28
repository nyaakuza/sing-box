package vless

import (
	"context"
	stdtls "crypto/tls"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/vless"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// NewStrictVisionOutbound checks the negotiated TLS parameters before either
// the TCP or XUDP path writes a VLESS request.
func NewStrictVisionOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.VLESSOutboundOptions) (*Outbound, error) {
	if options.Flow != vless.FlowVision || options.TLS == nil || !options.TLS.Enabled || options.TLS.Insecure ||
		options.Transport != nil || options.Multiplex != nil && options.Multiplex.Enabled ||
		options.PacketEncoding != nil && *options.PacketEncoding != "xudp" {
		return nil, E.New("strict Vision requires verified TCP TLS and XUDP")
	}
	client, err := NewOutbound(ctx, router, logger, tag, options)
	if err != nil {
		return nil, err
	}
	h := client.(*Outbound)
	h.tlsDialer = &visionTLSDialer{h.tlsDialer, options.TLS.ALPN}
	return h, nil
}

type visionTLSDialer struct {
	tls.Dialer
	alpn []string
}

func (d *visionTLSDialer) DialTLSContext(ctx context.Context, destination M.Socksaddr) (tls.Conn, error) {
	conn, err := d.Dialer.DialTLSContext(ctx, destination)
	if err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if state.Version != stdtls.VersionTLS13 || len(d.alpn) > 0 && !slices.Contains(d.alpn, state.NegotiatedProtocol) {
		conn.Close()
		return nil, E.New("unexpected Vision TLS version or protocol")
	}
	return conn, nil
}
