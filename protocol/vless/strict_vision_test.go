package vless

import (
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestStrictVisionHandshake(t *testing.T) {
	for _, test := range []struct {
		name    string
		version uint16
		alpn    []string
		ok      bool
	}{
		{"TLS12", tls.VersionTLS12, nil, false},
		{"missing ALPN", tls.VersionTLS13, []string{"h2"}, false},
		{"matching ALPN", tls.VersionTLS13, []string{"http/1.1"}, true},
		{"no preference", tls.VersionTLS13, nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.TLS = &tls.Config{MaxVersion: test.version}
			if test.name == "missing ALPN" {
				server.TLS.NextProtos = []string{}
			}
			server.StartTLS()
			defer server.Close()
			addr := M.SocksaddrFromNet(server.Listener.Addr())
			options := option.VLESSOutboundOptions{
				ServerOptions: option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port},
				UUID:          "00000000-0000-4000-8000-000000000001",
				Flow:          vless.FlowVision,
			}
			options.TLS = &option.OutboundTLSOptions{
				Enabled: true, ServerName: "example.com", ALPN: test.alpn,
				Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))},
			}
			client, err := NewStrictVisionOutbound(t.Context(), nil, log.NewNOPFactory().Logger(), "vision", options)
			require.NoError(t, err)
			dest := M.ParseSocksaddr("example.org:443")
			conn, err := client.DialContext(t.Context(), "tcp", dest)
			if test.ok {
				require.NoError(t, err)
				conn.Close()
				return
			}
			require.ErrorContains(t, err, "unexpected Vision TLS")
			_, err = client.ListenPacket(t.Context(), dest)
			require.ErrorContains(t, err, "unexpected Vision TLS")
		})
	}
}
