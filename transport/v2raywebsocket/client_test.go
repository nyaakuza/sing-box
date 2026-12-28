package v2raywebsocket

import (
	"testing"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestWebSocketTLSAuthority(t *testing.T) {
	for _, test := range []struct {
		port uint16
		name string
		host string
		want string
	}{
		{8443, "", "", "origin.example:8443"},
		{8443, "edge.example", "", "edge.example:8443"},
		{443, "edge.example", "", "edge.example"},
		{8443, "2001:db8::1", "", "[2001:db8::1]:8443"},
		{443, "2001:db8::1", "", "[2001:db8::1]"},
		{8443, "edge.example", "override.example:9443", "override.example:9443"},
	} {
		server := M.ParseSocksaddrHostPort("origin.example", test.port)
		config, err := tls.NewClient(t.Context(), log.NewNOPFactory().Logger(), server.Fqdn, option.OutboundTLSOptions{Enabled: true, ServerName: test.name})
		require.NoError(t, err)
		var options option.V2RayWebsocketOptions
		if test.host != "" {
			options.Headers = badoption.HTTPHeader{"Host": {test.host}}
		}
		transport, err := NewClient(t.Context(), nil, server, options, config)
		require.NoError(t, err)
		client := transport.(*Client)
		require.Equal(t, test.want, client.requestURL.Host)
		require.Equal(t, server, client.serverAddr)
		require.Empty(t, client.headers.Values("Host"))
	}
}
