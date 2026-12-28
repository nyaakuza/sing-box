package dns

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestECHPublicNameDoesNotOverrideDestination(t *testing.T) {
	t.Parallel()
	// ECHConfigList with an X25519 public key and public name cover.example.
	config, err := hex.DecodeString("0040fe0d003c0000200020" +
		"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" +
		"000400010001000d636f7665722e6578616d706c650000")
	require.NoError(t, err)
	var hello bytes.Buffer
	client := tls.Client(bufio.NewWriteOnlyConn(&hello), &tls.Config{
		ServerName:                     "real.example",
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: config,
	})
	_ = client.HandshakeContext(t.Context()) // Only the ClientHello is needed.
	var unknown adapter.InboundContext
	require.NoError(t, sniff.TLSClientHello(t.Context(), &unknown, bytes.NewReader(hello.Bytes())))
	require.Equal(t, "cover.example", unknown.Domain)

	address := netip.MustParseAddr("192.0.2.7")
	question := new(mDNS.Msg).SetQuestion("_8443._https.Real.Example.", mDNS.TypeHTTPS)
	response := new(mDNS.Msg).SetReply(question)
	response.Answer = []mDNS.RR{&mDNS.HTTPS{SVCB: mDNS.SVCB{
		Value: []mDNS.SVCBKeyValue{
			&mDNS.SVCBIPv4Hint{Hint: []net.IP{address.AsSlice()}},
			&mDNS.SVCBECHConfig{ECH: config},
		},
	}}}
	action := R.RuleActionSniff{OverrideDestination: true}
	for _, fakeIP := range []bool{false, true} {
		var options option.DNSOptions
		if fakeIP {
			options.Servers = []option.DNSServerOptions{{Type: C.DNSTypeFakeIP}}
		} else {
			options.ReverseMapping = true
		}
		router, err := NewRouter(t.Context(), log.NewNOPFactory(), options)
		require.NoError(t, err)
		router.recordReverseMapping(question, response, nil)
		_, mapped := router.LookupReverseMapping(address)
		require.False(t, mapped, "HTTPS hints must not populate the reverse mapping")
		metadata := adapter.InboundContext{FakeIP: fakeIP, ECHPublicName: router.LookupECHPublicName("real.example")}
		if fakeIP {
			metadata.Destination = M.Socksaddr{Fqdn: "real.example", Port: 8443}
		} else {
			a := new(mDNS.Msg).SetQuestion("real.example.", mDNS.TypeA)
			router.recordReverseMapping(a, FixedResponse(a.Id, a.Question[0], []netip.Addr{address}, 60), nil)
			metadata.Domain, mapped = router.LookupReverseMapping(address)
			require.True(t, mapped)
			metadata.Destination = M.Socksaddr{Addr: address, Port: 8443}
		}
		require.NoError(t, sniff.TLSClientHello(t.Context(), &metadata, bytes.NewReader(hello.Bytes())))
		action.ApplyDestination(&metadata)
		require.Equal(t, M.Socksaddr{Fqdn: "real.example", Port: 8443}, metadata.Destination)
		if !fakeIP {
			require.Equal(t, address, metadata.OverriddenAddress)
		}
		router.recordReverseMapping(question, new(mDNS.Msg).SetReply(question), nil)
		require.Empty(t, router.LookupECHPublicName("real.example"))
	}
}
