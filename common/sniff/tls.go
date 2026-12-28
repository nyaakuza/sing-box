package sniff

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func TLSClientHello(ctx context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	var clientHello *tls.ClientHelloInfo
	err := tls.Server(bufio.NewReadOnlyConn(reader), &tls.Config{
		GetConfigForClient: func(argHello *tls.ClientHelloInfo) (*tls.Config, error) {
			clientHello = argHello
			return nil, nil
		},
	}).HandshakeContext(ctx)
	if clientHello != nil {
		metadata.Protocol = C.ProtocolTLS
		setClientHelloDomain(metadata, clientHello.ServerName, clientHello.Extensions)
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return E.Cause1(ErrNeedMoreData, err)
	} else {
		return err
	}
}

func setClientHelloDomain(metadata *adapter.InboundContext, serverName string, extensions []uint16) {
	const extensionEncryptedClientHello = 0xfe0d
	domain := M.ParseSocksaddrHostPort(serverName, 0).Fqdn
	// ECH can be GREASE, so only ignore the outer SNI advertised for this destination.
	if domain == "" || (strings.EqualFold(domain, metadata.ECHPublicName) && slices.Contains(extensions, extensionEncryptedClientHello)) {
		return
	}
	metadata.Domain = domain
}
