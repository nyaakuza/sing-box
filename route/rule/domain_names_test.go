package rule

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/domain"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestDottedDomainRules(t *testing.T) {
	exact := []string{"Api.Example.org."}
	suffix := []string{".Example.org."}
	full, err := NewDomainItem(exact, nil)
	require.NoError(t, err)
	subdomain, err := NewDomainItem(nil, suffix)
	require.NoError(t, err)
	require.Equal(t, "Api.Example.org.", exact[0])
	require.Equal(t, ".Example.org.", suffix[0])
	for _, host := range []string{"api.example.org", "API.EXAMPLE.ORG."} {
		for _, item := range []RuleItem{full, subdomain} {
			require.True(t, item.Match(&adapter.InboundContext{Domain: host}))
			require.True(t, item.Match(&adapter.InboundContext{Destination: M.Socksaddr{Fqdn: host}}))
			require.False(t, item.Match(&adapter.InboundContext{Domain: "unrelated.test.", Destination: M.Socksaddr{Fqdn: host}}))
		}
	}
	require.False(t, subdomain.Match(&adapter.InboundContext{Domain: "example.org."}))
	require.False(t, full.Match(&adapter.InboundContext{Domain: "other.example.org."}))
	require.False(t, full.Match(&adapter.InboundContext{}))
}

func TestRepeatedRootDotsDoNotBroadenSuffixes(t *testing.T) {
	item, err := NewDomainItem(nil, []string{"..", "example.org.."})
	require.NoError(t, err)
	for _, host := range []string{"example.org.", "api.example.org.", "unrelated.test."} {
		require.False(t, item.Match(&adapter.InboundContext{Domain: host}))
	}
}

func TestExplicitRootDotInPatternsAndBinaryLists(t *testing.T) {
	pattern, err := NewDomainRegexItem([]string{`^api\.example\.org\.$`})
	require.NoError(t, err)
	for _, item := range []RuleItem{
		pattern,
		NewDomainKeywordItem([]string{"example.org."}),
		NewRawDomainItem(domain.NewMatcher([]string{"api.example.org."}, nil, false)),
	} {
		require.True(t, item.Match(&adapter.InboundContext{Domain: "API.EXAMPLE.ORG."}))
		require.False(t, item.Match(&adapter.InboundContext{Domain: "api.example.org"}))
	}
}
