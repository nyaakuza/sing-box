package group

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

func TestScheduledChecksRespectPause(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	manager := service.FromContext[pause.Manager](ctx)
	history := urltest.NewHistoryStorage()
	updates := observable.NewSubscriber[struct{}](3)
	history.AddUpdateHook(updates)
	events, _ := updates.Subscription()
	group := &URLTestGroup{ctx: ctx, pause: manager, history: history, interval: time.Minute}
	manager.DevicePause()
	group.CheckOutbounds(ctx, false)
	require.Empty(t, events)
	group.CheckOutbounds(ctx, true)
	require.Len(t, events, 1)
	manager.DeviceWake()
	group.CheckOutbounds(ctx, false)
	require.Len(t, events, 2)
}
