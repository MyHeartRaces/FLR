package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/control"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
	"github.com/MyHeartRaces/FLR/runtime/internal/transport"
)

func TestLocalAdministrationWhileTunnelProbeWaits(t *testing.T) {
	c := routingAdmin(t)
	c.live = true
	c.publishSelection = func(contract.Selection) error { return nil }
	var proxyIDs []string
	for _, item := range c.connections.Connections {
		if item.Family == "hy2" {
			proxyIDs = append(proxyIDs, item.ID)
		}
	}
	selectID := func(id string) control.APIRequest {
		return connectionRequest(t, c, "selection", map[string]any{"selection": connection.Selection{Mode: "connection", ID: id}})
	}
	if _, err := c.HandleAPI(selectID(proxyIDs[0])); err != nil {
		t.Fatal(err)
	}

	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.transports = transport.New(&connectionTestBackend{}, func(context.Context, profile.Profile) health.Result {
		close(started)
		<-release
		return health.Result{Measured: true, TCP: true, UDP: true}
	}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { c.round(ctx); close(finished) }()
	released := false
	defer func() {
		if !released {
			close(release)
			<-finished
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("transport probe did not start")
	}
	operations := []control.APIRequest{
		{Operation: "routing-policy"},
		{Operation: "connection-list"},
		selectID(proxyIDs[1]),
		{Operation: "settings", Settings: json.RawMessage(`{"routing_mode":"tunnel"}`)},
	}
	result := make(chan error, 1)
	go func() {
		for _, operation := range operations {
			if _, err := c.HandleAPI(operation); err != nil {
				result <- fmt.Errorf("%s: %w", operation.Operation, err)
				return
			}
		}
		result <- nil
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(750 * time.Millisecond):
		close(release)
		<-finished
		released = true
		<-result
		t.Fatal("local policy, proxy, or mode save waited for the tunnel probe")
	}
	close(release)
	<-finished
	released = true
	status := c.Status()
	if status.ActiveConnection != nil && status.ActiveConnection.ID == proxyIDs[0] {
		t.Fatal("superseded probe published the previous connection")
	}
	if c.settings.EffectiveRoutingMode() != "tunnel" {
		t.Fatal("routing mode was not saved while the probe was blocked")
	}
	if got := status.Requested.ID; got != proxyIDs[1] {
		t.Fatalf("saved selection %s, expected %s", got, proxyIDs[1])
	}
}
