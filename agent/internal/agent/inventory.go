package agent

import (
	"context"
	"net/http"
	"os"

	"github.com/lechup/wmanager/agent/internal/client"
)

// The inventory (requirement 12, docs/agent.md "The inventory"): the payload writes the computer's report once a
// day (state\inventory.json, whole); the agent gives each new one to the server. One the server will never take
// (400) isn't given again; on anything else it is, the next round.

// maxReport is the largest report given: the server takes no larger.
const maxReport = 2 << 20

func (a *Agent) shipInventory(ctx context.Context) {
	if a.Inventory == "" {
		return
	}
	info, err := os.Lstat(a.Inventory) // a file of its own: not a link the agent would read through
	if err != nil || !info.Mode().IsRegular() || info.ModTime().Equal(a.reported) {
		return
	}
	if info.Size() > maxReport {
		a.reported = info.ModTime()
		a.Log.Warn("the inventory is larger than the server takes; not given", "bytes", info.Size())
		return
	}
	b, err := os.ReadFile(a.Inventory)
	if err != nil {
		return
	}
	switch err := a.Client.SendInventory(ctx, b); {
	case err == nil:
		a.reported = info.ModTime()
	case client.Status(err) == http.StatusBadRequest || client.Status(err) == http.StatusRequestEntityTooLarge:
		a.reported = info.ModTime()
		a.Log.Warn("an inventory the server won't take; not given again", "why", err.Error())
	}
}
