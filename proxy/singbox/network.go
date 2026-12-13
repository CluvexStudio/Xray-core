package singbox

import (
	"context"
	"sync"
)

var started sync.Map

func NetworkChanged() int {
	count := 0
	started.Range(func(key, _ any) bool {
		count++
		go key.(*Outbound).networkChanged()
		return true
	})
	return count
}

func (o *Outbound) networkChanged() {
	o.mu.Lock()
	instance := o.instance
	o.mu.Unlock()
	if instance != nil {
		instance.Network().ResetNetwork(context.Background())
	}
}
