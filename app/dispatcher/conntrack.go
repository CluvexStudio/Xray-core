package dispatcher

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type ConnRecord struct {
	Seq      int64  `json:"s"`
	Time     int64  `json:"t"`
	Network  string `json:"n"`
	Host     string `json:"h"`
	Port     uint32 `json:"p"`
	Inbound  string `json:"i,omitempty"`
	Outbound string `json:"o"`
	Rule     string `json:"r,omitempty"`
	Protocol string `json:"x,omitempty"`
}

const connRingSize = 512

type connTracker struct {
	owner atomic.Pointer[DefaultDispatcher]
	mu    sync.Mutex
	seq   int64
	floor int64
	ring  [connRingSize]ConnRecord
	sink  func(ConnRecord)
}

var tracker connTracker

func TrackConnections(d *DefaultDispatcher, sink func(ConnRecord)) {
	tracker.mu.Lock()
	tracker.floor = tracker.seq
	tracker.sink = sink
	tracker.mu.Unlock()
	tracker.owner.Store(d)
}

func UntrackConnections(d *DefaultDispatcher) {
	if tracker.owner.CompareAndSwap(d, nil) {
		tracker.mu.Lock()
		tracker.sink = nil
		tracker.mu.Unlock()
	}
}

func RecentConnections(after int64) []ConnRecord {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	from := after + 1
	if from <= tracker.floor {
		from = tracker.floor + 1
	}
	if oldest := tracker.seq - connRingSize + 1; from < oldest {
		from = oldest
	}
	if from > tracker.seq {
		return nil
	}
	out := make([]ConnRecord, 0, tracker.seq-from+1)
	for s := from; s <= tracker.seq; s++ {
		out = append(out, tracker.ring[s%connRingSize])
	}
	return out
}

func (d *DefaultDispatcher) trackConnection(ctx context.Context, target net.Destination, inTag, outTag, rule string) {
	if tracker.owner.Load() != d || !target.IsValid() || target.Address == nil {
		return
	}
	rec := ConnRecord{
		Time:     time.Now().UnixMilli(),
		Network:  target.Network.SystemString(),
		Host:     target.Address.String(),
		Port:     uint32(target.Port),
		Inbound:  inTag,
		Outbound: outTag,
		Rule:     rule,
	}
	if content := session.ContentFromContext(ctx); content != nil {
		rec.Protocol = content.Protocol
	}
	tracker.mu.Lock()
	tracker.seq++
	rec.Seq = tracker.seq
	tracker.ring[tracker.seq%connRingSize] = rec
	sink := tracker.sink
	tracker.mu.Unlock()
	if sink != nil {
		sink(rec)
	}
}
