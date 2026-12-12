package main

import (
	"encoding/json"
	"os"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

func trackConnections(server core.Server) {
	if os.Getenv("ZEDSECURE_CONNS") != "1" {
		return
	}
	instance, ok := server.(*core.Instance)
	if !ok {
		return
	}
	d, ok := instance.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if !ok {
		return
	}
	lines := make(chan []byte, 256)
	go func() {
		for line := range lines {
			os.Stdout.Write(line)
		}
	}()
	dispatcher.TrackConnections(d, func(r dispatcher.ConnRecord) {
		data, err := json.Marshal(r)
		if err != nil {
			return
		}
		line := make([]byte, 0, len(data)+9)
		line = append(line, "zedconn "...)
		line = append(line, data...)
		line = append(line, '\n')
		select {
		case lines <- line:
		default:
		}
	})
}
