package gui

import (
	"bytes"
	"fmt"
	"net/http"
	"testing"
)

func benchmarkStateView() stateView {
	s := stateView{
		Running: true, Generation: 128,
		RuleStats: make(map[string]ruleStatView, 64),
		Alive:     make(map[string]bool, 64),
		Events:    make([]eventView, 128),
	}
	for i := range 64 {
		key := fmt.Sprintf("app-%03d.exe", i)
		s.Alive[key] = i%2 == 0
		s.RuleStats[key] = ruleStatView{Flows: 2, Up: 1024, Down: 8192, DownRate: 512}
	}
	for i := range s.Events {
		s.Events[i] = eventView{
			Time: "12:34:56", Process: fmt.Sprintf("app-%03d.exe", i%64),
			PID: uint32(1000 + i%64), Proto: "TCP", Dest: "192.0.2.1:443",
			Domain: "example.test", Via: "direct", BytesUp: 512, BytesDown: 4096,
		}
	}
	return s
}

func BenchmarkSSEBroadcastState(b *testing.B) {
	state := benchmarkStateView()
	sub := newSSESub("bench", "rules", false, 1)
	hub := eventHub{subs: map[string]*sseSub{sub.id: sub}}
	b.ReportAllocs()
	for b.Loop() {
		hub.broadcast("state", state, nil)
		select {
		case frame := <-sub.ch:
			if frame.event != "state" || len(frame.data) == 0 {
				b.Fatal("invalid state frame")
			}
		default:
			b.Fatal("missing state frame")
		}
	}
}

type benchmarkResponse struct {
	bytes.Buffer
	header http.Header
}

func (w *benchmarkResponse) Header() http.Header { return w.header }
func (w *benchmarkResponse) WriteHeader(int)     {}

func BenchmarkAPIStateWriteJSON(b *testing.B) {
	state := benchmarkStateView()
	w := &benchmarkResponse{header: make(http.Header)}
	writeJSON(w, http.StatusOK, state)
	size := w.Len()
	if size == 0 {
		b.Fatal("empty state response")
	}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	for b.Loop() {
		w.Reset()
		writeJSON(w, http.StatusOK, state)
		if w.Len() != size {
			b.Fatalf("response length=%d, want %d", w.Len(), size)
		}
	}
}
