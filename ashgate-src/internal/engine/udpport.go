package engine

// Direct UDP decisions are cached by source and destination. When the
// socket behind a source port closes, Windows may give the port to another
// program next, and a routed program sending to the same destination would
// inherit "direct" from the cache without its owner being looked up. The
// socket's CLOSE event therefore drops the port's cached decisions; the
// next packet from the port is decided again.

// addDirectUDP caches a direct decision with the unmatched program behind it
// (nil for an explicit direct rule) and indexes it by source port. Callers
// hold e.mu.
func (e *Engine) addDirectUDP(k udpKey, dp *directProcEntry) {
	e.directUDP.set(k, dp)
	if e.directPorts == nil {
		e.directPorts = map[uint16]map[udpKey]struct{}{}
	}
	m := e.directPorts[k.Src.Port]
	if m == nil {
		m = map[udpKey]struct{}{}
		e.directPorts[k.Src.Port] = m
	}
	m[k] = struct{}{}
}

// ForgetUDPPort drops the cached decisions of UDP sources on port: direct,
// blocked, "program unknown", and detaches active proxied flows on that port
// into e.draining so already-queued datagrams finish forwarding while a new
// socket reusing the port is decided fresh.
// The capture loop calls it when a UDP socket on that port closes. The port
// alone is enough: a socket bound to 0.0.0.0 closes with that address, and
// forgetting too much only means one more lookup.
func (e *Engine) ForgetUDPPort(port uint16) {
	if e == nil || port == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.directPorts[port] {
		e.directUDP.del(k)
	}
	delete(e.directPorts, port)
	// These sets are small and have no port index: scan them.
	for _, set := range []*ageSet[udpKey]{&e.blockUDP, &e.unknownUDP} {
		for _, gen := range []map[udpKey]struct{}{set.cur, set.old} {
			for k := range gen {
				if k.Src.Port == port {
					delete(gen, k)
				}
			}
		}
	}
	for k, f := range e.udp {
		if k.Src.Port == port {
			delete(e.udp, k)
			if f.stat != nil && f.stat.generation != 0 {
				f.releaseStatsLocked()
			}
			e.draining = append(e.draining, f)
		}
	}
}

// reindexDirectUDP rebuilds the port index from the cache after it aged,
// so the index does not keep keys the cache dropped. Callers hold e.mu.
func (e *Engine) reindexDirectUDP() {
	idx := map[uint16]map[udpKey]struct{}{}
	for _, gen := range []map[udpKey]*directProcEntry{e.directUDP.cur, e.directUDP.old} {
		for k := range gen {
			m := idx[k.Src.Port]
			if m == nil {
				m = map[udpKey]struct{}{}
				idx[k.Src.Port] = m
			}
			m[k] = struct{}{}
		}
	}
	e.directPorts = idx
}
