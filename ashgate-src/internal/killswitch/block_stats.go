package killswitch

import "time"

// blockStats belongs to one guard invocation. Collect only timings and counts
// until protection is active. Never retain paths or application identifiers.
type blockStats struct {
	activeAt time.Time

	load, prepare, appID        time.Duration
	open, begin, metadata, enum time.Duration
	add, remove, commit, close  time.Duration
	save, legacy                time.Duration

	added, reused, deleted, renameRetries int
	permitsSeen                           int
	guardPath                             string
	targetsFallback                       bool
}
