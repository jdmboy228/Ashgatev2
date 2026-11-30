package app

import (
	"os"
	"runtime/debug"
)

// defaultMemoryLimit is the Go soft heap limit Ashgate applies when the
// environment does not name one. The GC is allowed to idle up to this much
// before it works harder: 512 MiB leaves headroom above a busy tunnel on a
// small machine, while still returning memory a long session no longer
// needs.
const defaultMemoryLimit = 512 << 20

// applyDefaultMemoryLimit sets the Go soft memory limit unless GOMEMLIMIT is
// set. The runtime reads GOMEMLIMIT itself (including "off"), so an operator
// setting always wins; overwriting it here would silently ignore it. It
// reports whether it applied the default and the previous limit, which the
// caller can log or restore.
func applyDefaultMemoryLimit() (applied bool, prev int64) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return false, -1
	}
	prev = debug.SetMemoryLimit(defaultMemoryLimit)
	return true, prev
}
