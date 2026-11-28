package logging

import (
	"log/slog"
	"os"
	"strings"
	"sync"
)

// LevelController holds the global log level and per-component overrides.
// It is safe for concurrent use. Global and per-component levels are read on
// every record, so a change applies to the next record without re-creating the
// logger.
type LevelController struct {
	mu         sync.RWMutex
	global     slog.Level
	components map[string]slog.Level
	emit       func(oldLevel, newLevel slog.Level, component string)
}

// NewLevelController returns a controller initialised from the environment:
//
//	ASHGATE_LOG_LEVEL=debug
//	ASHGATE_LOG_COMPONENTS=routing=debug,tunnel=warn
//
// Invalid values are ignored; the default level is INFO.
func NewLevelController() *LevelController {
	c := &LevelController{global: slog.LevelInfo, components: make(map[string]slog.Level)}
	if v := os.Getenv("ASHGATE_LOG_LEVEL"); v != "" {
		if lvl, ok := ParseLevel(v); ok {
			c.global = lvl
		}
	}
	for _, part := range strings.Split(os.Getenv("ASHGATE_LOG_COMPONENTS"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if lvl, ok := ParseLevel(strings.TrimSpace(val)); ok {
			c.components[name] = lvl
		}
	}
	return c
}

// ParseLevel parses a level name. It accepts DEBUG, INFO, WARN/WARNING and
// ERROR in any case, and the DEBUG+1..DEBUG+3 shorthands used by slog.
func ParseLevel(s string) (slog.Level, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DEBUG", "TRACE":
		return slog.LevelDebug, true
	case "INFO", "INFORMATION":
		return slog.LevelInfo, true
	case "WARN", "WARNING":
		return slog.LevelWarn, true
	case "ERROR", "ERR":
		return slog.LevelError, true
	}
	return slog.LevelInfo, false
}

// FormatLevel returns the schema level name for l. Levels between the named
// ones are rounded up, as slog does in its own text handler.
func FormatLevel(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "DEBUG"
	case l < slog.LevelWarn:
		return "INFO"
	case l < slog.LevelError:
		return "WARN"
	default:
		return "ERROR"
	}
}

// SetLevel sets the global level and emits log.level.change when it changes.
func (c *LevelController) SetLevel(level slog.Level) {
	c.mu.Lock()
	old := c.global
	c.global = level
	fn := c.emit
	c.mu.Unlock()
	if old != level && fn != nil {
		fn(old, level, "")
	}
}

// setGlobalSilent sets the global level without emitting an event. Used while
// the logger is being created.
func (c *LevelController) setGlobalSilent(level slog.Level) {
	c.mu.Lock()
	c.global = level
	c.mu.Unlock()
}

// SetComponentLevel overrides the level for one component.
func (c *LevelController) SetComponentLevel(component string, level slog.Level) {
	c.mu.Lock()
	old, existed := c.components[component]
	if !existed {
		old = c.global
	}
	c.components[component] = level
	fn := c.emit
	c.mu.Unlock()
	if (!existed || old != level) && fn != nil {
		fn(old, level, component)
	}
}

// ClearComponentLevel removes an override so the component follows the global
// level again.
func (c *LevelController) ClearComponentLevel(component string) {
	c.mu.Lock()
	old, existed := c.components[component]
	delete(c.components, component)
	global := c.global
	fn := c.emit
	c.mu.Unlock()
	if existed && fn != nil {
		fn(old, global, component)
	}
}

// SetComponents replaces the component overrides with the parsed values. Each
// entry is "component=level"; invalid entries are ignored.
func (c *LevelController) SetComponents(components map[string]string) {
	next := make(map[string]slog.Level, len(components))
	for name, val := range components {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if lvl, ok := ParseLevel(val); ok {
			next[name] = lvl
		}
	}
	c.mu.Lock()
	old := c.components
	global := c.global
	c.components = next
	fn := c.emit
	c.mu.Unlock()
	if fn == nil {
		return
	}
	for name, lvl := range next {
		prev, ok := old[name]
		if !ok {
			prev = global
		}
		if !ok || prev != lvl {
			fn(prev, lvl, name)
		}
	}
	for name, prev := range old {
		if _, ok := next[name]; !ok {
			fn(prev, global, name)
		}
	}
}

// Enabled reports whether a record at level should be written by component.
func (c *LevelController) Enabled(component string, level slog.Level) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if lvl, ok := c.components[component]; ok {
		return level >= lvl
	}
	return level >= c.global
}

// Global returns the current global level.
func (c *LevelController) Global() slog.Level {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.global
}

// ComponentLevel returns the effective level for component.
func (c *LevelController) ComponentLevel(component string) slog.Level {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if lvl, ok := c.components[component]; ok {
		return lvl
	}
	return c.global
}

// Snapshot returns the global level and a copy of the component overrides,
// formatted for display and for re-applying through SetComponents.
func (c *LevelController) Snapshot() (global string, components map[string]string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	components = make(map[string]string, len(c.components))
	for name, lvl := range c.components {
		components[name] = FormatLevel(lvl)
	}
	return FormatLevel(c.global), components
}

func (c *LevelController) setEmit(fn func(oldLevel, newLevel slog.Level, component string)) {
	c.mu.Lock()
	c.emit = fn
	c.mu.Unlock()
}

// minimum returns the lowest level any component may emit, used by handler
// Enabled before the component of a record is known.
func (c *LevelController) minimum() slog.Level {
	c.mu.RLock()
	defer c.mu.RUnlock()
	min := c.global
	for _, lvl := range c.components {
		if lvl < min {
			min = lvl
		}
	}
	return min
}
