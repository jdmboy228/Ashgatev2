//go:build windows

package process

import (
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"ashgate/internal/rules"
	"golang.org/x/sys/windows"
)

// App is one running application. Several PIDs of the same image collapse
// into one row. Window marks programs with a visible top-level window.
type App struct {
	PID         uint32 `json:"pid"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName,omitempty"`
	Path        string `json:"path"`
	Window      bool   `json:"window"`
	System      bool   `json:"system,omitempty"`
	Title       string `json:"title,omitempty"` // main window caption
	// Mask is the path generalized for versioned (Squirrel) folders and is
	// empty when it does not apply. See process.Installed.
	Mask string `json:"mask,omitempty"`
}

var (
	user32              = windows.NewLazySystemDLL("user32.dll")
	procGetWindow       = user32.NewProc("GetWindow")
	procGetWindowLong   = user32.NewProc("GetWindowLongPtrW")
	procInternalGetText = user32.NewProc("InternalGetWindowText")
)

const (
	gwOwner         = 4
	gwlExStyle      = ^uintptr(19) // -20
	wsExToolWindow  = 0x00000080
	maxWindowTitle  = 256
	backgroundWords = "crashpad crashhandler crashreport update helper webview service svc broker elevation agent daemon tray watchdog launcherhelper"
)

// List returns the applications a person would pick: processes in the
// caller's desktop session, excluding services (session 0), Windows'
// own background processes and helper processes without a window.
// Programs with a window come first.
func List() ([]App, error) {
	var mySession uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &mySession); err != nil {
		return nil, err
	}
	if mySession == 0 {
		return nil, nil
	}
	windowed := windowPIDs()
	sysDir := windowsDir()

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}
	byPath := map[string]int{}
	var out []App
	self := windows.GetCurrentProcessId()
	for ; err == nil; err = windows.Process32Next(snap, &entry) {
		pid := entry.ProcessID
		if pid <= 4 || pid == self {
			continue
		}
		var sess uint32
		if windows.ProcessIdToSessionId(pid, &sess) != nil || sess != mySession {
			continue
		}
		img := queryImage(pid)
		if img.Path == "" || strings.EqualFold(img.Name, "ashgate.exe") {
			continue
		}
		title, win := windowed[pid]
		low := strings.ToLower(img.Path)
		if !win && (inWindowsDir(img.Path, sysDir) || looksBackground(img.Name)) {
			continue
		}
		if i, ok := byPath[low]; ok {
			if win && !out[i].Window {
				out[i].Window, out[i].PID, out[i].Title = true, pid, title
			}
			continue
		}
		byPath[low] = len(out)
		mask, _ := rules.VersionMask(img.Path)
		out = append(out, App{
			PID:         pid,
			Name:        img.Name,
			DisplayName: appDisplayNames.Get(img.Path),
			Path:        img.Path,
			Window:      win,
			Title:       title,
			System:      isSystemApp(img, sess, sysDir),
			Mask:        mask,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Window != out[j].Window {
			return out[i].Window
		}
		ni := out[i].DisplayName
		if ni == "" {
			ni = out[i].Name
		}
		nj := out[j].DisplayName
		if nj == "" {
			nj = out[j].Name
		}
		return strings.ToLower(ni) < strings.ToLower(nj)
	})
	return out, nil
}

const maxDisplayNameCache = 1024

type displayNameCache struct {
	mu    sync.Mutex
	items map[string]string
	read  func(path string) (company, product, desc string)
}

var appDisplayNames = &displayNameCache{read: readVersionStrings}

// Get returns the cached human-readable program name for path, reading PE
// version strings at most once per executable path.
func (c *displayNameCache) Get(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return ""
	}
	key := strings.ToLower(trimmed)
	c.mu.Lock()
	if name, ok := c.items[key]; ok {
		c.mu.Unlock()
		return name
	}
	c.mu.Unlock()

	readFn := c.read
	if readFn == nil {
		readFn = readVersionStrings
	}
	_, product, desc := readFn(trimmed)
	name := chooseDisplayName(desc, product, trimmed)

	c.mu.Lock()
	if c.items == nil {
		c.items = make(map[string]string)
	}
	if len(c.items) >= maxDisplayNameCache {
		clear(c.items)
	}
	c.items[key] = name
	c.mu.Unlock()
	return name
}

// chooseDisplayName picks the display name of an executable: FileDescription
// first, then ProductName, and finally the file name without the .exe suffix.
func chooseDisplayName(fileDescription, productName, pathOrName string) string {
	if s := strings.TrimSpace(fileDescription); s != "" {
		return s
	}
	if s := strings.TrimSpace(productName); s != "" {
		return s
	}
	base := strings.TrimSpace(pathOrName)
	if idx := strings.LastIndexAny(base, `\/`); idx >= 0 {
		base = base[idx+1:]
	}
	if len(base) >= 4 && strings.EqualFold(base[len(base)-4:], ".exe") {
		base = base[:len(base)-4]
	}
	return strings.TrimSpace(base)
}

// Match the actual Windows directory at a separator boundary, so siblings
// such as Windows.old stay visible.
func inWindowsDir(path, sysDir string) bool {
	root := strings.TrimRight(rules.NormalizePath(sysDir), `\`)
	return root != "" && strings.HasPrefix(rules.NormalizePath(path), root+`\`)
}

func isSystemApp(img rules.Process, session uint32, sysDir string) bool {
	return session == 0 || rules.IsShellOrSystem(img) || inWindowsDir(img.Path, sysDir)
}

func looksBackground(name string) bool {
	low := strings.ToLower(strings.TrimSuffix(strings.ToLower(name), ".exe"))
	for _, w := range strings.Fields(backgroundWords) {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

var (
	enumOnce sync.Once
	enumCB   uintptr
	enumMu   sync.Mutex
	enumOut  map[uint32]string
)

// windowPIDs returns the PIDs that own a visible, titled, unowned top-level
// window that is not a tool window (what the taskbar shows), with the
// caption of the first such window.
func windowPIDs() map[uint32]string {
	enumOnce.Do(func() {
		enumCB = windows.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
			if !windows.IsWindowVisible(hwnd) {
				return 1
			}
			if owner, _, _ := procGetWindow.Call(uintptr(hwnd), gwOwner); owner != 0 {
				return 1
			}
			if ex, _, _ := procGetWindowLong.Call(uintptr(hwnd), gwlExStyle); ex&wsExToolWindow != 0 {
				return 1
			}
			var buf [maxWindowTitle]uint16
			n, _, _ := procInternalGetText.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if int32(n) <= 0 {
				return 1
			}
			var pid uint32
			if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err == nil && pid != 0 {
				if _, seen := enumOut[pid]; !seen {
					enumOut[pid] = windows.UTF16ToString(buf[:min(int(n), len(buf))])
				}
			}
			return 1
		})
	})
	enumMu.Lock()
	defer enumMu.Unlock()
	enumOut = map[uint32]string{}
	_ = windows.EnumWindows(enumCB, nil)
	out := enumOut
	enumOut = nil
	return out
}

// Snapshot returns every process with its image path, parent and start
// time, for the kill switch. Processes that cannot be opened are skipped.
func Snapshot() []rules.Process {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var out []rules.Process
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if entry.ProcessID <= 4 {
			continue
		}
		p := queryImage(entry.ProcessID)
		if p.Path == "" {
			continue
		}
		if p.PPID == 0 {
			p.PPID = entry.ParentProcessID
		}
		out = append(out, p)
	}
	return WithParents(out)
}

// fullSnapshotEvery bounds how long a cached image may survive PID reuse.
// A fresh PID normally has a different image name or parent and is read
// immediately; this refresh covers the improbable same-name, same-parent
// reuse, and retries processes whose image could not be opened.
const fullSnapshotEvery = 15 * time.Second

// cachedProc is one PID as an earlier Snapshotter pass read it. skip marks a
// process whose image could not be opened, so a protected process is not
// retried on every tick.
type cachedProc struct {
	exeName string
	ppid    uint32
	proc    rules.Process
	skip    bool
}

// Snapshotter lists processes incrementally. Every call walks the process
// table once (about a millisecond, no OpenProcess), and only PIDs that are new
// or changed since the last call are opened. That keeps a poll every 600 ms
// cheap, unlike Snapshot, which opens every process each time.
type Snapshotter struct {
	mu     sync.Mutex
	cache  map[uint32]cachedProc
	fullAt time.Time
}

// NewSnapshotter returns a Snapshotter with an empty cache.
func NewSnapshotter() *Snapshotter {
	return &Snapshotter{cache: map[uint32]cachedProc{}}
}

// Snapshot returns every process with its image path and parent chain, like
// Snapshot, reusing what a previous call already read.
func (s *Snapshotter) Snapshot() []rules.Process {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snap, &entry); err != nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[uint32]cachedProc{}
	}
	needFull := time.Since(s.fullAt) >= fullSnapshotEvery
	next := make(map[uint32]cachedProc, len(s.cache))
	var out []rules.Process
	for ; err == nil; err = windows.Process32Next(snap, &entry) {
		pid := entry.ProcessID
		if pid <= 4 {
			continue
		}
		name := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		ppid := entry.ParentProcessID
		if !needFull {
			if c, ok := s.cache[pid]; ok && c.exeName == name && c.ppid == ppid {
				next[pid] = c
				if !c.skip {
					out = append(out, c.proc)
				}
				continue
			}
		}
		p := queryImage(pid)
		if p.Path == "" {
			next[pid] = cachedProc{exeName: name, ppid: ppid, skip: true}
			continue
		}
		if p.PPID == 0 {
			p.PPID = ppid
		}
		next[pid] = cachedProc{exeName: name, ppid: ppid, proc: p}
		out = append(out, p)
	}
	// Replacing the map drops the PIDs that are gone; nothing lingers.
	s.cache = next
	if needFull {
		s.fullAt = time.Now()
	}
	return WithParents(out)
}
