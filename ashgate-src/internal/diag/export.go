package diag

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/version"
)

// ExportOptions configures Export.
type ExportOptions struct {
	// LogDir is the primary structured log directory. Empty selects
	// logging.LogDir().
	LogDir string
	// ExtraLogDirs are read for summary.md but not copied unless they name the
	// service directory.
	ExtraLogDirs []string
	// ConfigPath is the config.json to redact into config.redacted.json.
	ConfigPath string
	// DestPath is the ZIP to write. Empty selects
	// <parent-of-LogDir>/exports/ashgate-diag-<YYYYMMDD-HHMMSS>.zip.
	DestPath string
	// IncludeServiceLogs also copies %ProgramData%\Ashgate\logs when it is a
	// different, populated directory.
	IncludeServiceLogs bool
	// NoRedactDest keeps the destination address (the "dest" field of routing
	// and DNS records) readable in the log files of the bundle. The zero value
	// masks it with logging.MaskServerAddr, because a bundle is meant to be
	// shared; live logs stay unmasked for troubleshooting.
	NoRedactDest bool
}

// NetworkAdapter is one interface reported in system.json.
type NetworkAdapter struct {
	Name  string   `json:"name"`
	Index int      `json:"index"`
	MTU   int      `json:"mtu"`
	Flags string   `json:"flags"`
	Addrs []string `json:"addrs"`
}

// SystemInfo is system.json: enough build, process and network context for an
// engineer to reproduce a problem without asking the user.
type SystemInfo struct {
	CollectedAt      string            `json:"collected_at"`
	AshgateVersion   string            `json:"ashgate_version"`
	AshgateCommit    string            `json:"ashgate_commit,omitempty"`
	AshgateBuildTime string            `json:"ashgate_build_time,omitempty"`
	AshgateModified  bool              `json:"ashgate_modified"`
	GoVersion        string            `json:"go_version"`
	OS               string            `json:"os"`
	Arch             string            `json:"arch"`
	NumCPU           int               `json:"num_cpu"`
	WindowsVersion   string            `json:"windows_version,omitempty"`
	IsAdmin          bool              `json:"is_admin"`
	RunID            string            `json:"run_id,omitempty"`
	LogDir           string            `json:"log_dir"`
	ServiceLogDir    string            `json:"service_log_dir,omitempty"`
	LogLevel         string            `json:"log_level"`
	LogComponents    map[string]string `json:"log_components,omitempty"`
	NetworkAdapters  []NetworkAdapter  `json:"network_adapters,omitempty"`
}

// Export builds a diagnostic ZIP and returns its path. The ZIP is written to
// a temporary file in the destination directory and renamed into place, so a
// reader never sees a half-written bundle.
func Export(ctx context.Context, opts ExportOptions) (string, error) {
	logDir := opts.LogDir
	if logDir == "" {
		logDir = logging.LogDir()
	}
	// The GUI already opened this operation for the HTTP request; starting a
	// second one with the same op_id would duplicate diag.export.start. The CLI
	// passes a plain context and still gets exactly one start and end. End is
	// nil-safe, so the reused-op case simply skips it.
	var op *logging.Op
	if logging.OpIDFrom(ctx) == "" {
		ctx, op = logging.StartOp(ctx, "diag", "diag.export", "exporting diagnostic bundle",
			"log_dir", logDir)
	}
	dest, err := export(ctx, opts, logDir)
	op.End(err, "path", dest)
	return dest, err
}

func export(ctx context.Context, opts ExportOptions, logDir string) (string, error) {
	// Records are queued asynchronously; make sure the newest ones are on disk
	// before the bundle snapshots the files.
	logging.Flush(3 * time.Second)

	dest := opts.DestPath
	if dest == "" {
		dir := filepath.Join(filepath.Dir(logDir), "exports")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		dest = filepath.Join(dir, "ashgate-diag-"+time.Now().Format("20060102-150405")+".zip")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}

	sys := CollectSystemInfo(opts.ConfigPath, logDir)

	summaryDirs := appendUniqueDir([]string{logDir}, opts.ExtraLogDirs...)
	serviceDir := ""
	if opts.IncludeServiceLogs {
		candidate := logging.ServiceLogDir()
		if candidate != "" && !sameDir(candidate, logDir) && dirHasLogs(candidate) {
			serviceDir = candidate
			summaryDirs = appendUniqueDir(summaryDirs, candidate)
		}
	}

	summary, _, err := GenerateSummary(summaryDirs, sys)
	if err != nil {
		summary = "# Ashgate diagnostic summary\n\nCould not read the logs: " +
			logging.SanitizeText(err.Error()) + "\n"
	}

	systemJSON, err := json.MarshalIndent(sys, "", "  ")
	if err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(filepath.Dir(dest), filepath.Base(dest)+".*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	keepTemp := true
	defer func() {
		if keepTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	zw := zip.NewWriter(tmp)
	writeErr := addZipBytes(zw, "summary.md", []byte(summary))
	if writeErr == nil {
		writeErr = addZipBytes(zw, "system.json", append(systemJSON, '\n'))
	}
	if writeErr == nil {
		writeErr = addZipBytes(zw, "config.redacted.json", redactedConfig(opts.ConfigPath))
	}
	if writeErr == nil {
		writeErr = addLogsToZip(zw, "logs/", logDir, !opts.NoRedactDest)
	}
	if writeErr == nil && serviceDir != "" {
		writeErr = addLogsToZip(zw, "logs/service/", serviceDir, !opts.NoRedactDest)
	}
	if writeErr == nil {
		writeErr = zw.Close()
	}
	if writeErr == nil {
		writeErr = tmp.Close()
	} else {
		_ = tmp.Close()
	}
	if writeErr != nil {
		return "", writeErr
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return "", err
	}
	keepTemp = false
	return dest, nil
}

func addZipBytes(zw *zip.Writer, name string, data []byte) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// addLogsToZip copies every structured log file under dir into prefix+name.
// A file that rotation removed between listing and reading is skipped; a file
// that is being appended to is copied as far as it was readable. With
// redactDest, the destination address of every JSONL record is masked so the
// bundle can be shared.
func addLogsToZip(zw *zip.Writer, prefix, dir string, redactDest bool) error {
	files, err := discoverLogFiles(dir)
	if err != nil {
		return nil // a missing log directory is not an export failure
	}
	for _, lf := range files {
		data, err := os.ReadFile(lf.path)
		if err != nil {
			continue
		}
		if redactDest {
			switch {
			case strings.HasSuffix(lf.path, ".gz"):
				data = redactDestJSONL(data, true)
			case strings.HasSuffix(lf.path, ".jsonl"):
				data = redactDestJSONL(data, false)
			}
		}
		if err := addZipBytes(zw, prefix+filepath.Base(lf.path), data); err != nil {
			return err
		}
	}
	return nil
}

// redactDestJSONL masks the top-level "dest" field of every record in a JSONL
// log (plain or gzipped) with logging.MaskServerAddr. Lines without "dest" pass
// through byte for byte, and so do corrupt lines and a corrupt archive: a
// single bad record must never fail the export.
func redactDestJSONL(data []byte, gzipped bool) []byte {
	if gzipped {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return data
		}
		plain, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			return data
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(redactDestLines(plain)); err != nil {
			return data
		}
		if err := zw.Close(); err != nil {
			return data
		}
		return buf.Bytes()
	}
	return redactDestLines(data)
}

// redactDestLines rewrites the lines that carry a destination and copies the
// rest unchanged.
func redactDestLines(data []byte) []byte {
	lines := bytes.Split(data, []byte("\n"))
	changed := false
	for i, line := range lines {
		out := redactDestLine(line)
		if !bytes.Equal(out, line) {
			lines[i] = out
			changed = true
		}
	}
	if !changed {
		return data
	}
	return bytes.Join(lines, []byte("\n"))
}

// redactDestLine masks "dest" on one record, as a top-level field or inside
// "fields". A line that is not a JSON object is returned unchanged.
func redactDestLine(line []byte) []byte {
	if !bytes.Contains(line, []byte(`"dest"`)) {
		return line
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var rec map[string]any
	if err := dec.Decode(&rec); err != nil || rec == nil {
		return line
	}
	changed := redactDestField(rec)
	if fields, ok := rec["fields"].(map[string]any); ok {
		if redactDestField(fields) {
			changed = true
		}
	}
	if !changed {
		return line
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return line
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// redactDestField masks a string "dest" field and reports whether it changed.
func redactDestField(m map[string]any) bool {
	s, ok := m["dest"].(string)
	if !ok {
		return false
	}
	masked := logging.MaskServerAddr(s)
	if masked == s {
		return false
	}
	m["dest"] = masked
	return true
}

// redactedConfig returns config.json through logging.SanitizeConfigJSON. A
// missing or unparseable file becomes a note, never the raw file: a malformed
// config must not leak the secrets the sanitizer would have removed.
func redactedConfig(path string) []byte {
	note := func(text string) []byte {
		b, _ := json.MarshalIndent(map[string]string{"note": text}, "", "  ")
		return append(b, '\n')
	}
	if path == "" {
		return note("config file not specified")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return note("config file not found")
	}
	out, err := logging.SanitizeConfigJSON(raw)
	if err != nil {
		return note("config file could not be parsed")
	}
	return append(out, '\n')
}

// baseSystemInfo fills the platform-independent part of SystemInfo.
func baseSystemInfo(configPath, logDir string) SystemInfo {
	build := version.Build()
	if logDir == "" {
		logDir = logging.LogDir()
	}
	global, components := logging.Levels().Snapshot()
	return SystemInfo{
		CollectedAt:      time.Now().UTC().Format(time.RFC3339),
		AshgateVersion:   build.Version,
		AshgateCommit:    build.Commit,
		AshgateBuildTime: build.Time,
		AshgateModified:  build.Modified,
		GoVersion:        runtime.Version(),
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		NumCPU:           runtime.NumCPU(),
		RunID:            logging.RunID(),
		LogDir:           logDir,
		ServiceLogDir:    logging.ServiceLogDir(),
		LogLevel:         global,
		LogComponents:    components,
		NetworkAdapters:  collectNetworkAdapters(),
	}
}

// collectNetworkAdapters lists interfaces with their addresses. Public
// addresses are masked so a bundle can be shared; loopback, RFC1918 and
// link-local addresses stay readable because they are needed to debug routing.
func collectNetworkAdapters() []NetworkAdapter {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]NetworkAdapter, 0, len(ifaces))
	for _, iface := range ifaces {
		raw, _ := iface.Addrs()
		addrs := make([]string, 0, len(raw))
		for _, a := range raw {
			addrs = append(addrs, maskAdapterAddr(a))
		}
		out = append(out, NetworkAdapter{
			Name:  iface.Name,
			Index: iface.Index,
			MTU:   iface.MTU,
			Flags: iface.Flags.String(),
			Addrs: addrs,
		})
	}
	return out
}

func maskAdapterAddr(a net.Addr) string {
	if a == nil {
		return ""
	}
	ip := addrIP(a)
	if ip == nil {
		return logging.SanitizeText(a.String())
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ip.String()
	}
	return logging.MaskServerAddr(ip.String())
}

func addrIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		host = strings.Trim(a.String(), "[]")
	}
	return net.ParseIP(host)
}

func appendUniqueDir(dirs []string, extra ...string) []string {
	for _, d := range extra {
		if d == "" {
			continue
		}
		dup := false
		for _, have := range dirs {
			if sameDir(have, d) {
				dup = true
				break
			}
		}
		if !dup {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

func sameDir(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func dirHasLogs(dir string) bool {
	files, err := discoverLogFiles(dir)
	return err == nil && len(files) > 0
}
