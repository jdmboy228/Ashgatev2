package killswitch

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// mockDWORD answers readDWORD from a map keyed by path + "\x00" + name.
type mockDWORD struct {
	vals map[string]uint32
	errs map[string]error
}

func (m mockDWORD) read(path, name string) (uint32, bool, error) {
	if err, ok := m.errs[path]; ok {
		return 0, false, err
	}
	v, ok := m.vals[path+"\x00"+name]
	return v, ok, nil
}

func (m *mockDWORD) set(path, name string, v uint32) {
	if m.vals == nil {
		m.vals = map[string]uint32{}
	}
	m.vals[path+"\x00"+name] = v
}

func (m *mockDWORD) setErr(path string, err error) {
	if m.errs == nil {
		m.errs = map[string]error{}
	}
	m.errs[path] = err
}

const (
	gpoDomain    = firewallGPOBase + "DomainProfile"
	gpoPrivate   = firewallGPOBase + "StandardProfile"
	gpoPublic    = firewallGPOBase + "PublicProfile"
	localDomain  = firewallPolicyBase + "DomainProfile"
	localPrivate = firewallPolicyBase + "StandardProfile"
	localPublic  = firewallPolicyBase + "PublicProfile"
)

func TestEvaluateFirewallStatusBFEStopped(t *testing.T) {
	st := evaluateFirewallStatus(false, true, (&mockDWORD{}).read)
	if st.Active() {
		t.Fatal("Active() = true with BFE stopped")
	}
	if st.Unknown() {
		t.Fatal("Unknown() = true with BFE stopped")
	}
	warn := st.Warning()
	if !strings.Contains(warn, "BFE") {
		t.Fatalf("Warning() = %q, want a mention of BFE", warn)
	}
	if note := st.Notice(); note != "" {
		t.Fatalf("Notice() = %q, want empty", note)
	}
}

func TestEvaluateFirewallStatusAllEnabled(t *testing.T) {
	m := &mockDWORD{}
	for _, p := range []string{localDomain, localPrivate, localPublic} {
		m.set(p, "EnableFirewall", 1)
	}
	st := evaluateFirewallStatus(true, true, m.read)
	if !st.Active() {
		t.Fatalf("Active() = false, status %+v", st)
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty", warn)
	}
	if note := st.Notice(); note != "" {
		t.Fatalf("Notice() = %q, want empty", note)
	}
}

// Disabled Windows Firewall (MpsSvc stopped) while BFE is running is NOT a
// warning under WFP: it is Active() and shown only as a grey informational note.
func TestEvaluateFirewallStatusMpsSvcStoppedIsInfoNoteOnly(t *testing.T) {
	st := evaluateFirewallStatus(true, false, (&mockDWORD{}).read)
	if !st.Active() {
		t.Fatal("Active() = false with BFE running and MpsSvc stopped")
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty when BFE is running", warn)
	}
	note := st.Notice()
	for _, want := range []string{"MpsSvc", "WFP"} {
		if !strings.Contains(note, want) {
			t.Fatalf("Notice() = %q, want %q", note, want)
		}
	}
}

// Disabled Windows Firewall profile while BFE is running is NOT a warning under
// WFP: Active() stays true, Warning() is empty, and Notice() carries the note.
func TestEvaluateFirewallStatusOneProfileDisabledIsInfoNoteOnly(t *testing.T) {
	m := &mockDWORD{}
	m.set(localDomain, "EnableFirewall", 1)
	m.set(localPrivate, "EnableFirewall", 1)
	m.set(localPublic, "EnableFirewall", 0)
	st := evaluateFirewallStatus(true, true, m.read)
	if !st.Active() {
		t.Fatal("Active() = false with BFE running and Public profile disabled")
	}
	if got := strings.Join(st.DisabledProfiles, ","); got != "Public" {
		t.Fatalf("DisabledProfiles = %q, want Public", got)
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty when BFE is running", warn)
	}
	note := st.Notice()
	for _, want := range []string{"Public", "WFP"} {
		if !strings.Contains(note, want) {
			t.Fatalf("Notice() = %q, want %q", note, want)
		}
	}
}

func TestEvaluateFirewallStatusAllProfilesDisabled(t *testing.T) {
	m := &mockDWORD{}
	for _, p := range []string{localDomain, localPrivate, localPublic} {
		m.set(p, "EnableFirewall", 0)
	}
	st := evaluateFirewallStatus(true, true, m.read)
	if !st.Active() {
		t.Fatal("Active() = false with BFE running")
	}
	if got := strings.Join(st.DisabledProfiles, ","); got != "Domain,Private,Public" {
		t.Fatalf("DisabledProfiles = %q, want Domain,Private,Public", got)
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty", warn)
	}
}

// A GPO that turns a profile off wins even when the local key is on.
func TestEvaluateFirewallStatusGPODisables(t *testing.T) {
	m := &mockDWORD{}
	m.set(localPublic, "EnableFirewall", 1)
	m.set(gpoPublic, "EnableFirewall", 0)
	st := evaluateFirewallStatus(true, true, m.read)
	if got := strings.Join(st.DisabledProfiles, ","); got != "Public" {
		t.Fatalf("DisabledProfiles = %q, want Public", got)
	}
}

// A GPO that turns a profile on wins even when the local key is off.
func TestEvaluateFirewallStatusGPOEnables(t *testing.T) {
	m := &mockDWORD{}
	m.set(localPrivate, "EnableFirewall", 0)
	m.set(gpoPrivate, "EnableFirewall", 1)
	st := evaluateFirewallStatus(true, true, m.read)
	if len(st.DisabledProfiles) != 0 {
		t.Fatalf("DisabledProfiles = %q, want none", st.DisabledProfiles)
	}
	if !st.Active() {
		t.Fatalf("Active() = false, status %+v", st)
	}
}

// Access denied while reading optional Windows Firewall profile keys must not
// turn a confirmed-running BFE into Unknown.
func TestEvaluateFirewallStatusRegistryAccessDeniedKeepsBFEActive(t *testing.T) {
	m := &mockDWORD{}
	m.setErr(localDomain, syscall.Errno(5))
	st := evaluateFirewallStatus(true, true, m.read)
	if !st.Active() {
		t.Fatal("Active() = false when BFE is running and only profile registry failed")
	}
	if st.Unknown() {
		t.Fatalf("Unknown() = true when BFE is running: %+v", st)
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty", warn)
	}
}

func TestFirewallStatusWarningUnsupported(t *testing.T) {
	st := FirewallStatus{BFERunning: true, ServiceRunning: true, Err: ErrUnsupported}
	if st.Unknown() {
		t.Fatal("Unknown() = true for ErrUnsupported")
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty for ErrUnsupported", warn)
	}
	if note := st.Notice(); note != "" {
		t.Fatalf("Notice() = %q, want empty for ErrUnsupported", note)
	}
}

func TestFirewallStatusBFEAccessDeniedIsNeutralNote(t *testing.T) {
	st := FirewallStatus{
		Stage:   "open_service",
		ErrCode: 5,
		Err:     errors.New("Access is denied."),
	}
	if st.Active() {
		t.Fatal("Active() = true with an error")
	}
	if !st.Unknown() {
		t.Fatal("Unknown() = false with an error")
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty on access denied", warn)
	}
	note := st.Notice()
	if !strings.Contains(note, "BFE") {
		t.Fatalf("Notice() = %q, want mention of BFE", note)
	}
	if strings.Contains(note, "..") {
		t.Fatalf("Notice() contains double period: %q", note)
	}
}
