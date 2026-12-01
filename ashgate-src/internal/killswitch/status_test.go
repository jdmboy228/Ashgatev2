package killswitch

import (
	"errors"
	"strings"
	"testing"
)

// mockDWORD answers readDWORD from a map keyed by path + "\x00" + name.
type mockDWORD map[string]uint32

func (m mockDWORD) read(path, name string) (uint32, bool) {
	v, ok := m[path+"\x00"+name]
	return v, ok
}

func (m mockDWORD) set(path, name string, v uint32) { m[path+"\x00"+name] = v }

const (
	gpoDomain    = firewallGPOBase + "DomainProfile"
	gpoPrivate   = firewallGPOBase + "StandardProfile"
	gpoPublic    = firewallGPOBase + "PublicProfile"
	localDomain  = firewallPolicyBase + "DomainProfile"
	localPrivate = firewallPolicyBase + "StandardProfile"
	localPublic  = firewallPolicyBase + "PublicProfile"
)

func TestEvaluateFirewallStatusServiceStopped(t *testing.T) {
	st := evaluateFirewallStatus(false, mockDWORD{}.read)
	if st.Active() {
		t.Fatal("Active() = true with the service stopped")
	}
	warn := st.Warning()
	if !strings.Contains(warn, "MpsSvc") {
		t.Fatalf("Warning() = %q, want a mention of MpsSvc", warn)
	}
}

func TestEvaluateFirewallStatusAllEnabled(t *testing.T) {
	m := mockDWORD{}
	for _, p := range []string{localDomain, localPrivate, localPublic} {
		m.set(p, "EnableFirewall", 1)
	}
	st := evaluateFirewallStatus(true, m.read)
	if !st.Active() {
		t.Fatalf("Active() = false, status %+v", st)
	}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty", warn)
	}
}

func TestEvaluateFirewallStatusOneProfileDisabled(t *testing.T) {
	m := mockDWORD{}
	m.set(localDomain, "EnableFirewall", 1)
	m.set(localPrivate, "EnableFirewall", 1)
	m.set(localPublic, "EnableFirewall", 0)
	st := evaluateFirewallStatus(true, m.read)
	if st.Active() {
		t.Fatal("Active() = true with the Public profile disabled")
	}
	if got := strings.Join(st.DisabledProfiles, ","); got != "Public" {
		t.Fatalf("DisabledProfiles = %q, want Public", got)
	}
	warn := st.Warning()
	for _, want := range []string{"Public", "профилей"} {
		if !strings.Contains(warn, want) {
			t.Fatalf("Warning() = %q, want %q", warn, want)
		}
	}
}

func TestEvaluateFirewallStatusAllProfilesDisabled(t *testing.T) {
	m := mockDWORD{}
	for _, p := range []string{localDomain, localPrivate, localPublic} {
		m.set(p, "EnableFirewall", 0)
	}
	st := evaluateFirewallStatus(true, m.read)
	if got := strings.Join(st.DisabledProfiles, ","); got != "Domain,Private,Public" {
		t.Fatalf("DisabledProfiles = %q, want Domain,Private,Public", got)
	}
}

// A GPO that turns a profile off wins even when the local key is on.
func TestEvaluateFirewallStatusGPODisables(t *testing.T) {
	m := mockDWORD{}
	m.set(localPublic, "EnableFirewall", 1)
	m.set(gpoPublic, "EnableFirewall", 0)
	st := evaluateFirewallStatus(true, m.read)
	if got := strings.Join(st.DisabledProfiles, ","); got != "Public" {
		t.Fatalf("DisabledProfiles = %q, want Public", got)
	}
}

// A GPO that turns a profile on wins even when the local key is off.
func TestEvaluateFirewallStatusGPOEnables(t *testing.T) {
	m := mockDWORD{}
	m.set(localPrivate, "EnableFirewall", 0)
	m.set(gpoPrivate, "EnableFirewall", 1)
	st := evaluateFirewallStatus(true, m.read)
	if len(st.DisabledProfiles) != 0 {
		t.Fatalf("DisabledProfiles = %q, want none", st.DisabledProfiles)
	}
	if !st.Active() {
		t.Fatalf("Active() = false, status %+v", st)
	}
}

func TestFirewallStatusWarningUnsupported(t *testing.T) {
	st := FirewallStatus{ServiceRunning: true, Err: ErrUnsupported}
	if warn := st.Warning(); warn != "" {
		t.Fatalf("Warning() = %q, want empty for ErrUnsupported", warn)
	}
}

func TestFirewallStatusWarningCheckError(t *testing.T) {
	st := FirewallStatus{Err: errors.New("access denied")}
	if st.Active() {
		t.Fatal("Active() = true with an error")
	}
	warn := st.Warning()
	for _, want := range []string{"Не удалось проверить", "access denied"} {
		if !strings.Contains(warn, want) {
			t.Fatalf("Warning() = %q, want %q", warn, want)
		}
	}
}
