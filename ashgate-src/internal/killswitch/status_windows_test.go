//go:build windows

package killswitch

import "testing"

// TestCheckFirewallStatusLive verifies that querying BFE (and optional MpsSvc
// / firewall profile registry keys) succeeds with minimal read-only permissions
// on real Windows (without returning Access is denied).
func TestCheckFirewallStatusLive(t *testing.T) {
	st := CheckFirewallStatus()
	t.Logf("live WFP/BFE status: bfeRunning=%v mpsRunning=%v disabled=%v stage=%q errCode=%d err=%v",
		st.BFERunning, st.ServiceRunning, st.DisabledProfiles, st.Stage, st.ErrCode, st.Err)
	if st.Err != nil {
		t.Fatalf("CheckFirewallStatus failed at stage=%q code=%d: %v", st.Stage, st.ErrCode, st.Err)
	}
	if st.Unknown() {
		t.Fatalf("CheckFirewallStatus returned Unknown()=true: %+v", st)
	}
}
