//go:build windows && (amd64 || arm64)

package killswitch

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

// TestWFPStructLayouts verifies that our Go WFP struct definitions match the
// Windows SDK fwpmtypes.h 64-bit ABI down to the exact byte offset, without
// touching WFP or BFE.
func TestWFPStructLayouts(t *testing.T) {
	checkSize := func(name string, got, want uintptr) {
		t.Helper()
		if got != want {
			t.Errorf("sizeof(%s) = %d, want %d", name, got, want)
		}
	}
	checkOffset := func(name string, got, want uintptr) {
		t.Helper()
		if got != want {
			t.Errorf("offsetof(%s) = %d, want %d", name, got, want)
		}
	}

	checkSize("fwpByteBlob", unsafe.Sizeof(fwpByteBlob{}), 16)
	checkOffset("fwpByteBlob.data", unsafe.Offsetof(fwpByteBlob{}.data), 8)

	checkSize("fwpmDisplayData0", unsafe.Sizeof(fwpmDisplayData0{}), 16)
	checkOffset("fwpmDisplayData0.description", unsafe.Offsetof(fwpmDisplayData0{}.description), 8)

	checkSize("fwpValue0", unsafe.Sizeof(fwpValue0{}), 16)
	checkOffset("fwpValue0.value", unsafe.Offsetof(fwpValue0{}.value), 8)

	checkSize("fwpmAction0", unsafe.Sizeof(fwpmAction0{}), 20)
	checkOffset("fwpmAction0.filterType", unsafe.Offsetof(fwpmAction0{}.filterType), 4)

	checkSize("fwpmFilterCondition0", unsafe.Sizeof(fwpmFilterCondition0{}), 40)
	checkOffset("fwpmFilterCondition0.matchType", unsafe.Offsetof(fwpmFilterCondition0{}.matchType), 16)
	checkOffset("fwpmFilterCondition0.conditionValue", unsafe.Offsetof(fwpmFilterCondition0{}.conditionValue), 24)

	checkSize("fwpmSession0", unsafe.Sizeof(fwpmSession0{}), 72)
	checkOffset("fwpmSession0.displayData", unsafe.Offsetof(fwpmSession0{}.displayData), 16)
	checkOffset("fwpmSession0.flags", unsafe.Offsetof(fwpmSession0{}.flags), 32)
	checkOffset("fwpmSession0.txnWaitTimeoutInMSec", unsafe.Offsetof(fwpmSession0{}.txnWaitTimeoutInMSec), 36)
	checkOffset("fwpmSession0.processID", unsafe.Offsetof(fwpmSession0{}.processID), 40)
	checkOffset("fwpmSession0.sid", unsafe.Offsetof(fwpmSession0{}.sid), 48)
	checkOffset("fwpmSession0.username", unsafe.Offsetof(fwpmSession0{}.username), 56)
	checkOffset("fwpmSession0.kernelMode", unsafe.Offsetof(fwpmSession0{}.kernelMode), 64)

	checkSize("fwpmProvider0", unsafe.Sizeof(fwpmProvider0{}), 64)
	checkOffset("fwpmProvider0.displayData", unsafe.Offsetof(fwpmProvider0{}.displayData), 16)
	checkOffset("fwpmProvider0.flags", unsafe.Offsetof(fwpmProvider0{}.flags), 32)
	checkOffset("fwpmProvider0.providerData", unsafe.Offsetof(fwpmProvider0{}.providerData), 40)
	checkOffset("fwpmProvider0.serviceName", unsafe.Offsetof(fwpmProvider0{}.serviceName), 56)

	checkSize("fwpmSubLayer0", unsafe.Sizeof(fwpmSubLayer0{}), 72)
	checkOffset("fwpmSubLayer0.displayData", unsafe.Offsetof(fwpmSubLayer0{}.displayData), 16)
	checkOffset("fwpmSubLayer0.flags", unsafe.Offsetof(fwpmSubLayer0{}.flags), 32)
	checkOffset("fwpmSubLayer0.providerKey", unsafe.Offsetof(fwpmSubLayer0{}.providerKey), 40)
	checkOffset("fwpmSubLayer0.providerData", unsafe.Offsetof(fwpmSubLayer0{}.providerData), 48)
	checkOffset("fwpmSubLayer0.weight", unsafe.Offsetof(fwpmSubLayer0{}.weight), 64)

	checkSize("fwpmFilter0", unsafe.Sizeof(fwpmFilter0{}), 200)
	checkOffset("fwpmFilter0.displayData", unsafe.Offsetof(fwpmFilter0{}.displayData), 16)
	checkOffset("fwpmFilter0.flags", unsafe.Offsetof(fwpmFilter0{}.flags), 32)
	checkOffset("fwpmFilter0.providerKey", unsafe.Offsetof(fwpmFilter0{}.providerKey), 40)
	checkOffset("fwpmFilter0.providerData", unsafe.Offsetof(fwpmFilter0{}.providerData), 48)
	checkOffset("fwpmFilter0.layerKey", unsafe.Offsetof(fwpmFilter0{}.layerKey), 64)
	checkOffset("fwpmFilter0.subLayerKey", unsafe.Offsetof(fwpmFilter0{}.subLayerKey), 80)
	checkOffset("fwpmFilter0.weight", unsafe.Offsetof(fwpmFilter0{}.weight), 96)
	checkOffset("fwpmFilter0.numFilterConditions", unsafe.Offsetof(fwpmFilter0{}.numFilterConditions), 112)
	checkOffset("fwpmFilter0.filterCondition", unsafe.Offsetof(fwpmFilter0{}.filterCondition), 120)
	checkOffset("fwpmFilter0.action", unsafe.Offsetof(fwpmFilter0{}.action), 128)
	checkOffset("fwpmFilter0.providerContextKey", unsafe.Offsetof(fwpmFilter0{}.providerContextKey), 152)
	checkOffset("fwpmFilter0.reserved", unsafe.Offsetof(fwpmFilter0{}.reserved), 168)
	checkOffset("fwpmFilter0.filterID", unsafe.Offsetof(fwpmFilter0{}.filterID), 176)
	checkOffset("fwpmFilter0.effectiveWeight", unsafe.Offsetof(fwpmFilter0{}.effectiveWeight), 184)

	checkSize("fwpmFilterEnumTemplate0", unsafe.Sizeof(fwpmFilterEnumTemplate0{}), 72)
	checkOffset("fwpmFilterEnumTemplate0.layerKey", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.layerKey), 8)
	checkOffset("fwpmFilterEnumTemplate0.enumType", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.enumType), 24)
	checkOffset("fwpmFilterEnumTemplate0.flags", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.flags), 28)
	checkOffset("fwpmFilterEnumTemplate0.providerContextTemplate", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.providerContextTemplate), 32)
	checkOffset("fwpmFilterEnumTemplate0.numFilterConditions", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.numFilterConditions), 40)
	checkOffset("fwpmFilterEnumTemplate0.filterCondition", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.filterCondition), 48)
	checkOffset("fwpmFilterEnumTemplate0.actionMask", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.actionMask), 56)
	checkOffset("fwpmFilterEnumTemplate0.calloutKey", unsafe.Offsetof(fwpmFilterEnumTemplate0{}.calloutKey), 64)
}

// TestAppIDFallbackMatchesFwpmGetAppId verifies that our QueryDosDeviceW
// fallback encodes the exact same UTF-16LE NT device path bytes as Windows'
// own FwpmGetAppIdFromFileName0 (read-only call, does not touch BFE state).
func TestAppIDFallbackMatchesFwpmGetAppId(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	winBlob, err := appIDFromPath(exe)
	if err != nil {
		t.Fatalf("appIDFromPath(%q): %v", exe, err)
	}
	fbBlob, err := appIDFromPathFallback(exe)
	if err != nil {
		t.Fatalf("appIDFromPathFallback(%q): %v", exe, err)
	}
	if !bytes.Equal(winBlob, fbBlob) {
		t.Fatalf("fallback AppID mismatch:\nwin=%x\nfb =%x", winBlob, fbBlob)
	}
}

func TestMatchesLegacyRuleValue(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{`v2.31|Action=Block|Active=TRUE|Dir=Out|App=C:\app.exe|Name=Ashgate kill switch|`, true},
		{`v2.31|Action=Block|Name=ashgate kill switch`, true},
		{`v2.31|Action=Block|Name=Ashgate kill switch 2|`, false},
		{`v2.31|Action=Allow|Name=Other App|`, false},
	}
	for _, tc := range cases {
		if got := matchesLegacyRuleValue(tc.val); got != tc.want {
			t.Errorf("matchesLegacyRuleValue(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}

// TestInspectWFPReadOnly exercises FwpmEngineOpen0, FwpmProviderGetByKey0,
// FwpmSubLayerGetByKey0, and FwpmFilterCreateEnumHandle0/Enum0 read-only
// (never modifies WFP). Skips on non-elevated shells where BFE returns
// ERROR_ACCESS_DENIED.
func TestInspectWFPReadOnly(t *testing.T) {
	st, err := InspectWFP()
	if errors.Is(err, syscall.Errno(5)) {
		t.Skip("InspectWFP requires Administrator privileges")
	}
	if err != nil {
		t.Fatalf("InspectWFP failed: %v", err)
	}
	t.Logf("InspectWFP ok: provider=%v sublayer=%v filters=%d", st.HasProvider, st.HasSubLayer, len(st.Filters))
}
