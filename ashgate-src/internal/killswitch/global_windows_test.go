package killswitch

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestGlobalWFPConditions(t *testing.T) {
	if !valid(GlobalTarget) {
		t.Fatal("guard would discard global target")
	}
	targets, _, err := resolveAppTargets([]string{GlobalTarget}, false)
	if err != nil {
		t.Fatal(err)
	}
	chunks := prepareAppTargetChunks(append(targets, appTarget{path: "test", appID: []byte{1}}), 10)

	_, desired := buildDesiredFilters(chunks)
	if len(desired) != 13 {
		t.Fatal("missing global filters", len(desired))
	}
	id, err := ownAppID()
	if err != nil {
		t.Fatal(err)
	}
	blob := fwpByteBlob{size: uint32(len(id)), data: &id[0]}
	for _, d := range desired {
		name := d.targets[0].path
		desc, _ := windows.UTF16PtrFromString(name)
		r := new(addressRange)
		scope := globalScopes[strings.TrimPrefix(name, GlobalTarget)]
		conds := []fwpmFilterCondition0{
			{fieldKey: fwpmConditionALEAppID, matchType: fwpMatchNotEqual, conditionValue: fwpValue0{typ: fwpByteBlobType, value: uintptr(unsafe.Pointer(&blob))}},
			{fieldKey: fwpmConditionFlags, matchType: fwpMatchFlagsNoneSet, conditionValue: fwpValue0{typ: fwpUint32, value: fwpConditionFlagIsLoopback}},
			scope.condition(r),
		}
		f := fwpmFilter0{layerKey: d.layer, displayData: fwpmDisplayData0{description: desc}, numFilterConditions: 3, filterCondition: &conds[0]}
		e := parseWFPFilter(&f)
		if !e.validConditions || canonicalAppIDSet(e.appIDs) != d.key.appIDs {
			t.Fatal("global filter not reusable", name)
		}
		f.numFilterConditions = 2
		if parseWFPFilter(&f).validConditions {
			t.Fatal("missing range accepted")
		}
		runtime.KeepAlive(r)
	}
	runtime.KeepAlive(&blob)
}
func TestGlobalWFPAddressScope(t *testing.T) {
	for addr, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1111": true, "127.0.0.9": false, "10.0.0.5": false, "172.31.0.1": false, "192.168.9.9": false, "169.254.1.1": false, "::1": false, "fe80::a": false, "fc00::1": false, "ff02::1": false} {
		ip := netip.MustParseAddr(addr)
		hit := false
		for _, s := range globalScopes {
			if s.port == 0 && ip.Compare(s.lo) >= 0 && ip.Compare(s.hi) <= 0 {
				hit = true
			}
		}
		if hit != want {
			t.Error(addr)
		}
	}
}
