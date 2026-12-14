//go:build windows

package killswitch

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func makeSyntheticTargets(n int) []appTarget {
	out := make([]appTarget, n)
	for i := range n {
		p := `C:\Apps\app-` + strconv.Itoa(100+i) + `.exe`
		out[i] = appTarget{
			path:  p,
			appID: encodeAppIDUTF16(`\device\harddiskvolume3\apps\app-` + strconv.Itoa(100+i) + `.exe`),
		}
	}
	return out
}

func TestPrepareAppTargetChunksAndCanonicalKeys(t *testing.T) {
	if got := prepareAppTargetChunks(nil, 0); got != nil {
		t.Fatalf("nil targets = %v, want nil", got)
	}
	if got := prepareAppTargetChunks([]appTarget{{path: `C:\a.exe`}}, 0); got != nil {
		t.Fatalf("empty appID = %v, want nil", got)
	}

	// Deduplicates by raw AppID bytes and sorts deterministically by AppID.
	a := appTarget{path: `C:\z.exe`, appID: encodeAppIDUTF16(`\device\harddiskvolume3\z.exe`)}
	b := appTarget{path: `C:\a.exe`, appID: encodeAppIDUTF16(`\device\harddiskvolume3\a.exe`)}
	dupB := appTarget{path: `C:\A.EXE`, appID: encodeAppIDUTF16(`\device\harddiskvolume3\a.exe`)}
	chunks := prepareAppTargetChunks([]appTarget{a, dupB, b}, 0)
	if len(chunks) != 1 || len(chunks[0]) != 2 {
		t.Fatalf("dedup chunks = %+v, want 1 chunk of 2", chunks)
	}
	if !bytes.Equal(chunks[0][0].appID, b.appID) || !bytes.Equal(chunks[0][1].appID, a.appID) {
		t.Fatalf("chunks not sorted by appID: %+v", chunks[0])
	}

	// Boundary counts: 1, 24, 64 (max), 65 (max+1).
	for _, tc := range []struct {
		n    int
		want []int
	}{
		{1, []int{1}},
		{24, []int{24}},
		{64, []int{64}},
		{65, []int{64, 1}},
	} {
		got := prepareAppTargetChunks(makeSyntheticTargets(tc.n), 0)
		if len(got) != len(tc.want) {
			t.Fatalf("n=%d: chunks=%d, want %d", tc.n, len(got), len(tc.want))
		}
		for i, wantLen := range tc.want {
			if len(got[i]) != wantLen {
				t.Fatalf("n=%d: len(chunk[%d])=%d, want %d", tc.n, i, len(got[i]), wantLen)
			}
		}
	}

	// canonicalAppIDSet is empty for nil, order-independent, and length-prefixed.
	if got := canonicalAppIDSet(nil); got != "" {
		t.Fatalf("canonicalAppIDSet(nil) = %q, want empty", got)
	}
	k1 := canonicalAppIDSet([][]byte{[]byte("ab"), []byte("c")})
	k2 := canonicalAppIDSet([][]byte{[]byte("c"), []byte("ab")})
	k3 := canonicalAppIDSet([][]byte{[]byte("a"), []byte("bc")})
	if k1 != k2 {
		t.Fatal("canonicalAppIDSet depends on input order")
	}
	if k1 == k3 {
		t.Fatal("canonicalAppIDSet collided across different element boundaries")
	}
}

func TestParseWFPFilterAndMatchesSpec(t *testing.T) {
	id1 := encodeAppIDUTF16(`\device\harddiskvolume3\apps\one.exe`)
	id2 := encodeAppIDUTF16(`\device\harddiskvolume3\apps\two.exe`)
	id3 := encodeAppIDUTF16(`\device\harddiskvolume3\apps\three.exe`)

	appCond := func(blob *fwpByteBlob, match uint32) fwpmFilterCondition0 {
		return fwpmFilterCondition0{
			fieldKey:  fwpmConditionALEAppID,
			matchType: match,
			conditionValue: fwpValue0{
				typ:   fwpByteBlobType,
				value: uintptr(unsafe.Pointer(blob)),
			},
		}
	}
	loopbackCond := func(match uint32, val uint32) fwpmFilterCondition0 {
		return fwpmFilterCondition0{
			fieldKey:  fwpmConditionFlags,
			matchType: match,
			conditionValue: fwpValue0{
				typ:   fwpUint32,
				value: uintptr(val),
			},
		}
	}

	parse := func(subLayer windows.GUID, flags, action, weightTyp uint32, weightVal uint64, desc string, provData []byte, conds []fwpmFilterCondition0, keep ...any) wfpFilterEntry {
		var descPtr *uint16
		if desc != "" {
			descPtr, _ = windows.UTF16PtrFromString(desc)
		}
		f := fwpmFilter0{
			filterID:    77,
			layerKey:    fwpmLayerALEAuthConnectV4,
			subLayerKey: subLayer,
			flags:       flags,
			action:      fwpmAction0{typ: action},
			weight:      fwpValue0{typ: weightTyp, value: uintptr(unsafe.Pointer(&weightVal))},
			displayData: fwpmDisplayData0{description: descPtr},
		}
		if len(provData) > 0 {
			f.providerData = fwpByteBlob{size: uint32(len(provData)), data: &provData[0]}
		}
		if len(conds) > 0 {
			f.numFilterConditions = uint32(len(conds))
			f.filterCondition = &conds[0]
		}
		e := parseWFPFilter(&f)
		runtime.KeepAlive(descPtr)
		runtime.KeepAlive(&weightVal)
		runtime.KeepAlive(provData)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(keep)
		runtime.KeepAlive(&f)
		return e
	}

	validFlags := uint32(fwpmFilterFlagPersistent | fwpmFilterFlagClearActionRight)
	b1 := fwpByteBlob{size: uint32(len(id1)), data: &id1[0]}
	b2 := fwpByteBlob{size: uint32(len(id2)), data: &id2[0]}
	b3 := fwpByteBlob{size: uint32(len(id3)), data: &id3[0]}
	emptyBlob := fwpByteBlob{size: 0, data: nil}

	// Valid single-app filter.
	single := parse(AshgateSubLayerGUID, validFlags, fwpActionBlock, fwpUint64, wfpMaxFilterWeight, `C:\Apps\one.exe`, nil,
		[]fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}, &b1, id1)
	if !single.matchesSpec() || len(single.appIDs) != 1 || single.description != `C:\Apps\one.exe` {
		t.Fatalf("valid single filter rejected: %+v", single)
	}

	// Valid multi-app filter (3 consecutive ALE_APP_ID + trailing loopback).
	provData := encodeProviderPaths([]appTarget{
		{path: `C:\Apps\one.exe`, appID: id1},
		{path: `C:\Apps\three.exe`, appID: id3},
		{path: `C:\Apps\two.exe`, appID: id2},
	})
	multi := parse(AshgateSubLayerGUID, validFlags, fwpActionBlock, fwpUint64, wfpMaxFilterWeight, "Ashgate kill switch (3)", provData,
		[]fwpmFilterCondition0{
			appCond(&b1, fwpMatchEqual),
			appCond(&b3, fwpMatchEqual),
			appCond(&b2, fwpMatchEqual),
			loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback),
		}, &b1, &b2, &b3, id1, id2, id3)
	if !multi.matchesSpec() || len(multi.appIDs) != 3 || len(multi.programs) != 3 {
		t.Fatalf("valid multi filter rejected: %+v", multi)
	}

	// Valid multi-app filter with leading loopback condition.
	leadingLoop := parse(AshgateSubLayerGUID, validFlags, fwpActionBlock, fwpUint64, wfpMaxFilterWeight, "", nil,
		[]fwpmFilterCondition0{
			loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback),
			appCond(&b1, fwpMatchEqual),
			appCond(&b2, fwpMatchEqual),
		}, &b1, &b2, id1, id2)
	if !leadingLoop.matchesSpec() {
		t.Fatalf("leading loopback valid filter rejected: %+v", leadingLoop)
	}

	// Malformed or mismatched filters must all fail matchesSpec().
	badCases := []struct {
		name     string
		subLayer windows.GUID
		flags    uint32
		action   uint32
		wTyp     uint32
		wVal     uint64
		conds    []fwpmFilterCondition0
	}{
		{name: "no-conditions", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight},
		{name: "missing-loopback", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), appCond(&b2, fwpMatchEqual)}},
		{name: "duplicate-loopback", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "no-appid", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "non-consecutive-appids", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback), appCond(&b2, fwpMatchEqual)}},
		{name: "duplicate-appid", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "empty-blob", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&emptyBlob, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "bad-appid-match-type", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchFlagsNoneSet), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "unexpected-condition", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), {fieldKey: fwpmConditionFlags, matchType: fwpMatchEqual}, loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "wrong-sublayer", subLayer: AshgateProviderGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "missing-clear-action-right", subLayer: AshgateSubLayerGUID, flags: fwpmFilterFlagPersistent, action: fwpActionBlock, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "wrong-action", subLayer: AshgateSubLayerGUID, flags: validFlags, action: 0x00001002, wTyp: fwpUint64, wVal: wfpMaxFilterWeight,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
		{name: "wrong-weight", subLayer: AshgateSubLayerGUID, flags: validFlags, action: fwpActionBlock, wTyp: fwpUint64, wVal: 42,
			conds: []fwpmFilterCondition0{appCond(&b1, fwpMatchEqual), loopbackCond(fwpMatchFlagsNoneSet, fwpConditionFlagIsLoopback)}},
	}
	for _, tc := range badCases {
		got := parse(tc.subLayer, tc.flags, tc.action, tc.wTyp, tc.wVal, "", nil, tc.conds, &b1, &b2, &emptyBlob, id1, id2)
		if got.matchesSpec() {
			t.Errorf("%s: matchesSpec() = true, want false (%+v)", tc.name, got)
		}
	}
}

func makeExistingEntries(startID uint64, chunks [][]appTarget) []wfpFilterEntry {
	var out []wfpFilterEntry
	id := startID
	for _, c := range chunks {
		ids := make([][]byte, len(c))
		for i, t := range c {
			ids[i] = t.appID
		}
		for _, layer := range wfpBlockLayers {
			out = append(out, wfpFilterEntry{
				id:              id,
				layerKey:        layer,
				subLayerKey:     AshgateSubLayerGUID,
				flags:           fwpmFilterFlagPersistent | fwpmFilterFlagClearActionRight,
				action:          fwpActionBlock,
				weightType:      fwpUint64,
				weightVal:       wfpMaxFilterWeight,
				appIDs:          ids,
				hasLoopback:     true,
				validConditions: true,
			})
			id++
		}
	}
	return out
}

func TestPlanWFPSync(t *testing.T) {
	// Fresh install across 4 layers for 1, 24, 64, 65 targets.
	for _, tc := range []struct {
		n          int
		wantFilter int
	}{
		{1, 4},
		{24, 4},
		{64, 4},
		{65, 8},
	} {
		chunks := prepareAppTargetChunks(makeSyntheticTargets(tc.n), wfpMaxAppsPerFilter)
		toAdd, toDelete, reused := planWFPSync(nil, chunks)
		if len(toAdd) != tc.wantFilter || len(toDelete) != 0 || reused != 0 {
			t.Fatalf("n=%d: add=%d del=%d reused=%d, want %d/0/0", tc.n, len(toAdd), len(toDelete), reused, tc.wantFilter)
		}
		layers := map[windows.GUID]int{}
		for _, d := range toAdd {
			layers[d.layer]++
		}
		for _, l := range wfpBlockLayers {
			if layers[l] != len(chunks) {
				t.Fatalf("n=%d: layer %v count=%d, want %d", tc.n, l, layers[l], len(chunks))
			}
		}
	}

	// Idempotency even when existing filter's appIDs are in reversed order.
	chunks24 := prepareAppTargetChunks(makeSyntheticTargets(24), wfpMaxAppsPerFilter)
	existing24 := makeExistingEntries(100, chunks24)
	for i := range existing24 {
		rev := append([][]byte(nil), existing24[i].appIDs...)
		slices.Reverse(rev)
		existing24[i].appIDs = rev
	}
	toAdd, toDelete, reused := planWFPSync(existing24, chunks24)
	if len(toAdd) != 0 || len(toDelete) != 0 || reused != 4 {
		t.Fatalf("idempotent sync: add=%d del=%d reused=%d, want 0/0/4", len(toAdd), len(toDelete), reused)
	}

	// Migration from 3 single-app filters per layer (12 filters) to 1 grouped filter per layer (4 filters).
	targets3 := makeSyntheticTargets(3)
	singleChunks := prepareAppTargetChunks(targets3, 1)
	groupedChunks := prepareAppTargetChunks(targets3, wfpMaxAppsPerFilter)
	existingSingle := makeExistingEntries(200, singleChunks)
	toAdd, toDelete, reused = planWFPSync(existingSingle, groupedChunks)
	if len(toAdd) != 4 || len(toDelete) != 12 || reused != 0 {
		t.Fatalf("migration single->grouped: add=%d del=%d reused=%d, want 4/12/0", len(toAdd), len(toDelete), reused)
	}

	// Incremental add in single-app fallback mode reuses existing single-app filters.
	toAdd, toDelete, reused = planWFPSync(existingSingle[:8], singleChunks)
	if len(toAdd) != 4 || len(toDelete) != 0 || reused != 8 {
		t.Fatalf("single-app incremental add: add=%d del=%d reused=%d, want 4/0/8", len(toAdd), len(toDelete), reused)
	}

	// Add/delete inside a multi-chunk set (65 -> 66) reuses chunk 1 (4 filters) and replaces chunk 2.
	chunks65 := prepareAppTargetChunks(makeSyntheticTargets(65), wfpMaxAppsPerFilter)
	chunks66 := prepareAppTargetChunks(makeSyntheticTargets(66), wfpMaxAppsPerFilter)
	existing65 := makeExistingEntries(300, chunks65)
	toAdd, toDelete, reused = planWFPSync(existing65, chunks66)
	if len(toAdd) != 4 || len(toDelete) != 4 || reused != 4 {
		t.Fatalf("65->66 update: add=%d del=%d reused=%d, want 4/4/4", len(toAdd), len(toDelete), reused)
	}

	// Duplicate and invalid existing filters are deleted rather than reused.
	dupAndBad := append(makeExistingEntries(400, chunks24), makeExistingEntries(500, chunks24)...)
	dupAndBad[0].validConditions = false // invalidate first layer filter of set 1; its duplicate at 500 should be reused instead
	toAdd, toDelete, reused = planWFPSync(dupAndBad, chunks24)
	if len(toAdd) != 0 || len(toDelete) != 4 || reused != 4 {
		t.Fatalf("dup+bad: add=%d del=%v reused=%d, want 0/4-del/4", len(toAdd), toDelete, reused)
	}
	if !slices.Contains(toDelete, 400) {
		t.Fatalf("corrupted filter ID 400 was not deleted: %v", toDelete)
	}

	// Clear all targets.
	toAdd, toDelete, reused = planWFPSync(existing24, nil)
	if len(toAdd) != 0 || len(toDelete) != 4 || reused != 0 {
		t.Fatalf("clear: add=%d del=%d reused=%d, want 0/4/0", len(toAdd), len(toDelete), reused)
	}
}

func TestPlanProviderWFPSync(t *testing.T) {
	targets3 := makeSyntheticTargets(3)
	grouped3 := prepareAppTargetChunks(targets3, wfpMaxAppsPerFilter)
	grouped2 := prepareAppTargetChunks(targets3[:2], wfpMaxAppsPerFilter)
	groupedShifted := prepareAppTargetChunks(targets3[1:], wfpMaxAppsPerFilter)
	single3 := prepareAppTargetChunks(targets3, 1)

	existingGrouped3 := makeExistingEntries(100, grouped3)
	existingGrouped2 := makeExistingEntries(200, grouped2)
	existingSingle3 := makeExistingEntries(300, single3)

	chunks65 := prepareAppTargetChunks(makeSyntheticTargets(65), wfpMaxAppsPerFilter)
	chunks64 := prepareAppTargetChunks(makeSyntheticTargets(64), wfpMaxAppsPerFilter)
	existing65 := makeExistingEntries(400, chunks65)

	cases := []struct {
		name       string
		provider   windows.GUID
		existing   []wfpFilterEntry
		chunks     [][]appTarget
		wantAdd    int
		wantDel    int
		wantReused int
	}{
		{name: "ashgate/match", provider: AshgateProviderGUID, existing: existingGrouped3, chunks: grouped3, wantAdd: 0, wantDel: 0, wantReused: 4},
		{name: "ashgate/narrow-drop-chunk", provider: AshgateProviderGUID, existing: existing65, chunks: chunks64, wantAdd: 0, wantDel: 4, wantReused: 4},
		{name: "ashgate/change", provider: AshgateProviderGUID, existing: existingGrouped2, chunks: groupedShifted, wantAdd: 4, wantDel: 4, wantReused: 0},
		{name: "ashgate/empty", provider: AshgateProviderGUID, existing: existingGrouped3, chunks: nil, wantAdd: 0, wantDel: 4, wantReused: 0},
		{name: "ashgate/migrate-single", provider: AshgateProviderGUID, existing: existingSingle3, chunks: grouped3, wantAdd: 4, wantDel: 12, wantReused: 0},

		{name: "transfer/match", provider: transferProvider, existing: existingGrouped3, chunks: grouped3, wantAdd: 0, wantDel: 0, wantReused: 4},
		{name: "transfer/narrow-drop-chunk", provider: transferProvider, existing: existing65, chunks: chunks64, wantAdd: 0, wantDel: 0, wantReused: 4},
		{name: "transfer/narrow-subset", provider: transferProvider, existing: existingGrouped3, chunks: grouped2, wantAdd: 4, wantDel: 0, wantReused: 0},
		{name: "transfer/change", provider: transferProvider, existing: existingGrouped2, chunks: groupedShifted, wantAdd: 4, wantDel: 0, wantReused: 0},
		{name: "transfer/empty", provider: transferProvider, existing: existingGrouped3, chunks: nil, wantAdd: 0, wantDel: 0, wantReused: 0},
		{name: "transfer/migrate-single", provider: transferProvider, existing: existingSingle3, chunks: grouped3, wantAdd: 4, wantDel: 0, wantReused: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toAdd, toDelete, reused := planProviderWFPSync(tc.provider, tc.existing, tc.chunks)
			if len(toAdd) != tc.wantAdd || len(toDelete) != tc.wantDel || reused != tc.wantReused {
				t.Fatalf("add=%d del=%d reused=%d, want %d/%d/%d", len(toAdd), len(toDelete), reused, tc.wantAdd, tc.wantDel, tc.wantReused)
			}
		})
	}
}

func TestAddDesiredFiltersFallbackAndErrors(t *testing.T) {
	chunks := prepareAppTargetChunks(makeSyntheticTargets(3), wfpMaxAppsPerFilter)
	toAdd, _, _ := planWFPSync(nil, chunks) // 4 filters, 3 targets each

	// 1. Normal grouped add: 4 grouped calls.
	var calls []int
	added, fb, err := addDesiredFilters(toAdd, func(_ windows.GUID, g []appTarget) error {
		calls = append(calls, len(g))
		return nil
	})
	if err != nil || fb || added != 4 || !slices.Equal(calls, []int{3, 3, 3, 3}) {
		t.Fatalf("grouped add: added=%d fb=%v err=%v calls=%v", added, fb, err, calls)
	}

	// 2. FWP_E_DUPLICATE_CONDITION triggers sticky fallback to per-app filters.
	calls = nil
	added, fb, err = addDesiredFilters(toAdd, func(_ windows.GUID, g []appTarget) error {
		calls = append(calls, len(g))
		if len(g) > 1 {
			return wfpErr("FwpmFilterAdd0", uintptr(fwpEDuplicateCondition))
		}
		return nil
	})
	if err != nil || !fb || added != 12 {
		t.Fatalf("dup fallback: added=%d fb=%v err=%v", added, fb, err)
	}
	// First call attempted group (3), then immediately switched to 12 single-app calls without retrying group.
	wantCalls := []int{3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	if !slices.Equal(calls, wantCalls) {
		t.Fatalf("dup fallback calls = %v, want %v", calls, wantCalls)
	}

	// 3. Non-duplicate error aborts immediately without falling back.
	boom := syscall.Errno(5)
	calls = nil
	added, fb, err = addDesiredFilters(toAdd, func(_ windows.GUID, g []appTarget) error {
		calls = append(calls, len(g))
		return boom
	})
	if !errors.Is(err, boom) || fb || added != 0 || !slices.Equal(calls, []int{3}) {
		t.Fatalf("non-dup error: added=%d fb=%v err=%v calls=%v", added, fb, err, calls)
	}

	// 4. Error inside per-app fallback propagates with usedFallback=true.
	calls = nil
	added, fb, err = addDesiredFilters(toAdd, func(_ windows.GUID, g []appTarget) error {
		calls = append(calls, len(g))
		if len(g) > 1 {
			return fwpEDuplicateCondition
		}
		if len(calls) == 3 {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) || !fb || added != 1 {
		t.Fatalf("error in fallback: added=%d fb=%v err=%v", added, fb, err)
	}
}

func TestExpandWFPFilterInfoAndMatchesAppPath(t *testing.T) {
	if got := decodeAppIDUTF16(nil); got != "" {
		t.Fatalf("decodeAppIDUTF16(nil) = %q", got)
	}
	if got := encodeProviderPaths(makeSyntheticTargets(1)); got != nil {
		t.Fatalf("encodeProviderPaths(1) = %q, want nil", got)
	}
	if got := decodeProviderPaths([]byte("wrong-header\nC:\\a.exe")); got != nil {
		t.Fatalf("decodeProviderPaths(bad header) = %v, want nil", got)
	}
	if got := decodeProviderPaths([]byte(wfpProviderPathsHeader)); got != nil {
		t.Fatalf("decodeProviderPaths(empty) = %v, want nil", got)
	}

	// 0 appIDs: stray filter remains visible with HardBlock=false.
	stray := expandWFPFilterInfo(wfpFilterEntry{id: 1, layerKey: fwpmLayerALEAuthConnectV4, description: "stray"})
	if len(stray) != 1 || stray[0].HardBlock || stray[0].Program != "stray" {
		t.Fatalf("0-app expand = %+v", stray)
	}

	// Multi-app expansion with providerData and fallback when providerData is missing/mismatched.
	targets := prepareAppTargetChunks(makeSyntheticTargets(2), 0)[0]
	prov := encodeProviderPaths(targets)
	paths := decodeProviderPaths(prov)
	entry := wfpFilterEntry{
		id:              9,
		layerKey:        fwpmLayerALEAuthRecvAcceptV6,
		flags:           fwpmFilterFlagPersistent | fwpmFilterFlagClearActionRight,
		subLayerKey:     AshgateSubLayerGUID,
		action:          fwpActionBlock,
		weightType:      fwpUint64,
		weightVal:       wfpMaxFilterWeight,
		appIDs:          [][]byte{targets[1].appID, targets[0].appID}, // reversed to verify sort
		programs:        paths,
		hasLoopback:     true,
		validConditions: true,
	}
	expanded := expandWFPFilterInfo(entry)
	if len(expanded) != 2 || !expanded[0].HardBlock || !expanded[0].LoopbackExcluded ||
		expanded[0].Program != targets[0].path || expanded[1].Program != targets[1].path {
		t.Fatalf("multi expand with providerData = %+v", expanded)
	}

	entry.programs = []string{"only-one"}
	expandedNoProv := expandWFPFilterInfo(entry)
	if len(expandedNoProv) != 2 || !strings.Contains(expandedNoProv[0].Program, `\device\`) {
		t.Fatalf("multi expand fallback = %+v", expandedNoProv)
	}

	// Real AppID matching using real executable files on disk (stateless FwpmGetAppIdFromFileName0).
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	exeID, err := appIDFromPath(exe)
	if err != nil {
		t.Fatalf("appIDFromPath(%q): %v", exe, err)
	}
	otherExe := filepath.Join(t.TempDir(), "other-client.exe")
	src, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(otherExe)
	if err != nil {
		src.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(dst, src)
	src.Close()
	dst.Close()
	if copyErr != nil {
		t.Fatal(copyErr)
	}

	// Program description intentionally differs so MatchesAppPath must match via real AppID bytes.
	realInfo := WFPFilterInfo{
		Program: "Ashgate kill switch (24)",
		appID:   exeID,
	}
	if !MatchesAppPath(realInfo, exe) {
		t.Fatalf("MatchesAppPath failed for real exe %q", exe)
	}
	if !MatchesAppPath(realInfo, filepath.ToSlash(strings.ToUpper(exe))) {
		t.Fatalf("MatchesAppPath failed for uppercase/slash variant of %q", exe)
	}
	if MatchesAppPath(realInfo, otherExe) {
		t.Fatalf("MatchesAppPath falsely matched different exe %q", otherExe)
	}
	if MatchesAppPath(realInfo, "") {
		t.Fatal("MatchesAppPath matched empty path")
	}

	// Non-existent exe falls back to QueryDosDeviceW on both sides.
	missingExe := filepath.Join(t.TempDir(), "missing.exe")
	missingID, err := appIDFromPath(missingExe)
	if err != nil {
		t.Fatalf("appIDFromPath(missing): %v", err)
	}
	missingInfo := WFPFilterInfo{Program: decodeAppIDUTF16(missingID), appID: missingID}
	if !MatchesAppPath(missingInfo, missingExe) || MatchesAppPath(missingInfo, exe) {
		t.Fatalf("MatchesAppPath missing exe mismatch")
	}

	// Empty appID falls back to normalized Program path.
	descOnly := WFPFilterInfo{Program: `C:\Apps\Fallback.exe`}
	if !MatchesAppPath(descOnly, `c:/apps/fallback.exe`) || MatchesAppPath(descOnly, `C:\Apps\Other.exe`) {
		t.Fatalf("MatchesAppPath description fallback failed")
	}
}
