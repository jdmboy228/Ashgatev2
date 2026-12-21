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

func TestCanonicalAppIDSetBytes(t *testing.T) {
	const want = "\x00\x00\x00\x00" +
		"\x02\x00\x00\x00\x00\xff" +
		"\x02\x00\x00\x00\x00\xff" +
		"\x01\x00\x00\x00\xff"
	for _, ids := range [][][]byte{
		{nil, {0, 0xff}, {0, 0xff}, {0xff}},
		{{0xff}, {0, 0xff}, nil, {0, 0xff}},
	} {
		before := slices.Clone(ids)
		got := canonicalAppIDSet(ids)
		if !slices.EqualFunc(ids, before, bytes.Equal) {
			t.Fatal("canonicalAppIDSet reordered input")
		}
		ids[1][0] = 1
		if got != want {
			t.Fatalf("canonicalAppIDSet = %x, want %x", got, want)
		}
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

func makeExistingEntriesWith(startID uint64, chunks [][]appTarget, flags, action uint32, weight uint64, provider windows.GUID) []wfpFilterEntry {
	entries := makeExistingEntries(startID, chunks)
	for i := range entries {
		entries[i].providerKey = provider
		entries[i].flags = flags
		entries[i].action = action
		entries[i].weightVal = weight
		entries[i].effectiveWeightType = fwpUint64
		entries[i].effectiveWeightVal = weight
	}
	return entries
}

func makeStandbyEntries(startID uint64, chunks [][]appTarget) []wfpFilterEntry {
	return makeExistingEntriesWith(startID, chunks, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpStandbyFilterWeight, AshgateProviderGUID)
}

func makeDynamicPermitEntries(startID uint64, chunks [][]appTarget) []wfpFilterEntry {
	return makeExistingEntriesWith(startID, chunks, fwpmFilterFlagNone, fwpActionPermit, wfpPermitFilterWeight, AshgateProviderGUID)
}

func TestParseWFPFilterPrearmSpecsAndEffectiveWeight(t *testing.T) {
	id1 := encodeAppIDUTF16(`\device\harddiskvolume3\apps\one.exe`)
	b1 := fwpByteBlob{size: uint32(len(id1)), data: &id1[0]}
	conds := []fwpmFilterCondition0{
		{
			fieldKey:       fwpmConditionALEAppID,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpByteBlobType, value: uintptr(unsafe.Pointer(&b1))},
		},
		{
			fieldKey:       fwpmConditionFlags,
			matchType:      fwpMatchFlagsNoneSet,
			conditionValue: fwpValue0{typ: fwpUint32, value: uintptr(fwpConditionFlagIsLoopback)},
		},
	}

	parse := func(flags, action uint32, weight, effWeight uint64, withEff bool) wfpFilterEntry {
		f := fwpmFilter0{
			filterID:            99,
			layerKey:            fwpmLayerALEAuthConnectV4,
			subLayerKey:         AshgateSubLayerGUID,
			flags:               flags,
			action:              fwpmAction0{typ: action},
			weight:              fwpValue0{typ: fwpUint64, value: uintptr(unsafe.Pointer(&weight))},
			numFilterConditions: uint32(len(conds)),
			filterCondition:     &conds[0],
		}
		if withEff {
			f.effectiveWeight = fwpValue0{typ: fwpUint64, value: uintptr(unsafe.Pointer(&effWeight))}
		}
		e := parseWFPFilter(&f)
		runtime.KeepAlive(&b1)
		runtime.KeepAlive(id1)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(&weight)
		runtime.KeepAlive(&effWeight)
		runtime.KeepAlive(&f)
		return e
	}

	persistFlags := uint32(fwpmFilterFlagPersistent | fwpmFilterFlagClearActionRight)

	standby := parse(persistFlags, fwpActionBlock, wfpStandbyFilterWeight, wfpStandbyFilterWeight, true)
	if !standby.matchesStandbySpec() || !standby.matchesHardBlockSpec() || standby.matchesSpec() || standby.matchesDynamicPermitSpec() || standby.isDynamic() {
		t.Fatalf("valid standby filter rejected or misclassified: %+v", standby)
	}

	permit := parse(fwpmFilterFlagNone, fwpActionPermit, wfpPermitFilterWeight, wfpPermitFilterWeight, true)
	if !permit.matchesDynamicPermitSpec() || !permit.isDynamic() || permit.matchesHardBlockSpec() {
		t.Fatalf("valid dynamic soft permit rejected or misclassified: %+v", permit)
	}

	// Strictness checks: disabled, boottime, CLEAR_ACTION_RIGHT on permit,
	// persistent on permit, and effectiveWeight mismatches must all be rejected.
	if e := parse(persistFlags|fwpmFilterFlagDisabled, fwpActionBlock, wfpStandbyFilterWeight, wfpStandbyFilterWeight, true); e.matchesStandbySpec() {
		t.Fatal("disabled standby filter must not match")
	}
	if e := parse(persistFlags|fwpmFilterFlagDisabled, fwpActionBlock, wfpMaxFilterWeight, wfpMaxFilterWeight, true); e.matchesSpec() {
		t.Fatal("disabled emergency filter must not match")
	}
	if e := parse(persistFlags|fwpmFilterFlagBoottime, fwpActionBlock, wfpStandbyFilterWeight, wfpStandbyFilterWeight, true); e.matchesStandbySpec() || e.isDynamic() {
		t.Fatal("boottime block filter must not match standby or dynamic")
	}
	if e := parse(fwpmFilterFlagDisabled, fwpActionPermit, wfpPermitFilterWeight, wfpPermitFilterWeight, true); e.matchesDynamicPermitSpec() {
		t.Fatal("disabled dynamic permit must not match")
	}
	if e := parse(fwpmFilterFlagBoottime, fwpActionPermit, wfpPermitFilterWeight, wfpPermitFilterWeight, true); e.matchesDynamicPermitSpec() || e.isDynamic() {
		t.Fatal("boottime permit must not match dynamic permit")
	}
	if e := parse(fwpmFilterFlagClearActionRight, fwpActionPermit, wfpPermitFilterWeight, wfpPermitFilterWeight, true); e.matchesDynamicPermitSpec() {
		t.Fatal("permit with CLEAR_ACTION_RIGHT must not match dynamic soft permit")
	}
	if e := parse(fwpmFilterFlagPersistent, fwpActionPermit, wfpPermitFilterWeight, wfpPermitFilterWeight, true); e.matchesDynamicPermitSpec() {
		t.Fatal("persistent permit must not match dynamic soft permit")
	}
	if e := parse(persistFlags, fwpActionBlock, wfpStandbyFilterWeight, wfpStandbyFilterWeight-1, true); e.matchesStandbySpec() {
		t.Fatal("mismatched effectiveWeight must be rejected for standby")
	}
	if e := parse(fwpmFilterFlagNone, fwpActionPermit, wfpPermitFilterWeight, wfpMaxFilterWeight, true); e.matchesDynamicPermitSpec() {
		t.Fatal("mismatched effectiveWeight must be rejected for dynamic permit")
	}
	if e := parse(fwpmFilterFlagNone, fwpActionPermit, wfpStandbyFilterWeight, wfpStandbyFilterWeight, true); e.matchesDynamicPermitSpec() {
		t.Fatal("wrong weight dynamic permit must be rejected")
	}
}

func TestPlanStandbyWFPSync(t *testing.T) {
	chunks := prepareAppTargetChunks(makeSyntheticTargets(4), wfpMaxAppsPerFilter)

	// Fresh install adds 4 standby filters.
	toAdd, toDel, reused := planStandbyWFPSync(nil, chunks)
	if len(toAdd) != 4 || len(toDel) != 0 || reused != 0 {
		t.Fatalf("fresh standby: add=%d del=%d reused=%d, want 4/0/0", len(toAdd), len(toDel), reused)
	}

	// Valid standby + dynamic permits: reuses standby, never deletes dynamic permits.
	standby := makeStandbyEntries(100, chunks)
	slices.Reverse(standby[0].appIDs)
	permits := makeDynamicPermitEntries(200, chunks)
	toAdd, toDel, reused = planStandbyWFPSync(append(slices.Clone(standby), permits...), chunks)
	if len(toAdd) != 0 || len(toDel) != 0 || reused != 4 {
		t.Fatalf("standby steady-state: add=%d del=%d reused=%d, want 0/0/4", len(toAdd), len(toDel), reused)
	}

	// Emergency blocks are replaced by standby blocks in one plan; dynamic permits untouched.
	emergency := makeExistingEntriesWith(300, chunks, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpMaxFilterWeight, AshgateProviderGUID)
	toAdd, toDel, reused = planStandbyWFPSync(append(slices.Clone(emergency), permits...), chunks)
	if len(toAdd) != 4 || len(toDel) != 4 || reused != 0 {
		t.Fatalf("emergency->standby: add=%d del=%d reused=%d, want 4/4/0", len(toAdd), len(toDel), reused)
	}
	for _, id := range toDel {
		if id >= 200 && id < 300 {
			t.Fatalf("planStandbyWFPSync scheduled deletion of dynamic filter %d", id)
		}
	}

	// Disabled / wrong-weight / duplicate standby filters are scheduled for deletion.
	badStandby := makeStandbyEntries(400, chunks)
	badStandby[0].flags |= fwpmFilterFlagDisabled
	badStandby[1].weightVal = wfpStandbyFilterWeight - 1
	badStandby[2].effectiveWeightVal = wfpMaxFilterWeight
	dup := makeStandbyEntries(500, chunks)
	toAdd, toDel, reused = planStandbyWFPSync(append(badStandby, dup...), chunks)
	if len(toAdd) != 0 || len(toDel) != 4 || reused != 4 {
		t.Fatalf("bad+dup standby: add=%d del=%d reused=%d, want 0/4/4", len(toAdd), len(toDel), reused)
	}
	for _, wantDel := range []uint64{400, 401, 402} {
		if !slices.Contains(toDel, wantDel) {
			t.Fatalf("expected invalid standby filter %d to be deleted, got %v", wantDel, toDel)
		}
	}
}

func TestPlanDynamicPermitSyncAndIsExactArmedState(t *testing.T) {
	chunks := prepareAppTargetChunks(makeSyntheticTargets(3), wfpMaxAppsPerFilter)
	standby := makeStandbyEntries(10, chunks)
	ownedPermits := makeDynamicPermitEntries(100, chunks)
	foreignPermits := makeDynamicPermitEntries(200, chunks)

	owned := map[uint64]struct{}{100: {}, 101: {}, 102: {}, 103: {}}

	// Only owned valid permits are reused; foreign dynamic and persistent filters are untouched.
	existing := append(slices.Clone(standby), ownedPermits...)
	existing = append(existing, foreignPermits...)
	toAdd, stale, reused := planDynamicPermitSync(existing, owned, chunks)
	if len(toAdd) != 0 || len(stale) != 0 || reused != 4 {
		t.Fatalf("owned permit reuse: add=%d stale=%v reused=%d, want 0/[]/4", len(toAdd), stale, reused)
	}
	// isExactArmedState must reject foreign dynamic permits.
	if isExactArmedState(existing, owned, chunks) {
		t.Fatal("isExactArmedState accepted foreign dynamic permits")
	}

	// Clean standby + owned permits is exact steady state.
	clean := append(slices.Clone(standby), ownedPermits...)
	if !isExactArmedState(clean, owned, chunks) {
		t.Fatal("isExactArmedState rejected clean armed state")
	}

	// Missing one standby layer or having an extra emergency filter invalidates exact state.
	if isExactArmedState(clean[1:], owned, chunks) {
		t.Fatal("isExactArmedState accepted missing standby layer")
	}
	if !isExactArmedState(nil, nil, nil) || isExactArmedState(standby[:1], nil, nil) {
		t.Fatal("isExactArmedState empty chunks invariant broken")
	}

	// Stale/malformed owned dynamic permit is marked staleOwnedIDs; foreign is never marked stale.
	badOwned := makeDynamicPermitEntries(300, chunks)
	badOwned[0].flags |= fwpmFilterFlagDisabled
	badOwned[1].weightVal = wfpMaxFilterWeight
	owned2 := map[uint64]struct{}{300: {}, 301: {}, 302: {}, 303: {}}
	toAdd, stale, reused = planDynamicPermitSync(append(badOwned, foreignPermits...), owned2, chunks)
	if len(toAdd) != 2 || len(stale) != 2 || reused != 2 {
		t.Fatalf("bad owned permits: add=%d stale=%v reused=%d, want 2/2/2", len(toAdd), stale, reused)
	}
	if !slices.Contains(stale, 300) || !slices.Contains(stale, 301) {
		t.Fatalf("staleOwnedIDs = %v, want 300 and 301", stale)
	}
}

func TestPlanGuardWFPSync(t *testing.T) {
	targets := makeSyntheticTargets(3)
	chunks := prepareAppTargetChunks(targets, wfpMaxAppsPerFilter)
	otherChunks := prepareAppTargetChunks(makeSyntheticTargets(4), wfpMaxAppsPerFilter)

	standby := makeStandbyEntries(100, chunks)
	emergency := makeExistingEntriesWith(200, chunks, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpMaxFilterWeight, AshgateProviderGUID)
	dynPermit := makeDynamicPermitEntries(300, chunks)

	// 1. Verified standby no-op: metaOK, full 4-layer standby, zero permits.
	p := planGuardWFPSync(standby, chunks, true)
	if p.err != nil || p.path != "standby_noop" || len(p.toAdd) != 0 || len(p.toDelete) != 0 || p.reused != 4 || p.permitsSeen != 0 {
		t.Fatalf("standby_noop failed: %+v", p)
	}

	// 2. Verified emergency no-op: metaOK, full 4-layer max-weight, zero permits.
	p = planGuardWFPSync(emergency, chunks, true)
	if p.err != nil || p.path != "emergency_noop" || len(p.toAdd) != 0 || len(p.toDelete) != 0 || p.reused != 4 || p.permitsSeen != 0 {
		t.Fatalf("emergency_noop failed: %+v", p)
	}

	// 3. Lingering dynamic permit alongside standby -> emergency_commit (4 max-weight added, 4 standby deleted, dynamic permit NOT deleted).
	p = planGuardWFPSync(append(slices.Clone(standby), dynPermit[0]), chunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 4 || p.permitsSeen != 1 {
		t.Fatalf("lingering dynamic permit: %+v", p)
	}
	if slices.Contains(p.toDelete, dynPermit[0].id) {
		t.Fatalf("guard planned deletion of dynamic filter %d", dynPermit[0].id)
	}

	// 4. Persistent permit alongside standby -> emergency_commit, deletes both persistent permit and standby.
	persistPermit := makeStandbyEntries(400, chunks)[:1]
	persistPermit[0].action = fwpActionPermit
	persistPermit[0].weightVal = wfpPermitFilterWeight
	persistPermit[0].effectiveWeightVal = wfpPermitFilterWeight
	p = planGuardWFPSync(append(slices.Clone(standby), persistPermit...), chunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 5 || p.permitsSeen != 1 {
		t.Fatalf("persistent permit: %+v", p)
	}

	// 5. Unbeatable dynamic filter (effectiveWeight >= max) returns error fail-closed.
	unbeatable := dynPermit[0]
	unbeatable.weightVal = wfpMaxFilterWeight
	unbeatable.effectiveWeightVal = wfpMaxFilterWeight
	p = planGuardWFPSync(append(slices.Clone(standby), unbeatable), chunks, true)
	if p.err == nil || p.path != "emergency_commit" || p.permitsSeen != 1 {
		t.Fatalf("unbeatable dynamic filter: %+v", p)
	}

	// 6. Missing layer (only 3 of 4 layers) -> emergency_commit.
	p = planGuardWFPSync(standby[:3], chunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 3 {
		t.Fatalf("missing layer: %+v", p)
	}

	// 7. New/changed targets -> emergency_commit.
	p = planGuardWFPSync(standby, otherChunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 4 {
		t.Fatalf("new targets: %+v", p)
	}

	// 8. Disabled standby filter -> emergency_commit.
	disabledStandby := slices.Clone(standby)
	disabledStandby[0].flags |= fwpmFilterFlagDisabled
	p = planGuardWFPSync(disabledStandby, chunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 4 {
		t.Fatalf("disabled standby: %+v", p)
	}

	// 9. Wrong weight standby filter -> emergency_commit.
	wrongWeightStandby := slices.Clone(standby)
	wrongWeightStandby[1].weightVal = wfpStandbyFilterWeight - 1
	wrongWeightStandby[1].effectiveWeightVal = wfpStandbyFilterWeight - 1
	p = planGuardWFPSync(wrongWeightStandby, chunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 4 {
		t.Fatalf("wrong weight standby: %+v", p)
	}

	// 10. Extraneous persistent filter alongside valid standby -> emergency_commit.
	extra := makeStandbyEntries(500, otherChunks)[:1]
	p = planGuardWFPSync(append(slices.Clone(standby), extra...), chunks, true)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 5 {
		t.Fatalf("extra persistent filter: %+v", p)
	}

	// 11. Missing metadata (metaOK=false) never takes no-op when targets exist.
	p = planGuardWFPSync(standby, chunks, false)
	if p.err != nil || p.path != "emergency_commit" || len(p.toAdd) != 4 || len(p.toDelete) != 4 {
		t.Fatalf("metaOK=false standby: %+v", p)
	}
	p = planGuardWFPSync(emergency, chunks, false)
	if p.err != nil || p.path != "emergency_commit" || p.reused != 4 {
		t.Fatalf("metaOK=false emergency: %+v", p)
	}
}

func TestPlanGuardWFPSyncEmptyTargetsPreservesExistingBlocks(t *testing.T) {
	targets := makeSyntheticTargets(3)
	chunks := prepareAppTargetChunks(targets, wfpMaxAppsPerFilter)
	standby := makeStandbyEntries(100, chunks)

	t.Run("StandbyWithoutPermitsPreserved", func(t *testing.T) {
		p := planGuardWFPSync(standby, nil, true)
		if p.err != nil {
			t.Fatalf("planGuardWFPSync unexpected error: %v", p.err)
		}
		if len(p.toDelete) != 0 {
			t.Fatalf("plan.toDelete = %v, want 0 deletions when targets are empty and valid standby blocks exist", p.toDelete)
		}
		if p.reused <= 0 {
			t.Fatalf("plan.reused = %d, want > 0", p.reused)
		}
	})

	t.Run("StandbyWithLingeringPermitPromotedToMax", func(t *testing.T) {
		permits := makeDynamicPermitEntries(200, chunks)
		existing := append(slices.Clone(standby), permits[0])

		p := planGuardWFPSync(existing, nil, true)
		if p.err != nil {
			t.Fatalf("planGuardWFPSync unexpected error: %v", p.err)
		}
		if len(p.toAdd) != len(standby) {
			t.Fatalf("len(plan.toAdd) = %d, want %d (max-weight filters covering all 4 layers)", len(p.toAdd), len(standby))
		}

		wantKeys := make(map[wfpFilterKey]bool, len(standby))
		for _, s := range standby {
			wantKeys[wfpFilterKey{layer: s.layerKey, appIDs: canonicalAppIDSet(s.appIDs)}] = true
		}
		gotKeys := make(map[wfpFilterKey]bool, len(p.toAdd))
		for _, d := range p.toAdd {
			k := wfpFilterKey{layer: d.layer, appIDs: canonicalTargetsKey(d.targets)}
			if !wantKeys[k] {
				t.Fatalf("plan.toAdd contains unexpected filter key %+v (d.key=%+v)", k, d.key)
			}
			if d.key != k {
				t.Fatalf("plan.toAdd filter key mismatch: d.key=%+v, targets key=%+v", d.key, k)
			}
			if gotKeys[k] {
				t.Fatalf("plan.toAdd contains duplicate filter key %+v", k)
			}
			gotKeys[k] = true
		}
		if len(gotKeys) != len(wantKeys) {
			t.Fatalf("plan.toAdd covered %d (layer, appIDs) keys, want %d", len(gotKeys), len(wantKeys))
		}

		standbyIDs := make(map[uint64]bool, len(standby))
		for _, s := range standby {
			standbyIDs[s.id] = true
		}
		if len(p.toDelete) != len(standby) {
			t.Fatalf("plan.toDelete = %v, want only the %d old standby filters", p.toDelete, len(standby))
		}
		deletedSeen := make(map[uint64]bool, len(p.toDelete))
		for _, id := range p.toDelete {
			if id == permits[0].id {
				t.Fatalf("plan.toDelete contains dynamic permit filter %d", id)
			}
			if !standbyIDs[id] || deletedSeen[id] {
				t.Fatalf("plan.toDelete contains unexpected or duplicate ID %d (all=%v)", id, p.toDelete)
			}
			deletedSeen[id] = true
		}
	})
}

func TestEvaluateWFPStateArbitration(t *testing.T) {
	prog := `C:\Apps\arb-app.exe`
	appID, err := appIDFromPathFallback(prog)
	if err != nil {
		t.Fatalf("appIDFromPathFallback(%q): %v", prog, err)
	}
	chunks := [][]appTarget{{{path: prog, appID: appID}}}

	standby := makeStandbyEntries(100, chunks)
	permits := makeDynamicPermitEntries(200, chunks)
	emergency := makeExistingEntriesWith(300, chunks, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpMaxFilterWeight, AshgateProviderGUID)
	transfer := makeExistingEntriesWith(400, chunks, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpMaxFilterWeight, transferProvider)

	// Invalid sublayer -> never effectively blocked.
	stBadSL := evaluateWFPState(true, false, true, true, 0, standby)
	if stBadSL.HasEffectiveBlocks() || stBadSL.EffectivelyBlocked(prog) {
		t.Fatalf("invalid sublayer weight must not report effective blocks: %+v", stBadSL)
	}
	stMissingSL := evaluateWFPState(true, false, false, false, 0, standby)
	if stMissingSL.HasEffectiveBlocks() || stMissingSL.EffectivelyBlocked(prog) {
		t.Fatalf("missing sublayer must not report effective blocks: %+v", stMissingSL)
	}

	// The relative order of filters within the sublayer is independent of
	// the sublayer priority assigned by BFE on the Windows runner.
	for _, weight := range []uint16{0xffeb, 0xfffe} {
		blocked := evaluateWFPState(true, false, true, true, weight, standby)
		armed := evaluateWFPState(true, false, true, true, weight, append(slices.Clone(standby), permits...))
		if !blocked.EffectivelyBlocked(prog) || !armed.ArmedFor(prog) || armed.HasEffectiveBlocks() {
			t.Fatalf("incorrect arbitration for assigned sublayer weight %#x", weight)
		}
	}
	nonPersistent := evaluateWFPState(true, false, true, false, 0xffeb, append(slices.Clone(standby), permits...))
	if nonPersistent.ArmedFor(prog) || nonPersistent.HasEffectiveBlocks() {
		t.Fatal("accepted a non-persistent sublayer")
	}

	// Standby alone -> effectively blocked on all 4 layers, not armed.
	stStandby := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, standby)
	if !stStandby.HasStandbyBlocks() || !stStandby.HasEffectiveBlocks() || !stStandby.EffectivelyBlocked(prog) || stStandby.ArmedFor(prog) || stStandby.HasDynamicPermits() || stStandby.HasEmergencyBlocks() {
		t.Fatalf("standby alone state mismatch: %+v", stStandby)
	}

	// Standby (max-2) + dynamic soft permit (max-1) -> armed, not effectively blocked.
	stArmed := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, append(slices.Clone(standby), permits...))
	if !stArmed.HasStandbyBlocks() || !stArmed.HasDynamicPermits() || stArmed.HasEffectiveBlocks() || stArmed.EffectivelyBlocked(prog) || !stArmed.ArmedFor(prog) {
		t.Fatalf("armed standby+permit state mismatch: %+v", stArmed)
	}

	// Partial permit (only 1 of 4 layers) -> not ArmedFor, and not EffectivelyBlocked across all 4 layers.
	stPartial := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, append(slices.Clone(standby), permits[0]))
	if stPartial.ArmedFor(prog) || stPartial.EffectivelyBlocked(prog) || !stPartial.HasEffectiveBlocks() {
		t.Fatalf("partial permit state mismatch: %+v", stPartial)
	}

	// Emergency (max) > dynamic soft permit (max-1) -> effectively blocked.
	stEmergency := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, append(slices.Clone(emergency), permits...))
	if !stEmergency.HasEmergencyBlocks() || !stEmergency.HasEffectiveBlocks() || !stEmergency.EffectivelyBlocked(prog) || stEmergency.ArmedFor(prog) {
		t.Fatalf("emergency+permit state mismatch: %+v", stEmergency)
	}

	// Transfer (max) > dynamic soft permit (max-1) > standby (max-2) -> effectively blocked.
	xferAndArmed := append(slices.Clone(standby), permits...)
	xferAndArmed = append(xferAndArmed, transfer...)
	stTransfer := evaluateWFPState(true, true, true, true, wfpMaxSubLayerWeight, xferAndArmed)
	if !stTransfer.HasTransferProvider || !stTransfer.HasEmergencyBlocks() || !stTransfer.HasEffectiveBlocks() || !stTransfer.EffectivelyBlocked(prog) || stTransfer.ArmedFor(prog) {
		t.Fatalf("transfer+permit+standby state mismatch: %+v", stTransfer)
	}

	// Disabled or wrong-sublayer permit must not override standby.
	disabledPermit := slices.Clone(permits)
	for i := range disabledPermit {
		disabledPermit[i].flags |= fwpmFilterFlagDisabled
	}
	stDisabledPermit := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, append(slices.Clone(standby), disabledPermit...))
	if !stDisabledPermit.EffectivelyBlocked(prog) || stDisabledPermit.ArmedFor(prog) {
		t.Fatalf("disabled permit must not override standby: %+v", stDisabledPermit)
	}
	wrongSLPermit := slices.Clone(permits)
	for i := range wrongSLPermit {
		wrongSLPermit[i].subLayerKey = AshgateProviderGUID
	}
	stWrongSL := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, append(slices.Clone(standby), wrongSLPermit...))
	if !stWrongSL.EffectivelyBlocked(prog) || stWrongSL.ArmedFor(prog) {
		t.Fatalf("wrong sublayer permit must not override standby: %+v", stWrongSL)
	}

	// Wildcard non-block filter with unknown weight pessimistically overrides hard blocks.
	wildcard := wfpFilterEntry{
		id:          999,
		layerKey:    fwpmLayerALEAuthConnectV4,
		subLayerKey: AshgateSubLayerGUID,
		action:      fwpActionPermit,
	}
	stWildcard := evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, append(slices.Clone(emergency), wildcard))
	if stWildcard.EffectivelyBlocked(prog) {
		t.Fatalf("wildcard override on CONNECT_V4 must clear EffectivelyBlocked: %+v", stWildcard)
	}
}

func TestOwnedSubLayer(t *testing.T) {
	sl := fwpmSubLayer0{subLayerKey: AshgateSubLayerGUID, providerKey: &AshgateProviderGUID, weight: 0xffeb}
	if !ownedSubLayer(&sl) {
		t.Fatal("rejected Ashgate sublayer")
	}
	sl.providerKey = &transferProvider
	if ownedSubLayer(&sl) {
		t.Fatal("accepted another provider")
	}
	sl.providerKey = nil
	if ownedSubLayer(&sl) || ownedSubLayer(nil) {
		t.Fatal("accepted missing owner or sublayer")
	}
	sl.providerKey = &AshgateProviderGUID
	sl.subLayerKey = transferProvider
	if ownedSubLayer(&sl) {
		t.Fatal("accepted unrelated sublayer")
	}
}
