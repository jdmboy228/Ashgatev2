//go:build windows

package killswitch

import "testing"

func BenchmarkPlanWFPSync(b *testing.B) {
	// Adding one app changes only the final, partially filled chunk.
	before := prepareAppTargetChunks(makeSyntheticTargets(65), wfpMaxAppsPerFilter)
	after := prepareAppTargetChunks(makeSyntheticTargets(66), wfpMaxAppsPerFilter)
	existing := makeExistingEntries(100, before)
	layers := len(wfpBlockLayers)
	b.ReportAllocs()
	for b.Loop() {
		add, del, reused := planWFPSync(existing, after)
		if len(add) != layers || len(del) != layers || reused != layers {
			b.Fatalf("add=%d delete=%d reused=%d", len(add), len(del), reused)
		}
	}
}

func BenchmarkPlanGuardSyncStandby(b *testing.B) {
	chunks := prepareAppTargetChunks(makeSyntheticTargets(65), wfpMaxAppsPerFilter)
	existing := makeStandbyEntries(100, chunks)
	b.ReportAllocs()
	for b.Loop() {
		plan := planGuardSync(existing, chunks, true, false)
		if plan.path != "standby_noop" || plan.reused != len(existing) || plan.err != nil {
			b.Fatalf("path=%s reused=%d err=%v", plan.path, plan.reused, plan.err)
		}
	}
}
