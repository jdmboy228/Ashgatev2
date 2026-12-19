package killswitch

import (
	"runtime"
	"slices"
	"strings"
	"testing"

	"ashgate/internal/golden"
)

type wfpGoldenRule struct {
	Layer   string
	Targets []string
	Field   string   `json:",omitempty"`
	Match   *uint32  `json:",omitempty"`
	Port    uint16   `json:",omitempty"`
	Range   []string `json:",omitempty"`
}

type wfpGoldenPlan struct {
	Add         []wfpGoldenRule
	Delete      []uint64
	Reused      int
	GuardPath   string `json:",omitempty"`
	PermitsSeen int    `json:",omitempty"`
}

func TestWFPGoldenPlans(t *testing.T) {
	a := appTarget{path: `C:\Apps\app.exe`, appID: encodeAppIDUTF16(`\device\harddiskvolume1\apps\app.exe`)}
	b := appTarget{path: `C:\Apps\worker.exe`, appID: encodeAppIDUTF16(`\device\harddiskvolume1\apps\worker.exe`)}
	apps := prepareAppTargetChunks([]appTarget{b, a, b}, 0)
	global := prepareAppTargetChunks([]appTarget{a, {path: GlobalTarget}, b}, 0)
	// Only scope iteration comes from a map. Preserve layer, group and operation order.
	slices.SortFunc(global, func(a, b []appTarget) int { return strings.Compare(a[0].path, b[0].path) })
	plan := func(add []wfpDesiredFilter, del []uint64, reused int) wfpGoldenPlan {
		p := wfpGoldenPlan{Delete: del, Reused: reused}
		for _, d := range add {
			r := wfpGoldenRule{Layer: layerName(d.layer)}
			for _, target := range d.targets {
				r.Targets = append(r.Targets, target.path)
			}
			if scope, ok := globalScopes[strings.TrimPrefix(r.Targets[0], GlobalTarget)]; ok {
				bounds := new(addressRange)
				cond := scope.condition(bounds)
				if !scope.matches(&cond) {
					t.Fatalf("invalid scope %v", r)
				}
				r.Field = cond.fieldKey.String()
				r.Match = &cond.matchType
				if scope.port != 0 {
					r.Port = uint16(cond.conditionValue.value)
				} else {
					r.Range = []string{scope.lo.String(), scope.hi.String()}
				}
				runtime.KeepAlive(bounds)
			}
			p.Add = append(p.Add, r)
		}
		return p
	}
	standby := makeStandbyEntries(10, apps)
	permits := makeDynamicPermitEntries(20, apps)
	live := slices.Concat(standby, permits)
	owned := map[uint64]struct{}{}
	for _, f := range permits {
		owned[f.id] = struct{}{}
	}
	foreign := makeDynamicPermitEntries(90, apps)[0]
	if !isExactArmedState(live, owned, apps) {
		t.Fatal("invalid armed fixture")
	}
	transfer := makeExistingEntriesWith(40, apps, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpMaxFilterWeight, transferProvider)
	plans := map[string]wfpGoldenPlan{
		"apps":                   plan(planWFPSync(nil, apps)),
		"apps_to_global_standby": plan(planStandbyWFPSync(live, global)),
		"refresh_permits":        plan(planDynamicPermitSync(live, owned, apps)),
		"transfer_additive":      plan(planProviderWFPSync(transferProvider, transfer, prepareAppTargetChunks([]appTarget{a}, 0))),
	}
	// Build the synthetic enumeration from the actual desired layers. The
	// general app fixture alone would add receive layers to global rules.
	var installed []wfpFilterEntry
	_, desired := buildDesiredFilters(global)
	for i, d := range desired {
		for _, e := range makeStandbyEntries(0, [][]appTarget{d.targets}) {
			if e.layerKey == d.layer {
				e.id = uint64(100 + i)
				e.description = d.targets[0].path
				installed = append(installed, e)
			}
		}
	}
	if len(installed) != 13 {
		t.Fatalf("global filter count %d", len(installed))
	}
	// Stop first promotes global standby blocks before capture ends.
	stopped := slices.Clone(installed)
	for i := range stopped {
		stopped[i].weightVal = wfpMaxFilterWeight
		stopped[i].effectiveWeightVal = wfpMaxFilterWeight
	}
	stopped = append(stopped, foreign)
	plans["global_to_apps"] = plan(planWFPSync(stopped, apps))
	plans["global_only_release"] = plan(planWFPSync(stopped, nil))
	plans["replace_owned_permits"] = plan(planDynamicPermitSync(append(live, foreign), owned, prepareAppTargetChunks([]appTarget{a}, 0)))
	guard := func(name string, g guardSyncPlan) {
		if g.err != nil {
			t.Fatal(g.err)
		}
		p := plan(g.toAdd, g.toDelete, g.reused)
		p.GuardPath, p.PermitsSeen = g.path, g.permitsSeen
		plans[name] = p
	}
	guard("guard_standby", planGuardWFPSync(standby, apps, true))
	guard("guard_lingering_permits", planGuardWFPSync(live, apps, true))
	guard("guard_missing_targets", planGuardWFPSync(installed, nil, true))
	guard("guard_stale_snapshot", planGuardSync(standby, prepareAppTargetChunks([]appTarget{a}, 0), true, true))
	golden.Check(t, "wfp_plans", plans)

	// Exercise arbitration with real matching specs and exact uint64 weights.
	emergency := makeExistingEntriesWith(30, apps, fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight, fwpActionBlock, wfpMaxFilterWeight, AshgateProviderGUID)
	state := func(entries []wfpFilterEntry) WFPState {
		for i := range entries {
			entries[i].programs = decodeProviderPaths(encodeProviderPaths(apps[0]))
		}
		return evaluateWFPState(true, false, true, true, wfpMaxSubLayerWeight, entries)
	}
	golden.Check(t, "wfp_priority", map[string]WFPState{
		"live":  state(live),
		"guard": state(slices.Concat(emergency, permits)),
	})
}
