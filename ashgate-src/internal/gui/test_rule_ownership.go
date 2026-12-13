package gui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ashgate/internal/atomicfile"
	"ashgate/internal/config"
	"ashgate/internal/logging"
)

type testRuleOwnership struct {
	Process     string        `json:"process"`
	HadOriginal bool          `json:"hadOriginal"`
	Originals   []config.Rule `json:"originals,omitempty"`
}

type testRollbackResponse struct {
	OK        bool     `json:"ok"`
	Error     string   `json:"error,omitempty"`
	Warning   string   `json:"warning,omitempty"`
	Forbidden []string `json:"forbidden,omitempty"`
	Removed   []string `json:"removed"`
	Restored  []string `json:"restored"`
	Remaining []string `json:"remaining"`
}

func canonicalRuleKey(process string) string {
	s := strings.TrimSpace(process)
	s = strings.Trim(s, `"`)
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	if !strings.ContainsAny(s, `/\`) {
		return s
	}
	s = strings.ReplaceAll(s, `/`, `\`)
	if strings.HasPrefix(s, `\\`) {
		rest := strings.TrimLeft(s, `\`)
		for strings.Contains(rest, `\\`) {
			rest = strings.ReplaceAll(rest, `\\`, `\`)
		}
		rest = strings.TrimRight(rest, `\`)
		return `\\` + rest
	}
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return strings.TrimRight(s, `\`)
}

func cloneRule(r config.Rule) config.Rule {
	if r.Enabled != nil {
		v := *r.Enabled
		r.Enabled = &v
	}
	if r.Children != nil {
		v := *r.Children
		r.Children = &v
	}
	if r.KillSwitch != nil {
		v := *r.KillSwitch
		r.KillSwitch = &v
	}
	r.Companions = slices.Clone(r.Companions)
	r.ExcludeCompanions = slices.Clone(r.ExcludeCompanions)
	return r
}

func cloneRules(in []config.Rule) []config.Rule {
	if in == nil {
		return nil
	}
	out := make([]config.Rule, len(in))
	for i, r := range in {
		out[i] = cloneRule(r)
	}
	return out
}

func cloneTestRuleOwnershipMap(in map[string]testRuleOwnership) map[string]testRuleOwnership {
	out := make(map[string]testRuleOwnership, len(in))
	for k, v := range in {
		v.Originals = cloneRules(v.Originals)
		out[k] = v
	}
	return out
}

func testRuleOwnershipEqual(a, b map[string]testRuleOwnership) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va.Process != vb.Process || va.HadOriginal != vb.HadOriginal {
			return false
		}
		if !rulesSliceEqual(va.Originals, vb.Originals, false) {
			return false
		}
	}
	return true
}

func (c *controller) testRuleOwnershipPath() string {
	if c == nil || c.path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.path), "test-rule-ownership.json")
}

func loadTestRuleOwnership(ctx context.Context, path string, cfg *config.Config) map[string]testRuleOwnership {
	out := map[string]testRuleOwnership{}
	if path == "" {
		return out
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logging.Warn(ctx, "config", logging.EventConfigLoadEnd,
				"failed to read test rule ownership; starting empty", "path", path, "err", err)
		}
		return out
	}
	var raw map[string]testRuleOwnership
	if err := json.Unmarshal(data, &raw); err != nil {
		logging.Warn(ctx, "config", logging.EventConfigLoadEnd,
			"invalid test rule ownership JSON; starting empty", "path", path, "err", err)
		return out
	}
	_, cfgByKey := groupRulesByCanonicalKey(rulesOf(cfg))
	for k, entry := range raw {
		ck := canonicalRuleKey(k)
		if ck == "" {
			ck = canonicalRuleKey(entry.Process)
		}
		if ck == "" {
			continue
		}
		cur, hasCur := cfgByKey[ck]
		if !entry.HadOriginal {
			if !hasCur || len(cur) == 0 {
				continue
			}
			if entry.Process == "" {
				entry.Process = cur[0].Process
			}
			entry.Originals = nil
			out[ck] = entry
			continue
		}
		if !originalsValidForConfig(entry.Originals, cfg) {
			continue
		}
		if !hasCur || len(cur) == 0 {
			continue
		}
		if rulesSliceEqual(cur, entry.Originals, true) {
			continue
		}
		if entry.Process == "" {
			entry.Process = entry.Originals[0].Process
		}
		entry.Originals = cloneRules(entry.Originals)
		out[ck] = entry
	}
	return out
}

func saveTestRuleOwnership(path string, owned map[string]testRuleOwnership) error {
	if path == "" {
		return nil
	}
	if len(owned) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := json.MarshalIndent(owned, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicfile.Write(path, data)
}

func rulesOf(cfg *config.Config) []config.Rule {
	if cfg == nil {
		return nil
	}
	return cfg.Rules
}

func groupRulesByCanonicalKey(rs []config.Rule) ([]string, map[string][]config.Rule) {
	order := make([]string, 0, len(rs))
	byKey := make(map[string][]config.Rule, len(rs))
	for _, r := range rs {
		k := canonicalRuleKey(r.Process)
		if _, seen := byKey[k]; !seen {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], r)
	}
	return order, byKey
}

func sameBoolPtr(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func sameRuleExact(a, b config.Rule, ignoreProcessCase bool) bool {
	if ignoreProcessCase {
		if canonicalRuleKey(a.Process) != canonicalRuleKey(b.Process) {
			return false
		}
	} else if a.Process != b.Process {
		return false
	}
	return a.IsEnabled() == b.IsEnabled() &&
		a.Action == b.Action &&
		a.Proxy == b.Proxy &&
		a.CoversChildren() == b.CoversChildren() &&
		sameBoolPtr(a.KillSwitch, b.KillSwitch) &&
		a.TCPOnly == b.TCPOnly &&
		a.Group == b.Group &&
		slices.Equal(a.Companions, b.Companions) &&
		slices.Equal(a.ExcludeCompanions, b.ExcludeCompanions)
}

func rulesSliceEqual(a, b []config.Rule, ignoreProcessCase bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameRuleExact(a[i], b[i], ignoreProcessCase) {
			return false
		}
	}
	return true
}

func originalsValidForConfig(originals []config.Rule, cfg *config.Config) bool {
	if len(originals) == 0 || cfg == nil {
		return false
	}
	groups := make(map[string]struct{}, len(cfg.Groups))
	for _, g := range cfg.Groups {
		groups[g.Name] = struct{}{}
	}
	for _, r := range originals {
		if r.Group != "" {
			if _, ok := groups[r.Group]; !ok {
				return false
			}
			continue
		}
		if r.Action == "proxy" {
			if _, ok := cfg.ProxyByName(r.Proxy); !ok {
				return false
			}
		}
	}
	return true
}

func updateTestRuleOwnership(prev map[string]testRuleOwnership, old, cp *config.Config, isTest bool) map[string]testRuleOwnership {
	next := cloneTestRuleOwnershipMap(prev)
	_, oldByKey := groupRulesByCanonicalKey(rulesOf(old))
	cpOrder, cpByKey := groupRulesByCanonicalKey(rulesOf(cp))

	if isTest {
		for _, k := range cpOrder {
			if k == "" {
				continue
			}
			cpRules := cpByKey[k]
			oldRules, hadOld := oldByKey[k]
			if !hadOld {
				if _, exists := next[k]; !exists {
					next[k] = testRuleOwnership{
						Process:     cpRules[0].Process,
						HadOriginal: false,
					}
				}
				continue
			}
			if !rulesSliceEqual(oldRules, cpRules, false) {
				if _, exists := next[k]; !exists {
					next[k] = testRuleOwnership{
						Process:     oldRules[0].Process,
						HadOriginal: true,
						Originals:   cloneRules(oldRules),
					}
				}
			}
		}
		for k, entry := range next {
			cpRules, hasCp := cpByKey[k]
			if !entry.HadOriginal {
				if !hasCp {
					delete(next, k)
				} else if len(cpRules) > 0 {
					entry.Process = cpRules[0].Process
					next[k] = entry
				}
				continue
			}
			if hasCp && rulesSliceEqual(cpRules, entry.Originals, true) {
				delete(next, k)
			}
		}
		return next
	}

	for k, entry := range next {
		curRules, hasCur := cpByKey[k]
		if !hasCur {
			delete(next, k)
			continue
		}
		oldRules, hasOld := oldByKey[k]
		if !hasOld || !rulesSliceEqual(oldRules, curRules, false) {
			delete(next, k)
			continue
		}
		if entry.HadOriginal && !originalsValidForConfig(entry.Originals, cp) {
			delete(next, k)
		}
	}
	return next
}

func remainingOwnedProcesses(owned map[string]testRuleOwnership) []string {
	out := make([]string, 0, len(owned))
	for _, entry := range owned {
		out = append(out, entry.Process)
	}
	slices.Sort(out)
	return out
}

func (c *controller) handleTestRulesRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Processes []string `json:"processes"`
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, errors.New("не удалось прочитать запрос"))
		return
	}

	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.Lock()
	curCfg := c.cfg
	owned := cloneTestRuleOwnershipMap(c.testRules)
	c.mu.Unlock()

	cfgKeys := make(map[string]bool)
	for _, rule := range rulesOf(curCfg) {
		cfgKeys[canonicalRuleKey(rule.Process)] = true
	}

	toRollback := make([]string, 0, len(owned))
	forbidden := []string{}
	if len(body.Processes) == 0 {
		for k := range owned {
			toRollback = append(toRollback, k)
		}
		slices.Sort(toRollback)
	} else {
		seen := make(map[string]bool, len(body.Processes))
		for _, p := range body.Processes {
			k := canonicalRuleKey(p)
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			if _, ok := owned[k]; ok {
				toRollback = append(toRollback, k)
			} else if cfgKeys[k] {
				forbidden = append(forbidden, p)
			}
		}
	}

	if len(forbidden) > 0 {
		writeJSON(w, http.StatusForbidden, testRollbackResponse{
			OK:        false,
			Error:     "forbidden: rule is not owned by test token",
			Forbidden: forbidden,
			Removed:   []string{},
			Restored:  []string{},
			Remaining: remainingOwnedProcesses(owned),
		})
		return
	}

	if len(toRollback) == 0 {
		writeJSON(w, http.StatusOK, testRollbackResponse{
			OK:        true,
			Removed:   []string{},
			Restored:  []string{},
			Remaining: remainingOwnedProcesses(owned),
		})
		return
	}

	rollbackSet := make(map[string]testRuleOwnership, len(toRollback))
	for _, k := range toRollback {
		rollbackSet[k] = owned[k]
	}

	next := cloneCfg(curCfg)
	newRules := make([]config.Rule, 0, len(next.Rules))
	restoredDone := make(map[string]bool, len(toRollback))
	removedSet := make(map[string]bool, len(toRollback))
	restoredSet := make(map[string]bool, len(toRollback))
	removed := []string{}
	restored := []string{}

	for _, rule := range next.Rules {
		k := canonicalRuleKey(rule.Process)
		entry, rolling := rollbackSet[k]
		if !rolling {
			newRules = append(newRules, rule)
			continue
		}
		if !entry.HadOriginal {
			if !removedSet[k] {
				removedSet[k] = true
				removed = append(removed, entry.Process)
			}
			continue
		}
		if !restoredDone[k] {
			restoredDone[k] = true
			newRules = append(newRules, cloneRules(entry.Originals)...)
			if !restoredSet[k] {
				restoredSet[k] = true
				restored = append(restored, entry.Process)
			}
		}
	}
	for _, k := range toRollback {
		entry := rollbackSet[k]
		if entry.HadOriginal && !restoredDone[k] {
			restoredDone[k] = true
			newRules = append(newRules, cloneRules(entry.Originals)...)
			restored = append(restored, entry.Process)
		}
	}
	next.Rules = newRules

	ctx, op := logging.StartOp(r.Context(), "config", "test.rules.rollback", "rolling back test rules")
	err := c.replaceLockedFullCtx(ctx, next, nil, true)
	var warn *applyWarning
	endErr := err
	if err != nil && errors.As(err, &warn) {
		endErr = nil
	}
	if endErr != nil {
		op.End(endErr)
		if errors.Is(endErr, errForbidden) {
			writeJSON(w, http.StatusForbidden, testRollbackResponse{
				OK:        false,
				Error:     "forbidden: rule is not owned by test token",
				Forbidden: forbidden,
				Removed:   []string{},
				Restored:  []string{},
				Remaining: remainingOwnedProcesses(owned),
			})
			return
		}
		writeErr(w, endErr)
		return
	}
	op.End(nil)

	c.mu.Lock()
	remaining := remainingOwnedProcesses(c.testRules)
	c.mu.Unlock()

	resp := testRollbackResponse{
		OK:        true,
		Removed:   removed,
		Restored:  restored,
		Remaining: remaining,
	}
	if warn != nil {
		resp.Warning = warn.msg
	}
	writeJSON(w, http.StatusOK, resp)
}
