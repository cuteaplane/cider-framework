// SPDX-License-Identifier: GPL-3.0-or-later

// Intel launchd job verification and the read-only difference manifest.
//
// macOS keeps its launchd job database in two representations: the binary
// System/Library/xpc/launchd.plist (a LaunchDaemons dictionary keyed by the job's
// file path) and the per-job XML plists in System/Library/LaunchDaemons and
// LaunchAgents. This file parses both, checks that the fields launchd actually
// consumes (Label, program / first argument, MachServices, LaunchEvents) agree, and
// records the jobs an Intel desktop must keep, drop or repair after the generic
// macOS pruning (macos.go:pruneMacLaunchd) runs.
//
// Unlike the reference implementation, nothing here writes to the inspected root.
// The result is a read-only difference manifest with a reason and a version on each
// entry; the caller applies it to a session copy. Re-running produces the same
// manifest, so the operation is idempotent and the protected system files are never
// modified.
//
// Reference: the Apfelkern project (GPL-3.0-or-later), tools/fwprep/intel_jobs.go
// (f80b051). keepIntelJobs / withActivities semantics are adapted here for a
// read-only plan.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/blacktop/go-plist"
)

// intelJobsVersion versions the difference manifest. Bump when the rules change.
const intelJobsVersion = "intel-jobs-1"

// The daemons an Intel root keeps. The value is the key of the job in the cache of
// launchd, which is also the path of its file. mobileassetd downloads assets (Xcode
// gets a simulator runtime through it); without it the download fails at once.
var intelKeptDaemons = map[string]string{
	"com.apple.mobileassetd": "/System/Library/LaunchDaemons/com.apple.mobileassetd.plist",
}

// The agents an Intel root does not run. Each ends at its start because the daemon of
// its hardware does not run (wifid, bluetoothd); a client calls its Mach service
// again and launchd starts it every 10 seconds without end.
var intelDisabledAgents = map[string]string{
	"com.apple.wifi.WiFiAgent":        "/System/Library/LaunchAgents/com.apple.wifi.WiFiAgent.plist",
	"com.apple.BTServer.cloudpairing": "/System/Library/LaunchAgents/com.apple.cloudpaird.plist",
}

// The jobs that get their XPC activities back. pruneMacLaunchd strips LaunchEvents
// (with com.apple.xpc.activity) from non-core agents; diagnostics_agent registers its
// activity with XPC_ACTIVITY_CHECK_IN, reads the criteria with no NULL test, and
// libxpc stops it (_xpc_api_misuse) at each boot unless the activity events return.
var intelActivityJobs = map[string]string{
	"com.apple.diagnostics_agent": "/System/Library/LaunchAgents/com.apple.diagnostics_agent.plist",
}

const xpcActivityEvents = "com.apple.xpc.activity"

const (
	intelLaunchdCacheRel     = "System/Library/xpc/launchd.plist"
	intelLaunchDaemonsDirRel = "System/Library/LaunchDaemons"
	intelLaunchAgentsDirRel  = "System/Library/LaunchAgents"
	intelBootCacheOrigSuffix = ".orig"
)

// IntelJobAttrs are the fields checked between the two representations.
type IntelJobAttrs struct {
	Label        string
	Program      string
	MachServices []string
	LaunchEvents []string
}

// IntelJobIssue is one discrepancy found while checking the two representations.
type IntelJobIssue struct {
	Label  string `json:"label"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// IntelJobDiff is one change the Intel desktop must make, with its reason and the
// manifest version. It is read-only: it names what should change, not the change.
type IntelJobDiff struct {
	Action  string `json:"action"` // keep | disable | restore_activity
	Label   string `json:"label"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Version string `json:"version"`
}

// IntelJobsReport is the result of checking and planning the Intel launchd jobs.
type IntelJobsReport struct {
	Root     string          `json:"root"`
	Version  string          `json:"version"`
	Recovery bool            `json:"recovery"`
	Complete bool            `json:"complete"`
	Daemons  int             `json:"daemons"`
	Agents   int             `json:"agents"`
	Issues   []IntelJobIssue `json:"issues"`
	Diffs    []IntelJobDiff  `json:"diffs"`
}

// intelReadPlist decodes a binary or XML property list into a plain dictionary.
func intelReadPlist(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc, nil
}

// intelLoadLaunchdCache reads the binary job cache and returns its LaunchDaemons
// dictionary keyed by path. present reports whether the file exists.
func intelLoadLaunchdCache(root string) (jobs map[string]map[string]any, present bool, err error) {
	path := filepath.Join(root, filepath.FromSlash(intelLaunchdCacheRel))
	doc, err := intelReadPlist(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]map[string]any{}, false, nil
		}
		return nil, false, err
	}
	return intelLaunchDaemonsDict(doc), true, nil
}

// intelLoadLaunchdCacheFile reads a specific cache file (e.g. launchd.plist.orig).
func intelLoadLaunchdCacheFile(path string) (map[string]map[string]any, bool, error) {
	doc, err := intelReadPlist(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]map[string]any{}, false, nil
		}
		return nil, false, err
	}
	return intelLaunchDaemonsDict(doc), true, nil
}

func intelLaunchDaemonsDict(doc map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	raw, _ := doc["LaunchDaemons"].(map[string]any)
	for key, v := range raw {
		if job, ok := v.(map[string]any); ok {
			out[key] = job
		}
	}
	return out
}

// intelLoadLaunchdDir reads the on-disk XML jobs of a directory, keyed by the
// absolute-path form the cache uses ("/System/Library/LaunchDaemons/foo.plist").
func intelLoadLaunchdDir(root, dirRel string) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	abs := filepath.Join(root, filepath.FromSlash(dirRel))
	entries, err := os.ReadDir(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
			continue
		}
		rel := dirRel + "/" + e.Name()
		doc, err := intelReadPlist(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		out["/"+rel] = doc
	}
	return out, nil
}

// intelJobAttrs extracts the fields launchd consumes from one job dictionary.
func intelJobAttrs(job map[string]any) IntelJobAttrs {
	a := IntelJobAttrs{}
	a.Label, _ = job["Label"].(string)
	a.Program = macJobProgram(job)
	if ms, ok := job["MachServices"].(map[string]any); ok {
		for k := range ms {
			a.MachServices = append(a.MachServices, k)
		}
		sort.Strings(a.MachServices)
	}
	if le, ok := job["LaunchEvents"].(map[string]any); ok {
		for k := range le {
			a.LaunchEvents = append(a.LaunchEvents, k)
		}
		sort.Strings(a.LaunchEvents)
	}
	return a
}

func intelJobBaseLabel(key string) string {
	return strings.TrimSuffix(filepath.Base(key), ".plist")
}

func intelEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// intelRootLooksRecovery reports whether the root is a Recovery environment, which
// carries only a subset of services and must not be reported as a complete service
// root.
var intelRecoveryMarkers = []string{
	"com.apple.recovery.boot",
	"System/Installation",
}

func intelRootLooksRecovery(root string) bool {
	for _, rel := range intelRecoveryMarkers {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			return true
		}
	}
	if doc, err := intelReadPlist(filepath.Join(root, filepath.FromSlash(intelSystemVersionRel))); err == nil {
		if name, _ := doc["ProductName"].(string); strings.Contains(strings.ToLower(name), "recovery") {
			return true
		}
	}
	return false
}

// verifyIntelLaunchd parses both representations and reports the discrepancies.
func verifyIntelLaunchd(root string) (*IntelJobsReport, error) {
	rep := &IntelJobsReport{
		Root:    root,
		Version: intelJobsVersion,
		Issues:  []IntelJobIssue{},
		Diffs:   []IntelJobDiff{},
	}
	rep.Recovery = intelRootLooksRecovery(root)

	cache, cachePresent, err := intelLoadLaunchdCache(root)
	if err != nil {
		return nil, err
	}
	daemons, err := intelLoadLaunchdDir(root, intelLaunchDaemonsDirRel)
	if err != nil {
		return nil, err
	}
	agents, err := intelLoadLaunchdDir(root, intelLaunchAgentsDirRel)
	if err != nil {
		return nil, err
	}
	dirJobs := map[string]map[string]any{}
	for k, v := range daemons {
		dirJobs[k] = v
	}
	for k, v := range agents {
		dirJobs[k] = v
	}

	// Count daemons and agents in the cache by path prefix.
	for key := range cache {
		switch {
		case strings.HasPrefix(key, "/"+intelLaunchDaemonsDirRel+"/"):
			rep.Daemons++
		case strings.HasPrefix(key, "/"+intelLaunchAgentsDirRel+"/"):
			rep.Agents++
		}
	}

	if !cachePresent {
		rep.Complete = false
		if rep.Recovery {
			rep.Issues = append(rep.Issues, IntelJobIssue{
				Kind:   "recovery_incomplete",
				Detail: "recovery root has no full launchd job cache; not a complete service root",
			})
		} else if len(dirJobs) == 0 {
			rep.Issues = append(rep.Issues, IntelJobIssue{
				Kind:   "no_launch_jobs",
				Detail: "no launchd.plist and no job directory",
			})
		} else {
			rep.Issues = append(rep.Issues, IntelJobIssue{
				Kind:   "cache_missing",
				Detail: "on-disk jobs exist but the binary launchd.plist cache is missing",
			})
		}
	} else {
		rep.Complete = !rep.Recovery && rep.Daemons > 0
	}

	// Cross-check every path that appears in either representation.
	keys := map[string]bool{}
	for k := range cache {
		keys[k] = true
	}
	for k := range dirJobs {
		keys[k] = true
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)

	for _, key := range ordered {
		cj, inCache := cache[key]
		dj, inDir := dirJobs[key]
		label := intelJobBaseLabel(key)
		if inCache {
			if l, _ := cj["Label"].(string); l != "" {
				label = l
			} else {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "missing_label", Detail: "cache job " + key + " has no Label"})
			}
		}
		switch {
		case inCache && !inDir:
			rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "cache_only", Detail: "job is in the launchd cache but has no on-disk plist: " + key})
		case inDir && !inCache:
			rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "dir_only", Detail: "on-disk plist is not registered in the launchd cache: " + key})
		case inCache && inDir:
			ca, da := intelJobAttrs(cj), intelJobAttrs(dj)
			if ca.Label != da.Label {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "label_mismatch", Detail: fmt.Sprintf("cache Label %q, dir Label %q", ca.Label, da.Label)})
			}
			if ca.Program != da.Program {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "program_mismatch", Detail: fmt.Sprintf("cache program %q, dir program %q", ca.Program, da.Program)})
				if ca.Label == da.Label && ca.Label != "" {
					rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "same_name_diff_program", Detail: "same Label, different program"})
				}
			}
			if !intelEqualStrings(ca.MachServices, da.MachServices) {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "machservices_mismatch", Detail: fmt.Sprintf("cache %v, dir %v", ca.MachServices, da.MachServices)})
			}
			if !intelEqualStrings(ca.LaunchEvents, da.LaunchEvents) {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "launchevents_mismatch", Detail: fmt.Sprintf("cache %v, dir %v", ca.LaunchEvents, da.LaunchEvents)})
			}
		}
	}

	// Duplicate Mach service names across different jobs.
	serviceOwners := map[string]map[string]bool{}
	for _, job := range cache {
		label, _ := job["Label"].(string)
		for _, svc := range intelJobAttrs(job).MachServices {
			if serviceOwners[svc] == nil {
				serviceOwners[svc] = map[string]bool{}
			}
			serviceOwners[svc][label] = true
		}
	}
	for svc, owners := range serviceOwners {
		if len(owners) > 1 {
			names := make([]string, 0, len(owners))
			for l := range owners {
				names = append(names, l)
			}
			sort.Strings(names)
			rep.Issues = append(rep.Issues, IntelJobIssue{Kind: "duplicate_service", Detail: fmt.Sprintf("Mach service %q claimed by %v", svc, names)})
		}
	}

	sortIssues(rep.Issues)
	return rep, nil
}

func sortIssues(issues []IntelJobIssue) {
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].Label != issues[j].Label {
			return issues[i].Label < issues[j].Label
		}
		if issues[i].Kind != issues[j].Kind {
			return issues[i].Kind < issues[j].Kind
		}
		return issues[i].Detail < issues[j].Detail
	})
}

// withActivities copies the com.apple.xpc.activity events of `from` into `job`. It
// reports whether `job` changed. It never writes the underlying job file.
func withActivities(job, from map[string]any) bool {
	fromEvents, _ := from["LaunchEvents"].(map[string]any)
	activities, ok := fromEvents[xpcActivityEvents]
	if !ok {
		return false
	}
	events, _ := job["LaunchEvents"].(map[string]any)
	if events == nil {
		events = map[string]any{}
	}
	if _, have := events[xpcActivityEvents]; have {
		return false
	}
	events[xpcActivityEvents] = activities
	job["LaunchEvents"] = events
	return true
}

// intelCloneJob shallow-copies a job dictionary and its LaunchEvents so withActivities
// can be tried without touching the parsed cache.
func intelCloneJob(job map[string]any) map[string]any {
	out := make(map[string]any, len(job))
	for k, v := range job {
		out[k] = v
	}
	if events, ok := job["LaunchEvents"].(map[string]any); ok {
		ev := make(map[string]any, len(events))
		for k, v := range events {
			ev[k] = v
		}
		out["LaunchEvents"] = ev
	}
	return out
}

// planIntelJobDiffs verifies the two representations and builds the read-only
// difference manifest with the keep / disable / restore_activity rules. It writes
// nothing; two calls return the same manifest.
func planIntelJobDiffs(root string) (*IntelJobsReport, error) {
	rep, err := verifyIntelLaunchd(root)
	if err != nil {
		return nil, err
	}
	cache, _, err := intelLoadLaunchdCache(root)
	if err != nil {
		return nil, err
	}
	orig, _, err := intelLoadLaunchdCacheFile(filepath.Join(root, filepath.FromSlash(intelLaunchdCacheRel)) + intelBootCacheOrigSuffix)
	if err != nil {
		return nil, err
	}
	daemons, err := intelLoadLaunchdDir(root, intelLaunchDaemonsDirRel)
	if err != nil {
		return nil, err
	}
	agents, err := intelLoadLaunchdDir(root, intelLaunchAgentsDirRel)
	if err != nil {
		return nil, err
	}
	dirJobs := map[string]map[string]any{}
	for k, v := range daemons {
		dirJobs[k] = v
	}
	for k, v := range agents {
		dirJobs[k] = v
	}

	// keepIntelJobs: mobileassetd must be present even without its asset hardware.
	for _, label := range sortedKeys(intelKeptDaemons) {
		path := intelKeptDaemons[label]
		if _, ok := cache[path]; !ok {
			rep.Diffs = append(rep.Diffs, IntelJobDiff{
				Action: "keep", Label: label, Path: path, Version: intelJobsVersion,
				Reason: "mobileassetd serves asset downloads (Xcode simulator runtime); kept even without hardware",
			})
		}
	}
	// intelDisabledAgents: WiFiAgent / cloudpaird spin every 10 s without their daemons.
	for _, label := range sortedKeys(intelDisabledAgents) {
		path := intelDisabledAgents[label]
		_, inCache := cache[path]
		_, inDir := dirJobs[path]
		if inCache || inDir {
			rep.Diffs = append(rep.Diffs, IntelJobDiff{
				Action: "disable", Label: label, Path: path, Version: intelJobsVersion,
				Reason: "hardware backend absent (wifid/bluetoothd); otherwise launchd restarts it every 10 s",
			})
		}
	}
	// intelActivityJobs: give diagnostics_agent only the missing com.apple.xpc.activity.
	for _, label := range sortedKeys(intelActivityJobs) {
		path := intelActivityJobs[label]
		cur, inCache := cache[path]
		o, inOrig := orig[path]
		if !inCache || !inOrig {
			continue
		}
		if !withActivities(intelCloneJob(cur), o) {
			continue
		}
		rep.Diffs = append(rep.Diffs, IntelJobDiff{
			Action: "restore_activity", Label: label, Path: path, Version: intelJobsVersion,
			Reason: "diagnostics_agent CHECK_IN reads com.apple.xpc.activity without a NULL test; missing it crashes it at check-in",
		})
	}

	sort.Slice(rep.Diffs, func(i, j int) bool {
		if rep.Diffs[i].Action != rep.Diffs[j].Action {
			return rep.Diffs[i].Action < rep.Diffs[j].Action
		}
		return rep.Diffs[i].Label < rep.Diffs[j].Label
	})
	return rep, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// IntelServicesDBReport reconciles the two representations of a root's launchd
// job database: the binary System/Library/xpc/launchd.plist cache that launchd
// reads at boot, and the on-disk XML plists under LaunchDaemons/LaunchAgents.
// It reports how a services root's jobs line up (cache-only, dir-only,
// consistent, conflicting, dangling) so the services profile can judge service
// completeness from real build evidence instead of requiring one fixed file.
type IntelServicesDBReport struct {
	Root         string          `json:"root"`
	Recovery     bool            `json:"recovery"`
	CachePresent bool            `json:"cache_present"`
	Daemons      int             `json:"daemons"`
	Agents       int             `json:"agents"`
	CacheOnly    int             `json:"cache_only"`
	DiskOnly     int             `json:"dir_only"`
	Consistent   int             `json:"consistent"`
	Conflicts    int             `json:"conflicts"`
	Dangling     int             `json:"dangling"`
	Complete     bool            `json:"complete"`
	Issues       []IntelJobIssue `json:"issues"`
}

// intelServicesDBFatalKinds are the discrepancies that make a services root
// incomplete: they mean launchd would not run the jobs the build actually ships.
// A cache-only or dir-only job is recorded but tolerated because real builds
// routinely hold a job in only one of the two representations. A genuine
// conflict (same job expressed differently) or a dangling program reference is
// fatal, since launchd would start the wrong program or none at all.
var intelServicesDBFatalKinds = map[string]bool{
	"recovery_incomplete":    true,
	"no_launch_jobs":         true,
	"cache_missing":          true,
	"missing_label":          true,
	"label_mismatch":         true,
	"program_mismatch":       true,
	"same_name_diff_program": true,
	"machservices_mismatch":  true,
	"launchevents_mismatch":  true,
	"duplicate_service":      true,
	"dangling_reference":     true,
}

// FatalReasons returns one human-readable reason per incomplete condition.
func (r *IntelServicesDBReport) FatalReasons() []string {
	out := []string{}
	for _, iss := range r.Issues {
		if intelServicesDBFatalKinds[iss.Kind] {
			out = append(out, fmt.Sprintf("%s: %s", iss.Kind, iss.Detail))
		}
	}
	return out
}

// intelProgramPathMissing reports whether an absolute program path named by a
// cache job does not exist as a regular file under root. Empty or relative
// program strings (some XPC jobs carry no Program) are never treated as dangling.
func intelProgramPathMissing(root, prog string) bool {
	if prog == "" || !strings.HasPrefix(prog, "/") {
		return false
	}
	rel := strings.TrimPrefix(prog, "/")
	if rel == "" || strings.Contains(rel, "..") || hasControlByte(rel) {
		return true
	}
	st, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return true
	}
	return st.IsDir()
}

// inspectIntelServicesDB reconciles the binary launchd cache and the on-disk job
// plists. It is read-only and covers the five relationships a job can have:
// cache-only, dir-only, both consistent, conflicting (same job differs), and a
// dangling program reference. It also refuses to call a Recovery stub complete.
func inspectIntelServicesDB(root string) (*IntelServicesDBReport, error) {
	rep := &IntelServicesDBReport{Root: root, Issues: []IntelJobIssue{}}
	rep.Recovery = intelRootLooksRecovery(root)

	cache, cachePresent, err := intelLoadLaunchdCache(root)
	if err != nil {
		return nil, err
	}
	rep.CachePresent = cachePresent
	daemons, err := intelLoadLaunchdDir(root, intelLaunchDaemonsDirRel)
	if err != nil {
		return nil, err
	}
	agents, err := intelLoadLaunchdDir(root, intelLaunchAgentsDirRel)
	if err != nil {
		return nil, err
	}
	dirJobs := map[string]map[string]any{}
	for k, v := range daemons {
		dirJobs[k] = v
	}
	for k, v := range agents {
		dirJobs[k] = v
	}

	for key := range cache {
		switch {
		case strings.HasPrefix(key, "/"+intelLaunchDaemonsDirRel+"/"):
			rep.Daemons++
		case strings.HasPrefix(key, "/"+intelLaunchAgentsDirRel+"/"):
			rep.Agents++
		}
	}

	keys := map[string]bool{}
	for k := range cache {
		keys[k] = true
	}
	for k := range dirJobs {
		keys[k] = true
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)

	serviceOwners := map[string]map[string]bool{}
	for _, key := range ordered {
		cj, inCache := cache[key]
		dj, inDir := dirJobs[key]
		label := intelJobBaseLabel(key)
		if inCache {
			if l, _ := cj["Label"].(string); l != "" {
				label = l
			} else {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "missing_label", Detail: "cache job " + key + " has no Label"})
			}
		}
		switch {
		case inCache && !inDir:
			rep.CacheOnly++
			rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "cache_only", Detail: "job is in the launchd cache but has no on-disk plist: " + key})
		case inDir && !inCache:
			rep.DiskOnly++
			rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "dir_only", Detail: "on-disk plist is not registered in the launchd cache: " + key})
		case inCache && inDir:
			ca, da := intelJobAttrs(cj), intelJobAttrs(dj)
			conflict := false
			if ca.Label != da.Label {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "label_mismatch", Detail: fmt.Sprintf("cache Label %q, dir Label %q", ca.Label, da.Label)})
				conflict = true
			}
			if ca.Program != da.Program {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "program_mismatch", Detail: fmt.Sprintf("cache program %q, dir program %q", ca.Program, da.Program)})
				if ca.Label == da.Label && ca.Label != "" {
					rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "same_name_diff_program", Detail: "same Label, different program"})
				}
				conflict = true
			}
			if !intelEqualStrings(ca.MachServices, da.MachServices) {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "machservices_mismatch", Detail: fmt.Sprintf("cache %v, dir %v", ca.MachServices, da.MachServices)})
				conflict = true
			}
			if !intelEqualStrings(ca.LaunchEvents, da.LaunchEvents) {
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "launchevents_mismatch", Detail: fmt.Sprintf("cache %v, dir %v", ca.LaunchEvents, da.LaunchEvents)})
				conflict = true
			}
			if conflict {
				rep.Conflicts++
			} else {
				rep.Consistent++
			}
		}
		if inCache {
			attrs := intelJobAttrs(cj)
			if intelProgramPathMissing(root, attrs.Program) {
				rep.Dangling++
				rep.Issues = append(rep.Issues, IntelJobIssue{Label: label, Kind: "dangling_reference", Detail: fmt.Sprintf("cache job %s names missing program %s", key, attrs.Program)})
			}
			for _, svc := range attrs.MachServices {
				if serviceOwners[svc] == nil {
					serviceOwners[svc] = map[string]bool{}
				}
				serviceOwners[svc][label] = true
			}
		}
	}

	for svc, owners := range serviceOwners {
		if len(owners) > 1 {
			names := make([]string, 0, len(owners))
			for l := range owners {
				names = append(names, l)
			}
			sort.Strings(names)
			rep.Issues = append(rep.Issues, IntelJobIssue{Kind: "duplicate_service", Detail: fmt.Sprintf("Mach service %q claimed by %v", svc, names)})
		}
	}

	if !cachePresent {
		switch {
		case rep.Recovery:
			rep.Issues = append(rep.Issues, IntelJobIssue{Kind: "recovery_incomplete", Detail: "recovery root has no full launchd job cache; not a complete service root"})
		case len(dirJobs) == 0:
			rep.Issues = append(rep.Issues, IntelJobIssue{Kind: "no_launch_jobs", Detail: "no launchd.plist cache and no on-disk job directory"})
		default:
			rep.Issues = append(rep.Issues, IntelJobIssue{Kind: "cache_missing", Detail: "on-disk jobs exist but the binary launchd.plist cache is missing"})
		}
	} else if rep.Recovery {
		rep.Issues = append(rep.Issues, IntelJobIssue{Kind: "recovery_incomplete", Detail: "recovery root carries only a partial job cache; not a complete service root"})
	}

	sortIssues(rep.Issues)
	rep.Complete = cachePresent && !rep.Recovery && len(rep.FatalReasons()) == 0
	return rep, nil
}
