// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
)

// writeJobPlist writes a job dictionary as a binary or XML plist at <root>/<rel>.
func writeJobPlist(t *testing.T, root, rel string, doc map[string]any, binary bool) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	format := plist.BinaryFormat
	if !binary {
		format = plist.XMLFormat
	}
	raw, err := plist.Marshal(doc, format)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func hasIssue(issues []IntelJobIssue, kind string) bool {
	for _, i := range issues {
		if i.Kind == kind {
			return true
		}
	}
	return false
}

func hasDiff(diffs []IntelJobDiff, action string) bool {
	for _, d := range diffs {
		if d.Action == action {
			return true
		}
	}
	return false
}

func TestVerifyIntelLaunchdTwoRepresentations(t *testing.T) {
	root := t.TempDir()
	foo := map[string]any{
		"Label":        "com.apple.foo",
		"Program":      "/usr/libexec/foo",
		"MachServices": map[string]any{"com.apple.foo.svc": true},
		"LaunchEvents": map[string]any{"com.apple.notifyd.matching": map[string]any{}},
	}
	bar := map[string]any{
		"Label":            "com.apple.bar",
		"ProgramArguments": []any{"/usr/libexec/bar", "--x"},
		"MachServices":     map[string]any{"com.apple.bar.svc": true},
	}
	baz := map[string]any{"Label": "com.apple.baz", "Program": "/usr/libexec/baz"}
	writeJobPlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.foo.plist": foo,
		"/System/Library/LaunchAgents/com.apple.bar.plist":  bar,
	}}, true)
	writeJobPlist(t, root, "System/Library/LaunchDaemons/com.apple.foo.plist", foo, false)
	writeJobPlist(t, root, "System/Library/LaunchDaemons/com.apple.baz.plist", baz, false)

	rep, err := verifyIntelLaunchd(root)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Daemons != 1 || rep.Agents != 1 {
		t.Fatalf("daemons/agents = %d/%d, want 1/1", rep.Daemons, rep.Agents)
	}
	if !rep.Complete {
		t.Fatalf("cache-present root should be complete: %+v", rep)
	}
	if !hasIssue(rep.Issues, "cache_only") {
		t.Errorf("bar is cache-only but not reported: %v", rep.Issues)
	}
	if !hasIssue(rep.Issues, "dir_only") {
		t.Errorf("baz is dir-only but not reported: %v", rep.Issues)
	}
}

func TestVerifyIntelLaunchdMismatches(t *testing.T) {
	root := t.TempDir()
	cacheFoo := map[string]any{
		"Label":        "com.apple.foo",
		"Program":      "/usr/libexec/foo",
		"MachServices": map[string]any{"com.apple.shared.svc": true},
		"LaunchEvents": map[string]any{"cache.event": map[string]any{}},
	}
	other := map[string]any{
		"Label":        "com.apple.other",
		"Program":      "/usr/libexec/other",
		"MachServices": map[string]any{"com.apple.shared.svc": true},
	}
	dirFoo := map[string]any{
		"Label":        "com.apple.foo",
		"Program":      "/usr/libexec/foo-different",
		"MachServices": map[string]any{"com.apple.other.svc": true},
		"LaunchEvents": map[string]any{"dir.event": map[string]any{}},
	}
	writeJobPlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.foo.plist":   cacheFoo,
		"/System/Library/LaunchDaemons/com.apple.other.plist": other,
	}}, true)
	writeJobPlist(t, root, "System/Library/LaunchDaemons/com.apple.foo.plist", dirFoo, false)

	rep, err := verifyIntelLaunchd(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"program_mismatch", "same_name_diff_program", "machservices_mismatch", "launchevents_mismatch", "duplicate_service_shared"} {
		if !hasIssue(rep.Issues, kind) {
			t.Errorf("missing issue %q: %v", kind, rep.Issues)
		}
	}
}

func TestPlanIntelJobDiffsReadOnlyIdempotent(t *testing.T) {
	root := t.TempDir()
	// The current, pruned cache: WiFiAgent present, mobileassetd absent,
	// diagnostics_agent present but its activity events stripped.
	wifi := map[string]any{"Label": "com.apple.wifi.WiFiAgent", "MachServices": map[string]any{"com.apple.wifi.svc": true}}
	cloud := map[string]any{"Label": "com.apple.BTServer.cloudpairing"}
	diag := map[string]any{"Label": "com.apple.diagnostics_agent"}
	cachePath := writeJobPlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchAgents/com.apple.wifi.WiFiAgent.plist":    wifi,
		"/System/Library/LaunchAgents/com.apple.cloudpaird.plist":        cloud,
		"/System/Library/LaunchAgents/com.apple.diagnostics_agent.plist": diag,
	}}, true)
	// The original cache kept aside before pruning: diagnostics_agent still has the
	// activity events.
	activity := map[string]any{"com.apple.osanalytics.submissions.submit": map[string]any{"Interval": int64(3600)}}
	diagOrig := map[string]any{"Label": "com.apple.diagnostics_agent", "LaunchEvents": map[string]any{
		xpcActivityEvents:            activity,
		"com.apple.notifyd.matching": map[string]any{},
	}}
	if err := os.WriteFile(cachePath+".orig", mustPlistBytes(t, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchAgents/com.apple.diagnostics_agent.plist": diagOrig,
	}}, plist.BinaryFormat), 0o644); err != nil {
		t.Fatal(err)
	}

	before, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	statBefore, _ := os.Stat(cachePath)

	rep1, err := planIntelJobDiffs(root)
	if err != nil {
		t.Fatal(err)
	}
	rep2, err := planIntelJobDiffs(root)
	if err != nil {
		t.Fatal(err)
	}
	// Two runs produce identical manifests (semantic idempotence).
	b1, _ := json.Marshal(rep1)
	b2, _ := json.Marshal(rep2)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("two runs differ:\n%s\n%s", b1, b2)
	}
	// The protected file is untouched.
	after, _ := os.ReadFile(cachePath)
	if !bytes.Equal(before, after) {
		t.Fatal("the launchd cache was modified")
	}
	if statAfter, err := os.Stat(cachePath); err == nil && statBefore != nil && !statAfter.ModTime().Equal(statBefore.ModTime()) {
		t.Fatal("the launchd cache mtime changed")
	}

	if !hasDiff(rep1.Diffs, "keep") {
		t.Errorf("mobileassetd should be kept: %v", rep1.Diffs)
	}
	if !hasDiff(rep1.Diffs, "disable") {
		t.Errorf("WiFiAgent/cloudpaird should be disabled: %v", rep1.Diffs)
	}
	if !hasDiff(rep1.Diffs, "restore_activity") {
		t.Errorf("diagnostics_agent should get its activity back: %v", rep1.Diffs)
	}
	for _, d := range rep1.Diffs {
		if d.Reason == "" || d.Version != intelJobsVersion {
			t.Errorf("diff lacks reason/version: %+v", d)
		}
	}
}

func mustPlistBytes(t *testing.T, doc map[string]any, format int) []byte {
	t.Helper()
	raw, err := plist.Marshal(doc, format)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIntelRootLooksRecoveryAndIncomplete(t *testing.T) {
	plain := t.TempDir()
	if intelRootLooksRecovery(plain) {
		t.Fatal("an empty root looks like Recovery")
	}
	rec := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rec, "com.apple.recovery.boot"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !intelRootLooksRecovery(rec) {
		t.Fatal("recovery marker not detected")
	}
	rep, err := verifyIntelLaunchd(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Recovery || rep.Complete {
		t.Fatalf("recovery root must not be a complete service root: %+v", rep)
	}
	if !hasIssue(rep.Issues, "recovery_incomplete") {
		t.Errorf("recovery root lacks the incomplete issue: %v", rep.Issues)
	}
}

// ---------------------------------------------------------------------------
// The services job database: binary cache vs on-disk XML, five relationships.
// ---------------------------------------------------------------------------

func writeServicesProgram(t *testing.T, root, prog string) {
	t.Helper()
	rel := strings.TrimPrefix(prog, "/")
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func servicesDaemonJob(label, prog string) map[string]any {
	return map[string]any{
		"Label":        label,
		"Program":      prog,
		"MachServices": map[string]any{label + ".svc": true},
	}
}

func writeServicesCache(t *testing.T, root string, jobs map[string]any) {
	t.Helper()
	writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{"LaunchDaemons": jobs}, true)
}

func TestInspectIntelServicesDBFiveRelationships(t *testing.T) {
	t.Run("both_consistent", func(t *testing.T) {
		root := t.TempDir()
		job := servicesDaemonJob("com.example.foo", "/usr/libexec/foo")
		writeServicesProgram(t, root, "/usr/libexec/foo")
		writeServicesCache(t, root, map[string]any{"/System/Library/LaunchDaemons/com.example.foo.plist": job})
		writeJobPlist(t, root, "System/Library/LaunchDaemons/com.example.foo.plist", job, false)

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if db.Consistent != 1 || db.CacheOnly != 0 || db.DiskOnly != 0 || db.Conflicts != 0 || db.Dangling != 0 {
			t.Fatalf("relationship counts = %+v", db)
		}
		if !db.Complete || len(db.FatalReasons()) != 0 {
			t.Fatalf("consistent database should be complete: %+v", db)
		}
	})

	t.Run("cache_only", func(t *testing.T) {
		root := t.TempDir()
		job := servicesDaemonJob("com.example.foo", "/usr/libexec/foo")
		writeServicesProgram(t, root, "/usr/libexec/foo")
		writeServicesCache(t, root, map[string]any{"/System/Library/LaunchDaemons/com.example.foo.plist": job})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if db.CacheOnly != 1 || db.DiskOnly != 0 || db.Conflicts != 0 {
			t.Fatalf("relationship counts = %+v", db)
		}
		if !hasIssue(db.Issues, "cache_only") {
			t.Fatalf("cache-only job not reported: %v", db.Issues)
		}
		// A cache-only job is normal on real builds: tolerated, still complete.
		if !db.Complete {
			t.Fatalf("cache-only should be tolerated: %+v", db.FatalReasons())
		}
	})

	t.Run("dir_only", func(t *testing.T) {
		root := t.TempDir()
		writeServicesCache(t, root, map[string]any{}) // cache present but registers nothing
		writeJobPlist(t, root, "System/Library/LaunchDaemons/com.example.bar.plist", servicesDaemonJob("com.example.bar", "/usr/libexec/bar"), false)

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if db.DiskOnly != 1 || db.CacheOnly != 0 {
			t.Fatalf("relationship counts = %+v", db)
		}
		if !hasIssue(db.Issues, "dir_only") {
			t.Fatalf("dir-only job not reported: %v", db.Issues)
		}
		if !db.Complete {
			t.Fatalf("dir-only job should be tolerated in a cache-present root: %+v", db.FatalReasons())
		}
	})

	t.Run("conflict", func(t *testing.T) {
		root := t.TempDir()
		writeServicesProgram(t, root, "/usr/libexec/foo")
		writeServicesProgram(t, root, "/usr/libexec/foo2")
		writeServicesCache(t, root, map[string]any{"/System/Library/LaunchDaemons/com.example.foo.plist": servicesDaemonJob("com.example.foo", "/usr/libexec/foo")})
		writeJobPlist(t, root, "System/Library/LaunchDaemons/com.example.foo.plist", servicesDaemonJob("com.example.foo", "/usr/libexec/foo2"), false)

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if db.Conflicts != 1 || db.Consistent != 0 {
			t.Fatalf("relationship counts = %+v", db)
		}
		if !hasIssue(db.Issues, "program_mismatch") || !hasIssue(db.Issues, "same_name_diff_program") {
			t.Fatalf("conflict issues = %v", db.Issues)
		}
		if db.Complete {
			t.Fatal("a conflicting database must not be complete")
		}
		if len(db.FatalReasons()) == 0 {
			t.Fatal("conflict must have a fatal reason")
		}
	})

	t.Run("dangling_reference", func(t *testing.T) {
		root := t.TempDir()
		writeServicesCache(t, root, map[string]any{"/System/Library/LaunchDaemons/com.example.foo.plist": servicesDaemonJob("com.example.foo", "/usr/libexec/missing")})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if db.Dangling != 1 {
			t.Fatalf("dangling = %+v", db)
		}
		if !hasIssue(db.Issues, "dangling_reference") {
			t.Fatalf("dangling reference not reported: %v", db.Issues)
		}
		// A job whose program was not installed is the normal state of a partial
		// root: it is recorded as a warning, not a fatal error.
		if !db.Complete || len(db.FatalReasons()) != 0 {
			t.Fatalf("a dangling optional reference must not block completeness: %+v", db.FatalReasons())
		}
		if db.Warnings == 0 {
			t.Fatal("the dangling reference should be counted as a warning")
		}
	})

	t.Run("dangling_critical_reference", func(t *testing.T) {
		root := t.TempDir()
		critical := map[string]any{
			"Label":        "com.example.spawner",
			"Program":      "/usr/libexec/missing-spawner",
			"MachServices": map[string]any{"com.apple.xpc.launchd.domain.system": true},
		}
		writeServicesCache(t, root, map[string]any{"/System/Library/LaunchDaemons/com.example.spawner.plist": critical})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if !hasIssue(db.Issues, "dangling_critical_reference") {
			t.Fatalf("bootstrap-critical dangling reference not reported: %v", db.Issues)
		}
		if db.Complete || len(db.FatalReasons()) == 0 {
			t.Fatalf("a bootstrap-critical job with no program must stay fatal: %+v", db)
		}
	})
}

// testServiceJob describes one cache job for the duplicate-service tests.
type testServiceJob struct {
	label    string
	program  string
	services []string
}

// duplicateServiceCache builds a cache with one job per path, each claiming the
// Mach services it is given, and all programs present.
func duplicateServiceCache(t *testing.T, root string, jobs map[string]testServiceJob) {
	t.Helper()
	cache := map[string]any{}
	for key, job := range jobs {
		writeServicesProgram(t, root, job.program)
		ms := map[string]any{}
		for _, svc := range job.services {
			ms[svc] = true
		}
		cache[key] = map[string]any{"Label": job.label, "Program": job.program, "MachServices": ms}
	}
	writeServicesCache(t, root, cache)
}

// Mach service names are judged per launchd domain. The real 15.8.3 (24H241)
// launchd.plist carries 41 cross-domain and 4 same-domain shared names, so only a
// launchd/xpcproxy bootstrap conflict may block readiness.
func TestInspectIntelServicesDBDomainAwareDuplicates(t *testing.T) {
	t.Run("cross_domain_allowed", func(t *testing.T) {
		root := t.TempDir()
		duplicateServiceCache(t, root, map[string]testServiceJob{
			"/System/Library/LaunchDaemons/com.example.foo.plist":      {label: "com.example.foo", program: "/usr/libexec/foo", services: []string{"com.example.shared"}},
			"/System/Library/LaunchAgents/com.example.foo.agent.plist": {label: "com.example.foo.agent", program: "/usr/libexec/fooagent", services: []string{"com.example.shared"}},
		})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if !hasIssue(db.Issues, "duplicate_service_cross_domain") {
			t.Fatalf("cross-domain reuse not recorded: %v", db.Issues)
		}
		if hasIssue(db.Issues, "duplicate_service") {
			t.Fatalf("cross-domain reuse must not be a conflict: %v", db.Issues)
		}
		if !db.Complete || len(db.FatalReasons()) != 0 {
			t.Fatalf("a daemon/agent pair sharing a service name must stay complete: %+v", db.FatalReasons())
		}
		if db.DuplicateServices == 0 || db.Warnings == 0 {
			t.Fatalf("duplicate/warning counters not updated: %+v", db)
		}
	})

	t.Run("same_domain_shared_is_warning", func(t *testing.T) {
		root := t.TempDir()
		// The exact pair the real build ships: coreaudiod and audiomxd both claim
		// com.apple.coremedia.systemcontroller.xpc in the system domain.
		duplicateServiceCache(t, root, map[string]testServiceJob{
			"/System/Library/LaunchDaemons/com.example.coreaudio.plist": {label: "com.example.coreaudio", program: "/usr/libexec/coreaudio", services: []string{"com.apple.coremedia.systemcontroller.xpc"}},
			"/System/Library/LaunchDaemons/com.example.audiomx.plist":   {label: "com.example.audiomx", program: "/usr/libexec/audiomx", services: []string{"com.apple.coremedia.systemcontroller.xpc"}},
		})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if !hasIssue(db.Issues, "duplicate_service_shared") {
			t.Fatalf("same-domain shared service not recorded: %v", db.Issues)
		}
		if !db.Complete {
			t.Fatalf("a shared ordinary service name must not block completeness: %+v", db.FatalReasons())
		}
	})

	t.Run("same_domain_critical_conflict_fatal", func(t *testing.T) {
		root := t.TempDir()
		duplicateServiceCache(t, root, map[string]testServiceJob{
			"/System/Library/LaunchDaemons/com.example.one.plist": {label: "com.example.one", program: "/usr/libexec/one", services: []string{"com.apple.xpc.launchd.domain.system"}},
			"/System/Library/LaunchDaemons/com.example.two.plist": {label: "com.example.two", program: "/usr/libexec/two", services: []string{"com.apple.xpc.launchd.domain.system"}},
		})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		if !hasIssue(db.Issues, "duplicate_service") {
			t.Fatalf("bootstrap-critical conflict not reported: %v", db.Issues)
		}
		if db.Complete || len(db.FatalReasons()) == 0 {
			t.Fatalf("a bootstrap-critical conflict must stay fatal: %+v", db)
		}
	})

	t.Run("same_label_variants_are_one_claim", func(t *testing.T) {
		root := t.TempDir()
		// com.apple.sysdiagnose and com.apple.sysdiagnose.darwinos carry the same
		// Label and the same services in the real build: one job, two files.
		duplicateServiceCache(t, root, map[string]testServiceJob{
			"/System/Library/LaunchDaemons/com.example.diag.plist":          {label: "com.example.diag", program: "/usr/libexec/diag", services: []string{"com.example.diag.svc"}},
			"/System/Library/LaunchDaemons/com.example.diag.darwinos.plist": {label: "com.example.diag", program: "/usr/libexec/diag", services: []string{"com.example.diag.svc"}},
		})

		db, err := inspectIntelServicesDB(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"duplicate_service", "duplicate_service_shared"} {
			if hasIssue(db.Issues, kind) {
				t.Fatalf("%s reported for two files of the same Label: %v", kind, db.Issues)
			}
		}
		if !db.Complete {
			t.Fatalf("two files of the same Label are one claim: %+v", db.FatalReasons())
		}
	})
}

// The fatal and warning kind lists must stay disjoint: a kind is either recorded
// only or it blocks readiness, never both.
func TestIntelServicesDBIssueKindClassification(t *testing.T) {
	for kind := range intelServicesDBWarningKinds {
		if intelServicesDBFatalKinds[kind] {
			t.Errorf("%q is both fatal and a warning", kind)
		}
	}
	for _, kind := range []string{
		"cache_only", "dir_only", "dangling_reference",
		"duplicate_service_shared", "duplicate_service_cross_domain",
	} {
		if !intelServicesDBWarningKinds[kind] {
			t.Errorf("%q should be a warning", kind)
		}
	}
	for _, kind := range []string{
		"duplicate_service", "dangling_critical_reference", "cache_missing",
		"recovery_incomplete", "no_launch_jobs", "program_mismatch",
		"same_name_diff_program", "missing_label", "label_mismatch",
		"machservices_mismatch", "launchevents_mismatch",
	} {
		if !intelServicesDBFatalKinds[kind] {
			t.Errorf("%q should be fatal", kind)
		}
	}
}

func TestInspectIntelServicesDBRecovery(t *testing.T) {
	root := t.TempDir()
	writeServicesProgram(t, root, "/usr/libexec/foo")
	writeServicesCache(t, root, map[string]any{"/System/Library/LaunchDaemons/com.example.foo.plist": servicesDaemonJob("com.example.foo", "/usr/libexec/foo")})
	if err := os.MkdirAll(filepath.Join(root, "com.apple.recovery.boot"), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := inspectIntelServicesDB(root)
	if err != nil {
		t.Fatal(err)
	}
	if !db.Recovery || db.Complete {
		t.Fatalf("recovery root must never be a complete service database: %+v", db)
	}
	if !hasIssue(db.Issues, "recovery_incomplete") {
		t.Fatalf("recovery root lacks recovery_incomplete: %v", db.Issues)
	}
}

func TestInspectIntelServicesDBNoCache(t *testing.T) {
	root := t.TempDir()
	writeJobPlist(t, root, "System/Library/LaunchDaemons/com.example.bar.plist", servicesDaemonJob("com.example.bar", "/usr/libexec/bar"), false)
	db, err := inspectIntelServicesDB(root)
	if err != nil {
		t.Fatal(err)
	}
	if db.CachePresent || db.Complete {
		t.Fatalf("a disk-only root has no cache and must be incomplete: %+v", db)
	}
	if !hasIssue(db.Issues, "cache_missing") {
		t.Fatalf("cache_missing not reported: %v", db.Issues)
	}
}
