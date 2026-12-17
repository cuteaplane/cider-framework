// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
	for _, kind := range []string{"program_mismatch", "same_name_diff_program", "machservices_mismatch", "launchevents_mismatch", "duplicate_service"} {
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
