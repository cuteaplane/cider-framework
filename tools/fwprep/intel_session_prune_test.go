// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

// pruneIntelSessionMissingProgramJobs must drop a job whose program is absent
// from both roots (and its on-disk copy), keep jobs whose program is present in
// the session copy, keep source-only programs (bind-mounted at boot), keep jobs
// with no Program/ProgramArguments, and be idempotent.
func TestPruneIntelSessionMissingProgramJobs(t *testing.T) {
	src := t.TempDir()
	sessRoot := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(sessRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFileAt(t, sessRoot, "usr/libexec/good", []byte("x"))
	writeTestFileAt(t, src, "usr/sbin/sourceonly", []byte("x"))

	job := func(label string, extra map[string]any) map[string]any {
		m := map[string]any{"Label": label}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	missingJob := job("com.apple.missing", map[string]any{"Program": "/usr/libexec/missing"})
	agentJob := job("com.apple.agent", map[string]any{"ProgramArguments": []any{"/usr/libexec/missing-agent"}})
	cachePath := writeJobPlist(t, sessRoot, intelLaunchdCacheRel, map[string]any{
		"LaunchDaemons": map[string]any{
			"/System/Library/LaunchDaemons/com.apple.good.plist":    job("com.apple.good", map[string]any{"Program": "/usr/libexec/good"}),
			"/System/Library/LaunchDaemons/com.apple.source.plist":  job("com.apple.source", map[string]any{"Program": "/usr/sbin/sourceonly"}),
			"/System/Library/LaunchDaemons/com.apple.missing.plist": missingJob,
			"/System/Library/LaunchDaemons/com.apple.noprog.plist": job("com.apple.noprog", map[string]any{
				"MachServices": map[string]any{"com.apple.noprog": true},
			}),
		},
		"LaunchAgents": map[string]any{
			"/System/Library/LaunchAgents/com.apple.agent.plist": agentJob,
		},
	}, true)
	diskMissing := writeJobPlist(t, sessRoot, "System/Library/LaunchDaemons/com.apple.missing.plist", missingJob, false)
	diskAgent := writeJobPlist(t, sessRoot, "System/Library/LaunchAgents/com.apple.agent.plist", agentJob, false)

	removed, err := pruneIntelSessionMissingProgramJobs(sessRoot, src)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	for _, p := range []string{diskMissing, diskAgent} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s should have been removed: %v", p, err)
		}
	}

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	for _, keep := range []string{
		"/System/Library/LaunchDaemons/com.apple.good.plist",
		"/System/Library/LaunchDaemons/com.apple.source.plist",
		"/System/Library/LaunchDaemons/com.apple.noprog.plist",
	} {
		if lds[keep] == nil {
			t.Errorf("%s should have been kept (%v)", keep, lds)
		}
	}
	if lds["/System/Library/LaunchDaemons/com.apple.missing.plist"] != nil {
		t.Errorf("missing job was not pruned: %v", lds)
	}
	if agents, _ := doc["LaunchAgents"].(map[string]any); agents["/System/Library/LaunchAgents/com.apple.agent.plist"] != nil {
		t.Errorf("missing agent was not pruned: %v", agents)
	}

	removed, err = pruneIntelSessionMissingProgramJobs(sessRoot, src)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 0 {
		t.Fatalf("second prune removed %d jobs, want 0", removed)
	}
}
