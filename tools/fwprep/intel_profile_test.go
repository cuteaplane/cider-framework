// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Session config generation: outputs go to the session dir, never the root.
// ---------------------------------------------------------------------------

func TestWriteIntelSessionConfig(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfiles()...)
	before := snapshotIntelTree(t, root)

	reports := []IntelProfileReport{}
	for _, profile := range IntelProfiles() {
		rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, *rep)
	}
	manifest := IntelSessionManifestFromProfiles(reports)
	manifest.Jobs = []IntelJobEntry{
		{Label: "com.example.test.client", Path: "Library/LaunchDaemons/com.example.test.client.plist", Kind: "daemon", Profiles: []IntelProfile{IntelProfileServices}, Required: true},
	}
	manifest.Devices = []IntelDeviceEntry{
		{Name: "display0", Node: "Devices/display0.bin", Class: "IOMobileFramebuffer", Properties: map[string]string{"width": "1280"}},
	}
	manifest.Plugins = []IntelPluginEntry{
		{Name: "IDroidAudio", Bundle: "Library/Audio/Plug-Ins/HAL/IDroidAudio.driver", Kind: "hal", Arch: "x86_64"},
	}

	sessionDir := filepath.Join(t.TempDir(), "session-abc")
	written, err := WriteIntelSessionConfig(sessionDir, manifest, reports)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"inventory/session.json",
		"inventory/jobs.json",
		"inventory/devices.json",
		"inventory/plugins.json",
	}
	for _, w := range want {
		if !slices.Contains(written, w) {
			t.Fatalf("writes = %v, want %q", written, w)
		}
		raw, err := os.ReadFile(filepath.Join(sessionDir, filepath.FromSlash(w)))
		if err != nil {
			t.Fatalf("read %s: %v", w, err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s is not valid JSON: %v", w, err)
		}
	}
	for _, profile := range IntelProfiles() {
		rel := "inventory/report-" + string(profile) + ".json"
		if !slices.Contains(written, rel) {
			t.Fatalf("no report written for %s: %v", profile, written)
		}
	}
	// The inspected root must be untouched.
	after := snapshotIntelTree(t, root)
	if len(before) != len(after) {
		t.Fatalf("root gained/lost entries: %d -> %d", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("root entry %q changed: %q -> %q", rel, want, got)
		}
	}
}

func TestWriteIntelSessionConfigRejectsUnsafeEntries(t *testing.T) {
	sessionDir := filepath.Join(t.TempDir(), "session")
	base := IntelSessionManifest{SourceRoot: "/tmp/source-root"}

	cases := []struct {
		name string
		job  IntelJobEntry
	}{
		{"absolute", IntelJobEntry{Label: "a", Path: "/etc/passwd"}},
		{"escape", IntelJobEntry{Label: "b", Path: "../../outside.plist"}},
		{"empty_label", IntelJobEntry{Label: " ", Path: "ok.plist"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			m.Jobs = []IntelJobEntry{tc.job}
			if _, err := WriteIntelSessionConfig(sessionDir, m, nil); err == nil {
				t.Fatalf("unsafe job %+v accepted", tc.job)
			}
		})
	}

	t.Run("duplicate_label", func(t *testing.T) {
		m := base
		m.Jobs = []IntelJobEntry{
			{Label: "dup", Path: "a.plist"},
			{Label: "dup", Path: "b.plist"},
		}
		if _, err := WriteIntelSessionConfig(sessionDir, m, nil); err == nil {
			t.Fatal("duplicate job label accepted")
		}
	})

	t.Run("session_inside_root", func(t *testing.T) {
		root := t.TempDir()
		if _, err := WriteIntelSessionConfig(filepath.Join(root, "session"), IntelSessionManifest{SourceRoot: root}, nil); err == nil {
			t.Fatal("session dir inside source root accepted")
		}
	})

	t.Run("session_is_root", func(t *testing.T) {
		root := t.TempDir()
		if _, err := WriteIntelSessionConfig(root, IntelSessionManifest{SourceRoot: root}, nil); err == nil {
			t.Fatal("session dir equal to source root accepted")
		}
	})
}

func TestWriteIntelSessionConfigRejectsSymlinkTarget(t *testing.T) {
	sessionDir := filepath.Join(t.TempDir(), "session")
	outDir := filepath.Join(sessionDir, "inventory")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outDir, "jobs.json")); err != nil {
		t.Fatal(err)
	}
	m := IntelSessionManifest{Jobs: []IntelJobEntry{{Label: "a", Path: "a.plist"}}}
	if _, err := WriteIntelSessionConfig(sessionDir, m, nil); err == nil {
		t.Fatal("symlinked output target accepted")
	}
	if raw, err := os.ReadFile(outside); err != nil || string(raw) != "{}" {
		t.Fatalf("outside file was modified: %q err=%v", raw, err)
	}
}

func TestIntelSessionManifestFromProfiles(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI, IntelProfileServices)
	reports := []IntelProfileReport{}
	for _, profile := range []IntelProfile{IntelProfileCLI, IntelProfileServices} {
		rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, *rep)
	}
	m := IntelSessionManifestFromProfiles(reports)
	if m.SchemaVersion != IntelSessionSchemaVersion {
		t.Fatalf("schema version = %d", m.SchemaVersion)
	}
	if !slices.Equal(m.Profiles, []IntelProfile{IntelProfileCLI, IntelProfileServices}) {
		t.Fatalf("profiles = %v", m.Profiles)
	}
	if m.Build != testProductBuild || m.Version != testProductVersion {
		t.Fatalf("build/version = %q/%q", m.Build, m.Version)
	}
	if m.Jobs == nil || m.Devices == nil || m.Plugins == nil {
		t.Fatalf("manifest slices must be non-nil: %+v", m)
	}
}

func TestInventoryCmd(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI)
	sessionDir := filepath.Join(t.TempDir(), "session")
	if err := inventoryCmd([]string{"-root", root, "-profile", "cli", "-session-dir", sessionDir, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("inventoryCmd failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionDir, "inventory", "report-cli.json")); err != nil {
		t.Fatalf("cli report not written: %v", err)
	}
	parsed := []IntelProfile{}
	raw, err := os.ReadFile(filepath.Join(sessionDir, "inventory", "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m IntelSessionManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	parsed = m.Profiles
	if !slices.Equal(parsed, []IntelProfile{IntelProfileCLI}) {
		t.Fatalf("session profiles = %v", parsed)
	}
	if err := inventoryCmd([]string{"-root", root, "-profile", "bogus"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

// ---------------------------------------------------------------------------
// Real read-only probe. Set CIDER_INTEL_PROBE_ROOT to a local macOS root.
// ---------------------------------------------------------------------------

func TestIntelProfileReadOnlyProbe(t *testing.T) {
	root := strings.TrimSpace(os.Getenv("CIDER_INTEL_PROBE_ROOT"))
	if root == "" {
		t.Skip("set CIDER_INTEL_PROBE_ROOT to inspect a real read-only macOS root")
	}
	before := snapshotIntelTree(t, root)

	set, err := InspectIntelProfiles(root, IntelProfiles(), IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range set.Profiles {
		rep := &set.Profiles[i]
		t.Logf("profile=%s ready=%v build=%s missing=%v optional_missing=%v unresolved=%d",
			rep.Profile, rep.Ready, rep.Build, rep.Missing, rep.OptionalMissing, len(rep.Unresolved))
	}
	if out := strings.TrimSpace(os.Getenv("CIDER_INTEL_PROBE_OUT")); out != "" {
		raw, err := json.MarshalIndent(set, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	after := snapshotIntelTree(t, root)
	if len(before) != len(after) {
		t.Fatalf("probe changed the root: %d -> %d entries", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("probe modified %q: %q -> %q", rel, want, got)
		}
	}

	cli := findProfileReport(set, IntelProfileCLI)
	if cli == nil || !cli.Ready {
		t.Fatalf("cli profile is not ready on %s: %+v", root, cli)
	}
	services := findProfileReport(set, IntelProfileServices)
	if services == nil || services.Ready {
		t.Fatalf("services profile should report missing launchd/xpcproxy: %+v", services)
	}
	for _, want := range []string{"sbin/launchd", "usr/libexec/xpcproxy"} {
		if !slices.Contains(services.Missing, want) {
			t.Errorf("services missing lacks %q: %v", want, services.Missing)
		}
	}
	display := findProfileReport(set, IntelProfileDisplay)
	if display == nil || display.Ready {
		t.Fatalf("display profile should report missing WindowServer: %+v", display)
	}
	audio := findProfileReport(set, IntelProfileAudio)
	if audio == nil || audio.Ready {
		t.Fatalf("audio profile should report missing coreaudiod: %+v", audio)
	}
	if !slices.Contains(audio.Missing, "usr/sbin/coreaudiod") && !slices.Contains(audio.Missing, "System/Library/CoreServices/coreaudiod") {
		t.Errorf("audio missing lacks coreaudiod: %v", audio.Missing)
	}
}

func findProfileReport(set *IntelProfileSetReport, profile IntelProfile) *IntelProfileReport {
	for i := range set.Profiles {
		if set.Profiles[i].Profile == profile {
			return &set.Profiles[i]
		}
	}
	return nil
}

// The services profile must judge the launchd job database from real build
// evidence, not by requiring a file named after one job. A synthetic root that
// carries the binary cache (even an empty one) and no com.apple.launchd.plist is
// still a ready services root.
func TestIntelProfileServicesUsesLaunchdCache(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileServices)
	if _, err := os.Stat(filepath.Join(root, "System/Library/LaunchDaemons/com.apple.launchd.plist")); !os.IsNotExist(err) {
		t.Fatalf("makeProfileTestRoot unexpectedly created the old same-name plist (err=%v)", err)
	}
	rep, err := InspectIntelProfile(root, IntelProfileServices, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Ready {
		t.Fatalf("services root with a launchd cache is not ready: missing=%v errors=%v", rep.Missing, rep.Errors)
	}
	var found *IntelItemReport
	for i := range rep.Items {
		if rep.Items[i].Name == "launchd_cache" {
			found = &rep.Items[i]
		}
	}
	if found == nil || !found.Valid || !found.Present {
		t.Fatalf("launchd_cache item = %+v", found)
	}
	if rep.ServicesJobs == nil || !rep.ServicesJobs.Complete {
		t.Fatalf("services job database not reconciled as complete: %+v", rep.ServicesJobs)
	}
}

func TestIntelProfileServicesRecoveryNotReady(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileServices)
	if err := os.MkdirAll(filepath.Join(root, "com.apple.recovery.boot"), 0o755); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectIntelProfile(root, IntelProfileServices, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("a Recovery root must not report a complete services profile")
	}
	if !hasInventoryErrorReason(rep.Errors, "launchd_jobs", "recovery_incomplete") {
		t.Fatalf("recovery incompleteness not reported: %+v", rep.Errors)
	}
}

func TestIntelProfileServicesConflictNotReady(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileServices)
	writeServicesProgram(t, root, "/usr/libexec/foo")
	writeServicesProgram(t, root, "/usr/libexec/foo2")
	writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.example.foo.plist": servicesDaemonJob("com.example.foo", "/usr/libexec/foo"),
	}}, true)
	writeJobPlist(t, root, "System/Library/LaunchDaemons/com.example.foo.plist", servicesDaemonJob("com.example.foo", "/usr/libexec/foo2"), false)

	rep, err := InspectIntelProfile(root, IntelProfileServices, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("a conflicting job database must not report a ready services profile")
	}
	if !hasInventoryErrorReason(rep.Errors, "launchd_jobs", "program_mismatch") {
		t.Fatalf("conflict not reported: %+v", rep.Errors)
	}
}

// Both tolerance rules the real 15.8.3 (24H241) root needs: a Mach service claimed
// in both the system and the user domain, and the missing program of an optional
// agent that this root did not install. The profile must stay ready and record the
// findings as warnings, not errors.
func TestIntelProfileServicesToleratedFindingsStayReady(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileServices)
	writeServicesProgram(t, root, "/usr/libexec/daemon")
	daemon := map[string]any{
		"Label":        "com.example.daemon",
		"Program":      "/usr/libexec/daemon",
		"MachServices": map[string]any{"com.example.shared": true},
	}
	agent := map[string]any{
		"Label":        "com.example.agent",
		"Program":      "/usr/libexec/not-installed-agent",
		"MachServices": map[string]any{"com.example.shared": true},
	}
	writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.example.daemon.plist": daemon,
		"/System/Library/LaunchAgents/com.example.agent.plist":   agent,
	}}, true)

	rep, err := InspectIntelProfile(root, IntelProfileServices, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Ready {
		t.Fatalf("a root with only tolerated findings must stay ready: errors=%+v", rep.Errors)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("tolerated findings must not become errors: %+v", rep.Errors)
	}
	if rep.ServicesJobs == nil || !rep.ServicesJobs.Complete {
		t.Fatalf("services job database should be complete: %+v", rep.ServicesJobs)
	}
	if rep.ServicesJobs.Dangling != 1 || rep.ServicesJobs.DuplicateServices == 0 || rep.ServicesJobs.Warnings < 2 {
		t.Fatalf("tolerated findings not counted: %+v", rep.ServicesJobs)
	}
	if !hasIssue(rep.ServicesJobs.Issues, "duplicate_service_cross_domain") || !hasIssue(rep.ServicesJobs.Issues, "dangling_reference") {
		t.Fatalf("tolerated findings not recorded: %v", rep.ServicesJobs.Issues)
	}
}

// A second claim on launchd's own bootstrap namespace stays fatal.
func TestIntelProfileServicesCriticalConflictNotReady(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileServices)
	writeServicesProgram(t, root, "/usr/libexec/one")
	writeServicesProgram(t, root, "/usr/libexec/two")
	one := map[string]any{"Label": "com.example.one", "Program": "/usr/libexec/one", "MachServices": map[string]any{"com.apple.xpc.launchd.domain.system": true}}
	two := map[string]any{"Label": "com.example.two", "Program": "/usr/libexec/two", "MachServices": map[string]any{"com.apple.xpc.launchd.domain.system": true}}
	writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.example.one.plist": one,
		"/System/Library/LaunchDaemons/com.example.two.plist": two,
	}}, true)

	rep, err := InspectIntelProfile(root, IntelProfileServices, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("a bootstrap-critical duplicate must not report a ready services profile")
	}
	if !hasInventoryErrorReason(rep.Errors, "launchd_jobs", "duplicate_service") {
		t.Fatalf("critical conflict not reported: %+v", rep.Errors)
	}
}

func TestIntelProfileServicesNoCacheNotReady(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileServices)
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(intelLaunchdCacheRel))); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectIntelProfile(root, IntelProfileServices, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("a services root without the launchd cache must not be ready")
	}
	if !slices.Contains(rep.Missing, intelLaunchdCacheRel) {
		t.Fatalf("missing launchd cache not listed: %v", rep.Missing)
	}
}

func hasInventoryErrorReason(errs []IntelInventoryError, item, reasonSubstr string) bool {
	for _, e := range errs {
		if e.Item == item && strings.Contains(e.Reason, reasonSubstr) {
			return true
		}
	}
	return false
}

// The launchd database turns into session job entries, minus the agents whose
// hardware backend is absent.
func TestIntelJobEntriesFromLaunchd(t *testing.T) {
	root := t.TempDir()
	writeJobPlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.mobileassetd.plist":  map[string]any{"Label": "com.apple.mobileassetd"},
		"/System/Library/LaunchDaemons/com.apple.foo.plist":           map[string]any{"Label": "com.apple.foo"},
		"/System/Library/LaunchAgents/com.apple.wifi.WiFiAgent.plist": map[string]any{"Label": "com.apple.wifi.WiFiAgent"},
	}}, true)

	entries, warnings := IntelJobEntriesFromLaunchd(root)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	labels := map[string]IntelJobEntry{}
	for _, e := range entries {
		labels[e.Label] = e
	}
	if _, ok := labels["com.apple.mobileassetd"]; !ok {
		t.Errorf("mobileassetd missing from job entries: %v", labels)
	}
	if e, ok := labels["com.apple.foo"]; !ok || e.Kind != "daemon" || !e.Required {
		t.Errorf("foo entry = %+v", e)
	}
	if _, ok := labels["com.apple.wifi.WiFiAgent"]; ok {
		t.Errorf("disabled WiFiAgent should not be a job entry")
	}
}

// A missing launchd database yields an empty list and a warning, never an error.
func TestIntelJobEntriesFromLaunchdMissing(t *testing.T) {
	entries, warnings := IntelJobEntriesFromLaunchd(t.TempDir())
	if len(entries) != 0 || len(warnings) == 0 {
		t.Fatalf("entries=%v warnings=%v", entries, warnings)
	}
}

// The Intel registry turns into the device manifest the session launcher recreates.
func TestIntelDeviceEntriesFromRegistry(t *testing.T) {
	entries := IntelDeviceEntriesFromRegistry()
	if len(entries) == 0 {
		t.Fatal("no device entries")
	}
	byName := map[string]IntelDeviceEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	for _, want := range []string{"platform", "acpi", "display-framebuffer", "display", "gpu-wrangler", "livefs"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("missing device %q: %v", want, entries)
		}
	}
	fb := byName["display-framebuffer"]
	if fb.Properties["width"] != "1440" || fb.Properties["height"] != "900" {
		t.Errorf("framebuffer geometry = %v", fb.Properties)
	}
}

// Populate fills both Jobs and Devices and never leaves them nil.
func TestPopulateIntelSessionManifest(t *testing.T) {
	root := t.TempDir()
	writeJobPlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.foo.plist": map[string]any{"Label": "com.apple.foo"},
	}}, true)
	m := IntelSessionManifest{SourceRoot: root}
	warnings := PopulateIntelSessionManifest(root, &m)
	if m.Jobs == nil || m.Devices == nil {
		t.Fatalf("Jobs/Devices are nil: %+v", m)
	}
	if len(m.Jobs) != 1 || len(m.Devices) == 0 {
		t.Fatalf("jobs=%d devices=%d warnings=%v", len(m.Jobs), len(m.Devices), warnings)
	}
}

// securityd's CSSM_ModuleLoad needs Security.framework's on-disk Resources
// (cssm.mdsinfo); the framework dylib comes from the cache. Both the services
// and display profiles must require the framework directory and cssm.mdsinfo,
// and report the specific missing path when either is absent.
func TestIntelProfileRequiresSecurityFrameworkCSSM(t *testing.T) {
	const (
		fwPath       = "System/Library/Frameworks/Security.framework"
		mdsInfoPath  = fwPath + "/Versions/A/Resources/cssm.mdsinfo"
	)
	for _, profile := range []IntelProfile{IntelProfileServices, IntelProfileDisplay} {
		t.Run(string(profile), func(t *testing.T) {
			// The spec lists both items as required, by name.
			if item := profileItemByName(t, profile, "security_framework"); item.Kind != IntelItemDirectory || item.Paths[0] != "/"+fwPath {
				t.Fatalf("security_framework item = %+v", item)
			}
			if item := profileItemByName(t, profile, "cssm_mdsinfo"); item.Kind != IntelItemData || item.Paths[0] != "/"+mdsInfoPath {
				t.Fatalf("cssm_mdsinfo item = %+v", item)
			}

			root := makeProfileTestRoot(t, profile)
			rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Ready || len(rep.Missing) != 0 {
				t.Fatalf("%s root with Security.framework not ready: missing=%v errors=%v", profile, rep.Missing, rep.Errors)
			}

			// Remove cssm.mdsinfo only: the framework dir stays, the CSSM resource is missing.
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(mdsInfoPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without cssm.mdsinfo", profile)
			}
			if !slices.Contains(rep.Missing, mdsInfoPath) {
				t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, mdsInfoPath)
			}

			// Remove the whole Security.framework dir: both items are missing.
			if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(fwPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without Security.framework", profile)
			}
			for _, want := range []string{fwPath, mdsInfoPath} {
				if !slices.Contains(rep.Missing, want) {
					t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, want)
				}
			}
		})
	}
}

// CFBundle's Apple-localizations path (triggered by a bundle Info.plist with
// _CFBundleUseAppleLocalizations, e.g. systemstatusd and opendirectoryd) calls
// CFBundleCreate on /System/Library/Frameworks/CoreFoundation.framework and
// passes the result on without a NULL check; without the on-disk Info.plist
// daemons crash in __CFGetNonObjCTypeID. Both the services and display
// profiles must require the framework directory and its Info.plist, and report
// the specific missing path when either is absent.
func TestIntelProfileRequiresCoreFoundationFramework(t *testing.T) {
	const (
		fwPath    = "System/Library/Frameworks/CoreFoundation.framework"
		plistPath = fwPath + "/Versions/A/Resources/Info.plist"
	)
	for _, profile := range []IntelProfile{IntelProfileServices, IntelProfileDisplay} {
		t.Run(string(profile), func(t *testing.T) {
			if item := profileItemByName(t, profile, "corefoundation_framework"); item.Kind != IntelItemDirectory || item.Paths[0] != "/"+fwPath {
				t.Fatalf("corefoundation_framework item = %+v", item)
			}
			if item := profileItemByName(t, profile, "corefoundation_info_plist"); item.Kind != IntelItemData || item.Paths[0] != "/"+plistPath {
				t.Fatalf("corefoundation_info_plist item = %+v", item)
			}

			root := makeProfileTestRoot(t, profile)
			rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Ready || len(rep.Missing) != 0 {
				t.Fatalf("%s root with CoreFoundation.framework not ready: missing=%v errors=%v", profile, rep.Missing, rep.Errors)
			}

			// Remove only the Info.plist: the directory stays, the CFBundle resource is missing.
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(plistPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without CoreFoundation Info.plist", profile)
			}
			if !slices.Contains(rep.Missing, plistPath) {
				t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, plistPath)
			}

			// Remove the whole framework directory: both items are missing.
			if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(fwPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without CoreFoundation.framework", profile)
			}
			for _, want := range []string{fwPath, plistPath} {
				if !slices.Contains(rep.Missing, want) {
					t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, want)
				}
			}
		})
	}
}

// WindowServer and CoreServicesInternal block in DiskArbitration's mach_msg
// lookup waiting for com.apple.diskarbitrationd; without
// /usr/libexec/diskarbitrationd launchd cannot start the daemon and
// WindowServer never reaches its windowserver check-in. Both the services and
// display profiles must require the daemon binary, the framework directory and
// its on-disk Info.plist, and report the missing path when absent.
func TestIntelProfileRequiresDiskArbitration(t *testing.T) {
	const (
		daemonPath = "usr/libexec/diskarbitrationd"
		fwPath     = "System/Library/Frameworks/DiskArbitration.framework"
		plistPath  = fwPath + "/Versions/A/Resources/Info.plist"
	)
	for _, profile := range []IntelProfile{IntelProfileServices, IntelProfileDisplay} {
		t.Run(string(profile), func(t *testing.T) {
			if item := profileItemByName(t, profile, "diskarbitrationd"); item.Kind != IntelItemExecutable || item.Paths[0] != "/"+daemonPath {
				t.Fatalf("diskarbitrationd item = %+v", item)
			}
			if item := profileItemByName(t, profile, "diskarbitration_framework"); item.Kind != IntelItemDirectory || item.Paths[0] != "/"+fwPath {
				t.Fatalf("diskarbitration_framework item = %+v", item)
			}
			if item := profileItemByName(t, profile, "diskarbitration_info_plist"); item.Kind != IntelItemData || item.Paths[0] != "/"+plistPath {
				t.Fatalf("diskarbitration_info_plist item = %+v", item)
			}

			root := makeProfileTestRoot(t, profile)
			rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Ready || len(rep.Missing) != 0 {
				t.Fatalf("%s root with DiskArbitration materials not ready: missing=%v errors=%v", profile, rep.Missing, rep.Errors)
			}

			// Remove the daemon binary only: launchd cannot spawn diskarbitrationd.
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(daemonPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without diskarbitrationd", profile)
			}
			if !slices.Contains(rep.Missing, daemonPath) {
				t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, daemonPath)
			}

			// Remove the framework Info.plist: the directory stays, the CFBundle resource is missing.
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(plistPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without DiskArbitration Info.plist", profile)
			}
			if !slices.Contains(rep.Missing, plistPath) {
				t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, plistPath)
			}

			// Remove the whole framework directory: both framework items are missing.
			if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(fwPath))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without DiskArbitration.framework", profile)
			}
			for _, want := range []string{fwPath, plistPath} {
				if !slices.Contains(rep.Missing, want) {
					t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, want)
				}
			}
		})
	}
}

// opendirectoryd builds CF date/number formatters from ICU data; without
// /usr/share/icu/icudt76l.dat CoreFoundation crashes in
// _CFDateFormatterSetFormat/__CreateCFDateFormatter, opendirectoryd dies, and
// WindowServer's synchronous directory-service queries never answer. Both the
// services and display profiles must require the ICU directory and data files.
func TestIntelProfileRequiresICUTables(t *testing.T) {
	const (
		icuDir = "usr/share/icu"
		icuDat = icuDir + "/icudt76l.dat"
		icuTz  = icuDir + "/icutzformat.txt"
	)
	for _, profile := range []IntelProfile{IntelProfileServices, IntelProfileDisplay} {
		t.Run(string(profile), func(t *testing.T) {
			if item := profileItemByName(t, profile, "icu_data_dir"); item.Kind != IntelItemDirectory || item.Paths[0] != "/"+icuDir {
				t.Fatalf("icu_data_dir item = %+v", item)
			}
			if item := profileItemByName(t, profile, "icu_dat"); item.Kind != IntelItemData || item.Paths[0] != "/"+icuDat {
				t.Fatalf("icu_dat item = %+v", item)
			}
			if item := profileItemByName(t, profile, "icu_tzformat"); item.Kind != IntelItemData || item.Paths[0] != "/"+icuTz {
				t.Fatalf("icu_tzformat item = %+v", item)
			}

			root := makeProfileTestRoot(t, profile)
			rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Ready || len(rep.Missing) != 0 {
				t.Fatalf("%s root with ICU not ready: missing=%v errors=%v", profile, rep.Missing, rep.Errors)
			}

			if err := os.Remove(filepath.Join(root, filepath.FromSlash(icuDat))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without icudt76l.dat", profile)
			}
			if !slices.Contains(rep.Missing, icuDat) {
				t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, icuDat)
			}

			if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(icuDir))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without /usr/share/icu", profile)
			}
			for _, want := range []string{icuDir, icuDat, icuTz} {
				if !slices.Contains(rep.Missing, want) {
					t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, want)
				}
			}
		})
	}
}

// WindowServer's HIDPreferences client blocks on com.apple.hidpreferenceshelper,
// served by /usr/libexec/hidd (run as _hidd). The services and display profiles
// must require the daemon binary and report its exact path when it is missing.
func TestIntelProfileRequiresHiddDaemon(t *testing.T) {
	const hiddRel = "usr/libexec/hidd"
	for _, profile := range []IntelProfile{IntelProfileServices, IntelProfileDisplay} {
		t.Run(string(profile), func(t *testing.T) {
			item := profileItemByName(t, profile, "hidd")
			if item.Kind != IntelItemExecutable || len(item.Paths) == 0 || item.Paths[0] != "/"+hiddRel {
				t.Fatalf("hidd item = %+v", item)
			}
			root := makeProfileTestRoot(t, profile)
			rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Ready || len(rep.Missing) != 0 {
				t.Fatalf("%s root with hidd not ready: missing=%v errors=%v", profile, rep.Missing, rep.Errors)
			}
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(hiddRel))); err != nil {
				t.Fatal(err)
			}
			rep, err = InspectIntelProfile(root, profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Ready {
				t.Fatalf("%s root still ready without hidd", profile)
			}
			if !slices.Contains(rep.Missing, hiddRel) {
				t.Fatalf("%s missing = %v, want %q", profile, rep.Missing, hiddRel)
			}
		})
	}
}
