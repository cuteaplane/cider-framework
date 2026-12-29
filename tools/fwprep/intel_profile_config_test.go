// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makePrepareSource builds a minimal read-only Intel source root: a build-number
// SystemVersion plus a kernel the registry version is read from.
func makePrepareSource(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeTestSystemVersion(t, root, nil)
	kern := filepath.Join(root, "System/Library/Kernels/kernel")
	if err := os.MkdirAll(filepath.Dir(kern), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("junk Darwin Kernel Version 25.6.0: Sat Nov 1 2025/RELEASE_X86_64 more\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// makePrepareSession builds a private (0700) session directory with a writable
// root/ copy that already carries SystemVersion, the kernel and a launchd cache.
func makePrepareSession(t *testing.T) string {
	t.Helper()
	sess := filepath.Join(t.TempDir(), "session")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sess, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestSystemVersion(t, root, nil)
	kern := filepath.Join(root, "System/Library/Kernels/kernel")
	if err := os.MkdirAll(filepath.Dir(kern), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("junk Darwin Kernel Version 25.6.0: Sat Nov 1 2025/RELEASE_X86_64 more\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{"LaunchDaemons": map[string]any{}}, true)
	return sess
}

func snapshotSame(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("tree gained/lost entries: %d -> %d", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("entry %q changed: %q -> %q", rel, want, got)
		}
	}
}

func TestPrepareIntelSessionSuccess(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("prepare-session failed: %v", err)
	}

	sessRoot := filepath.Join(sess, "root")
	idroid := filepath.Join(sessRoot, filepath.FromSlash(registryDir))
	for _, name := range []string{identityFile, registryFile, registryStamp} {
		if _, err := os.Stat(filepath.Join(idroid, name)); err != nil {
			t.Fatalf("missing prepared %s: %v", name, err)
		}
	}
	if _, err := readRegistry(filepath.Join(idroid, registryFile)); err != nil {
		t.Fatalf("prepared registry.bin does not parse: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(sessRoot, ciderPreparedMarker))
	if err != nil {
		t.Fatalf("completion marker missing: %v", err)
	}
	var marker ciderPreparedMarkerFile
	if err := json.Unmarshal(raw, &marker); err != nil {
		t.Fatalf("marker is not JSON: %v", err)
	}
	if marker.Build != testProductBuild {
		t.Errorf("marker build = %q", marker.Build)
	}
	if marker.RegistryStamp != strings.TrimSpace(intelRegistryVersion) {
		t.Errorf("marker stamp = %q", marker.RegistryStamp)
	}
	if len(marker.Files) != 5 {
		t.Errorf("marker should digest identity, platform, registry, stamp and jobs-diff: %v", marker.Files)
	}

	jraw, err := os.ReadFile(filepath.Join(sess, "inventory", "jobs-diff.json"))
	if err != nil {
		t.Fatalf("jobs-diff manifest missing: %v", err)
	}
	var pj IntelPreparedJobs
	if err := json.Unmarshal(jraw, &pj); err != nil {
		t.Fatalf("jobs-diff is not JSON: %v", err)
	}
	if pj.SchemaVersion != prepareSessionSchemaVersion || pj.Version != intelJobsVersion {
		t.Errorf("jobs-diff header = %+v", pj)
	}

	assertNoPrepareTemp(t, sess)
	snapshotSame(t, before, snapshotIntelTree(t, src))
}

// An existing mac-7 Intel session has the correct platform but wrong
// volume names. Its registry and stamp must be replaced together.
func TestPrepareIntelSessionMigratesLegacyMedia(t *testing.T) {
	src, session := makePrepareSource(t), makePrepareSession(t)
	args := []string{"-root", src, "-session-dir", session}
	if err := prepareSessionCmd(args); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(session, "root", registryDir)
	reg := buildIntelRegistry("")
	media := intelMediaForBSDName(reg, "disk1s3")
	if len(media) != 1 {
		t.Fatal("missing Intel Preboot medium")
	}
	media[0].props.set("BSD Name", vStr("disk0s1s3"))
	if err := writeRegistryAndStamp(dir, nodeValue(reg), "mac-7\n"); err != nil {
		t.Fatal(err)
	}
	if err := prepareSessionCmd(args); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, registryFile))
	if err != nil || !strings.Contains(string(got), "disk1s3") || strings.Contains(string(got), "disk0s1s3") {
		t.Fatalf("Preboot registry not refreshed, err=%v", err)
	}
	if stamp, err := os.ReadFile(filepath.Join(dir, registryStamp)); err != nil || string(stamp) != intelRegistryVersion {
		t.Fatalf("Intel stamp = %q, err=%v", stamp, err)
	}
}

// PrepareIntelSession must pre-create the standard mount points and log directories
// inside the writable session root copy -- and only there, never in the read-only
// source root. launchd's boot tasks depend on these existing before boot.
func TestPrepareIntelSessionSkeletonDirs(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("prepare-session failed: %v", err)
	}

	sessRoot := filepath.Join(sess, "root")
	for _, rel := range intelSessionSkeletonDirs {
		fi, err := os.Stat(filepath.Join(sessRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("session root missing %s: %v", rel, err)
			continue
		}
		if !fi.IsDir() {
			t.Errorf("session skeleton %s is not a directory", rel)
		}
		// The read-only source root must not gain the directory.
		if _, err := os.Lstat(filepath.Join(src, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("read-only source root was modified: %s exists (err=%v)", rel, err)
		}
		if !withinIntelPath(sessRoot, filepath.Join(sessRoot, filepath.FromSlash(rel))) {
			t.Errorf("session skeleton %s is not under the session root", rel)
		}
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))
}

// PrepareIntelSession must drop the SEP-only data-protection boot-task shim
// (usr/libexec/init_data_protection -> seputil) on the Intel guest so launchd
// skips the N/A task, while leaving real seputil and any genuine x86_64 program
// untouched, and never touching the read-only source root.
func TestPrepareIntelSessionDropsSEPBootTask(t *testing.T) {
	t.Run("drops_seputil_symlink", func(t *testing.T) {
		src := makePrepareSource(t)
		sess := makePrepareSession(t)
		before := snapshotIntelTree(t, src)

		libexec := filepath.Join(sess, "root", "usr", "libexec")
		if err := os.MkdirAll(libexec, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(libexec, "seputil"), []byte("arm64e"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("seputil", filepath.Join(libexec, "init_data_protection")); err != nil {
			t.Fatal(err)
		}

		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
			t.Fatalf("prepare-session failed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(libexec, "init_data_protection")); !os.IsNotExist(err) {
			t.Errorf("SEP boot-task shim was not removed (err=%v)", err)
		}
		if _, err := os.Stat(filepath.Join(libexec, "seputil")); err != nil {
			t.Errorf("real seputil must be left in place: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(src, "usr/libexec/init_data_protection")); !os.IsNotExist(err) {
			t.Errorf("read-only source root was modified")
		}
		snapshotSame(t, before, snapshotIntelTree(t, src))
	})

	t.Run("keeps_regular_program", func(t *testing.T) {
		src := makePrepareSource(t)
		sess := makePrepareSession(t)
		libexec := filepath.Join(sess, "root", "usr", "libexec")
		if err := os.MkdirAll(libexec, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(libexec, "init_data_protection"), []byte("x86_64"), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
			t.Fatalf("prepare-session failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(libexec, "init_data_protection")); err != nil {
			t.Errorf("a regular init_data_protection must be left untouched: %v", err)
		}
	})
}

// PrepareIntelSession must seed the public directory-service skeleton and the
// stock account tables so opendirectoryd can answer getpwuid for the identities
// launchd jobs name, while never writing into the read-only source root.
func TestPrepareIntelSessionSeedsDirectoryServiceIdentity(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("prepare-session failed: %v", err)
	}
	sessRoot := filepath.Join(sess, "root")

	for _, rel := range []string{
		"private/var/db/dslocal/nodes/Default/users",
		"private/var/db/dslocal/nodes/Default/groups",
		"System/Library/OpenDirectory/DynamicData",
		"private/var/db/hidd",
	} {
		fi, err := os.Stat(filepath.Join(sessRoot, filepath.FromSlash(rel)))
		if err != nil || !fi.IsDir() {
			t.Fatalf("session root missing directory-service dir %s: %v", rel, err)
		}
	}

	cases := []struct {
		rel  string
		want []string
	}{
		{intelPasswdRel, []string{"root:*:0:0:", "_screensaver:*:203:203:Screensaver:/var/empty:/usr/bin/false", "_windowserver:*:88:88:", "_hidd:*:261:261:HID Service User:/var/db/hidd:/usr/bin/false"}},
		{intelGroupRel, []string{"wheel:*:0:root", "_screensaver:*:203:", "_windowserver:*:88:", "_hidd:*:261:"}},
		{intelMasterPasswdRel, []string{"root:*:0:0::0:0:System Administrator:/var/root:/bin/sh", "_screensaver:*:203:203::0:0:Screensaver:/var/empty:/usr/bin/false", "_windowserver:*:88:88::0:0:WindowServer:/var/empty:/usr/bin/false"}},
	}
	for _, c := range cases {
		p := filepath.Join(sessRoot, filepath.FromSlash(c.rel))
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("missing account table %s: %v", c.rel, err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %04o, want 0644", c.rel, fi.Mode().Perm())
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s missing %q:\n%s", c.rel, want, b)
			}
		}
	}

	// secinitd looks up uid 203 through opendirectoryd's dslocal node, so the
	// session must carry the matching user record, not only the flat passwd line.
	recPath := filepath.Join(sessRoot, "private/var/db/dslocal/nodes/Default/users/_screensaver.plist")
	if fi, err := os.Stat(recPath); err != nil {
		t.Fatalf("missing _screensaver dslocal record: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("_screensaver record mode = %04o, want 0600", fi.Mode().Perm())
	}

	// None of it may appear in the read-only source root.
	for _, rel := range []string{intelPasswdRel, intelGroupRel, intelMasterPasswdRel, "private/var/db/dslocal", "System/Library/OpenDirectory/DynamicData", "private/var/db/hidd"} {
		if _, err := os.Lstat(filepath.Join(src, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("read-only source root was modified: %s exists (err=%v)", rel, err)
		}
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))
}

// An existing account table must be preserved verbatim: a prepared session that
// already carries a richer table is not overwritten.
func TestPrepareIntelSessionKeepsExistingAccounts(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	etc := filepath.Join(sess, "root", "private", "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	const custom = "custom_user:*:1234:1234:Custom:/var/custom:/bin/sh\n"
	if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
		t.Fatalf("prepare-session failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(etc, "passwd"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != custom {
		t.Fatalf("existing passwd was rewritten:\n%s", got)
	}
}

// A symlinked account table must be refused, so a prepared write can never be
// redirected out of the session root.
func TestPrepareIntelSessionRejectsSymlinkedAccounts(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	etc := filepath.Join(sess, "root", "private", "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside-passwd")
	if err := os.WriteFile(outside, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(etc, "passwd")); err != nil {
		t.Fatal(err)
	}
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
		t.Fatal("prepare-session accepted a symlinked account table")
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "x\n" {
		t.Fatalf("outside file changed through symlink: %q %v", b, err)
	}
}

func assertNoPrepareTemp(t *testing.T, sess string) {
	t.Helper()
	entries, err := os.ReadDir(sess)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cider-prepare-") {
			t.Fatalf("temporary prepare directory left behind: %s", e.Name())
		}
	}
}

func TestPrepareIntelSessionRejects(t *testing.T) {
	src := makePrepareSource(t)

	t.Run("session_inside_root", func(t *testing.T) {
		sess := filepath.Join(src, "sess")
		if err := os.Mkdir(sess, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
			t.Fatal("a session directory inside the read-only root was accepted")
		}
	})
	t.Run("session_equals_root", func(t *testing.T) {
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", src}); err == nil {
			t.Fatal("the read-only root accepted as a session directory")
		}
	})
	t.Run("not_private", func(t *testing.T) {
		sess := makePrepareSession(t)
		if err := os.Chmod(sess, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
			t.Fatal("a group/other-readable session directory was accepted")
		}
	})
	t.Run("symlinked_session", func(t *testing.T) {
		sess := makePrepareSession(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(sess, link); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", link}); err == nil {
			t.Fatal("a symlinked session directory was accepted")
		}
	})
	t.Run("missing_root_copy", func(t *testing.T) {
		sess := makePrepareSession(t)
		if err := os.RemoveAll(filepath.Join(sess, "root")); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
			t.Fatal("a session without a root/ copy was accepted")
		}
	})
	t.Run("build_mismatch", func(t *testing.T) {
		sess := makePrepareSession(t)
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", "25Z9999"}); err == nil {
			t.Fatal("a wrong -expect-build was accepted")
		}
	})
}

// A failure during the commit phase must leave no temp dir, no completion marker
// and the read-only source byte-for-byte unchanged.
func TestPrepareIntelSessionFailureCleansUp(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	// Turn System/Library/Caches into a symlink so the per-component commit walk
	// refuses to descend, forcing a post-generation failure.
	caches := filepath.Join(sess, "root", "System/Library/Caches")
	outside := filepath.Join(t.TempDir(), "outside-caches")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, caches); err != nil {
		t.Fatal(err)
	}

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err == nil {
		t.Fatal("commit through a symlinked Caches directory was accepted")
	}
	assertNoPrepareTemp(t, sess)
	if _, err := os.Stat(filepath.Join(sess, "root", ciderPreparedMarker)); !os.IsNotExist(err) {
		t.Fatalf("a completion marker survived a failed prepare: %v", err)
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))
}
