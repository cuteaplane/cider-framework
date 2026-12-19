// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blacktop/go-plist"
)

// makeLoginwindowSession returns (source, session, cachePlist, diskJobPlist)
// with a com.apple.loginwindow job in both the binary job cache and the on-disk
// XML plist of the session root, matching the real launchd layout.
func makeLoginwindowSession(t *testing.T) (src, sess, cachePath, diskJobPath string) {
	t.Helper()
	src = makePrepareSource(t)
	sess = makePrepareSession(t)
	root := filepath.Join(sess, "root")
	job := func() map[string]any {
		return map[string]any{
			"Label":            "com.apple.loginwindow",
			"ProgramArguments": []any{"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow", "console", "root"},
			"MachServices":     map[string]any{"com.apple.loginwindow": true},
		}
	}
	cachePath = writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{
		"LaunchDaemons": map[string]any{
			intelLoginwindowJobPath:                               job(),
			"/System/Library/LaunchDaemons/com.apple.other.plist": map[string]any{"Label": "com.apple.other"},
		},
	}, true)
	diskJobPath = writeJobPlist(t, root, "System/Library/LaunchDaemons/com.apple.loginwindow.plist", job(), false)
	// A copy of the on-disk job in the read-only source must never change.
	writeJobPlist(t, src, "System/Library/LaunchDaemons/com.apple.loginwindow.plist", job(), false)
	return src, sess, cachePath, diskJobPath
}

func decodeJobFromCache(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("bplist00")) {
		t.Fatalf("%s is no longer a binary plist", path)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	daemons, _ := doc["LaunchDaemons"].(map[string]any)
	if daemons == nil {
		t.Fatalf("%s has no LaunchDaemons", path)
	}
	job, _ := daemons[intelLoginwindowJobPath].(map[string]any)
	if job == nil {
		t.Fatalf("%s has no loginwindow job", path)
	}
	return job
}

func decodeDiskJob(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(raw, []byte("bplist00")) || !bytes.Contains(raw, []byte("<?xml")) {
		t.Fatalf("%s is no longer an XML plist", path)
	}
	var job map[string]any
	if _, err := plist.Unmarshal(raw, &job); err != nil {
		t.Fatal(err)
	}
	return job
}

func jobArgsAsStrings(v any) []string {
	args, _ := v.([]any)
	out := make([]string, 0, len(args))
	for _, a := range args {
		s, _ := a.(string)
		out = append(out, s)
	}
	return out
}

func writeFakeSessionBinary(t *testing.T, data []byte) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cider-session")
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestPrepareSessionWithoutLoginwindowBinLeavesJobUnchanged(t *testing.T) {
	src, sess, cachePath, diskJobPath := makeLoginwindowSession(t)
	beforeSrc := snapshotIntelTree(t, src)
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("prepare-session: %v", err)
	}
	sessRoot := filepath.Join(sess, "root")
	if _, err := os.Lstat(filepath.Join(sessRoot, filepath.FromSlash(intelSessionProgramRel))); !os.IsNotExist(err) {
		t.Fatalf("session program should not be created without -loginwindow-bin: %v", err)
	}
	for _, path := range []string{cachePath, diskJobPath} {
		var job map[string]any
		if path == cachePath {
			job = decodeJobFromCache(t, path)
		} else {
			job = decodeDiskJob(t, path)
		}
		args := jobArgsAsStrings(job["ProgramArguments"])
		if len(args) < 2 || args[0] != "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow" {
			t.Fatalf("%s loginwindow args were modified: %v", path, args)
		}
	}
	snapshotSame(t, beforeSrc, snapshotIntelTree(t, src))
}

func TestPrepareSessionLoginwindowBinRewritesBothRepresentations(t *testing.T) {
	src, sess, cachePath, diskJobPath := makeLoginwindowSession(t)
	beforeSrc := snapshotIntelTree(t, src)
	binData := []byte("\xcf\xfa\xed\xfe fake session program payload")
	bin := writeFakeSessionBinary(t, binData)

	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess, "-expect-build", testProductBuild,
		"-loginwindow-bin", bin,
	}); err != nil {
		t.Fatalf("prepare-session -loginwindow-bin: %v", err)
	}
	sessRoot := filepath.Join(sess, "root")
	dest := filepath.Join(sessRoot, filepath.FromSlash(intelSessionProgramRel))
	st, err := os.Lstat(dest)
	if err != nil {
		t.Fatalf("session program not copied: %v", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0o755 {
		t.Fatalf("session program mode = %v, want regular 0755", st.Mode())
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, binData) {
		t.Fatalf("session program content differs from input")
	}

	program := "/" + intelSessionProgramRel
	wantArgs := []string{program, "console", "root"}
	for _, tc := range []struct {
		name string
		job  map[string]any
	}{
		{"launchd cache", decodeJobFromCache(t, cachePath)},
		{"on-disk plist", decodeDiskJob(t, diskJobPath)},
	} {
		if tc.job["Program"] != program {
			t.Errorf("%s Program = %v, want %q", tc.name, tc.job["Program"], program)
		}
		if args := jobArgsAsStrings(tc.job["ProgramArguments"]); !slices.Equal(args, wantArgs) {
			t.Errorf("%s ProgramArguments = %v, want %v", tc.name, args, wantArgs)
		}
	}
	// Other jobs in the cache are left alone.
	raw, _ := os.ReadFile(cachePath)
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	daemons, _ := doc["LaunchDaemons"].(map[string]any)
	other, _ := daemons["/System/Library/LaunchDaemons/com.apple.other.plist"].(map[string]any)
	if other == nil || other["Label"] != "com.apple.other" {
		t.Fatalf("unrelated cache job was altered: %v", other)
	}
	for _, path := range []string{cachePath, diskJobPath} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o444 != 0o444 {
			t.Errorf("%s mode = %04o, want readable", path, st.Mode().Perm())
		}
	}
	// The read-only source root, including its own loginwindow plist, is untouched.
	snapshotSame(t, beforeSrc, snapshotIntelTree(t, src))
}

func TestPrepareSessionLoginwindowBinCustomUser(t *testing.T) {
	src, sess, cachePath, diskJobPath := makeLoginwindowSession(t)
	bin := writeFakeSessionBinary(t, []byte("session-program"))
	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess,
		"-loginwindow-bin", bin, "-loginwindow-user", "darwin",
	}); err != nil {
		t.Fatalf("prepare-session custom user: %v", err)
	}
	wantArgs := []string{"/" + intelSessionProgramRel, "console", "darwin"}
	for name, job := range map[string]map[string]any{
		"cache": decodeJobFromCache(t, cachePath),
		"disk":  decodeDiskJob(t, diskJobPath),
	} {
		if args := jobArgsAsStrings(job["ProgramArguments"]); !slices.Equal(args, wantArgs) {
			t.Errorf("%s ProgramArguments = %v, want %v", name, args, wantArgs)
		}
	}
}

func TestPrepareSessionLoginwindowBinValidation(t *testing.T) {
	// -loginwindow-user without -loginwindow-bin is refused.
	if err := prepareSessionCmd([]string{
		"-root", t.TempDir(), "-session-dir", filepath.Join(t.TempDir(), "s"), "-loginwindow-user", "darwin",
	}); err == nil {
		t.Fatal("-loginwindow-user accepted without -loginwindow-bin")
	}
	// Invalid user names are refused.
	bin := writeFakeSessionBinary(t, []byte("x"))
	for _, user := range []string{"../root", "a b", "a/b", ""} {
		if user == "" {
			continue
		}
		src, sess, _, _ := makeLoginwindowSession(t)
		err := prepareSessionCmd([]string{
			"-root", src, "-session-dir", sess, "-loginwindow-bin", bin, "-loginwindow-user", user,
		})
		if err == nil {
			t.Errorf("invalid user %q accepted", user)
		}
	}
	// Missing binary is refused before writing anything into the session.
	src, sess, _, _ := makeLoginwindowSession(t)
	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess, "-loginwindow-bin", filepath.Join(t.TempDir(), "absent"),
	}); err == nil {
		t.Fatal("missing session binary accepted")
	}
	if _, err := os.Lstat(filepath.Join(sess, "root", filepath.FromSlash(intelSessionProgramRel))); !os.IsNotExist(err) {
		t.Fatalf("program copied despite missing input: %v", err)
	}
	// A cache without the loginwindow job is refused and leaves no program.
	src, sess, _, _ = makeLoginwindowSession(t)
	cachePath := filepath.Join(sess, "root", filepath.FromSlash(intelLaunchdCacheRel))
	if err := os.Chmod(cachePath, 0o644); err != nil {
		t.Fatal(err)
	}
	writeJobPlist(t, filepath.Join(sess, "root"), intelLaunchdCacheRel, map[string]any{"LaunchDaemons": map[string]any{}}, true)
	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess, "-loginwindow-bin", bin,
	}); err == nil {
		t.Fatal("cache without loginwindow job accepted")
	}
	if _, err := os.Lstat(filepath.Join(sess, "root", filepath.FromSlash(intelSessionProgramRel))); !os.IsNotExist(err) {
		t.Fatalf("program copied despite missing loginwindow job: %v", err)
	}
}

func TestPrepareSessionLoginwindowBinRejectsSymlinks(t *testing.T) {
	// 1. The on-disk loginwindow plist is a symlink pointing outside the session.
	t.Run("job file symlink", func(t *testing.T) {
		src, sess, _, diskJobPath := makeLoginwindowSession(t)
		outside := writeFakeSessionBinary(t, []byte("original outside job"))
		if err := os.Remove(diskJobPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, diskJobPath); err != nil {
			t.Fatal(err)
		}
		beforeOutside, _ := os.ReadFile(outside)
		if err := prepareSessionCmd([]string{
			"-root", src, "-session-dir", sess, "-loginwindow-bin", writeFakeSessionBinary(t, []byte("x")),
		}); err == nil {
			t.Fatal("symlinked loginwindow plist accepted")
		}
		afterOutside, _ := os.ReadFile(outside)
		if !bytes.Equal(beforeOutside, afterOutside) {
			t.Fatalf("write escaped through symlink")
		}
	})
	// 2. A destination directory on the program path is a symlink to outside.
	t.Run("program dir symlink", func(t *testing.T) {
		src, sess, _, _ := makeLoginwindowSession(t)
		outside := t.TempDir()
		libDir := filepath.Join(sess, "root", "Library")
		if err := os.MkdirAll(libDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(libDir, "Application Support")); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{
			"-root", src, "-session-dir", sess, "-loginwindow-bin", writeFakeSessionBinary(t, []byte("x")),
		}); err == nil {
			t.Fatal("symlinked program directory accepted")
		}
		if _, err := os.Stat(filepath.Join(outside, "Cider", "loginwindow")); !os.IsNotExist(err) {
			t.Fatalf("program escaped through symlinked directory: %v", err)
		}
	})
	// 3. The program path itself is a symlink.
	t.Run("program dest symlink", func(t *testing.T) {
		src, sess, _, _ := makeLoginwindowSession(t)
		outside := writeFakeSessionBinary(t, []byte("outside"))
		dir := filepath.Join(sess, "root", filepath.FromSlash(filepath.Dir(intelSessionProgramRel)))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "loginwindow")); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{
			"-root", src, "-session-dir", sess, "-loginwindow-bin", writeFakeSessionBinary(t, []byte("x")),
		}); err == nil {
			t.Fatal("symlinked program destination accepted")
		}
		if got, _ := os.ReadFile(outside); string(got) != "outside" {
			t.Fatalf("outside program overwritten: %q", got)
		}
	})
}

// prepare-session -prune-missing-programs drops a registered job whose program
// is absent from both the session and source roots while keeping jobs whose
// program exists in the session copy (the loginwindow binary).
func TestPrepareSessionPruneMissingProgramsFlag(t *testing.T) {
	src, sess, cachePath, _ := makeLoginwindowSession(t)
	root := filepath.Join(sess, "root")
	writeTestFileAt(t, root, "System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow", []byte("x"))

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	missing := map[string]any{"Label": "com.apple.missing", "Program": "/usr/libexec/missing"}
	lds["/System/Library/LaunchDaemons/com.apple.missing.plist"] = missing
	writeJobPlist(t, root, intelLaunchdCacheRel, doc, true)
	writeJobPlist(t, root, "System/Library/LaunchDaemons/com.apple.missing.plist", missing, false)

	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess, "-expect-build", testProductBuild,
		"-prune-missing-programs",
	}); err != nil {
		t.Fatalf("prepare-session -prune-missing-programs: %v", err)
	}
	raw, err = os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	doc = nil
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds = doc["LaunchDaemons"].(map[string]any)
	if lds["/System/Library/LaunchDaemons/com.apple.missing.plist"] != nil {
		t.Errorf("missing-program job survived prune: %v", lds)
	}
	if lds[intelLoginwindowJobPath] == nil {
		t.Errorf("loginwindow job with a present program was pruned: %v", lds)
	}
	if _, err := os.Stat(filepath.Join(root, "System/Library/LaunchDaemons/com.apple.missing.plist")); !os.IsNotExist(err) {
		t.Errorf("on-disk missing job plist survived: %v", err)
	}
}
