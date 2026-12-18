// SPDX-License-Identifier: GPL-3.0-or-later

// Cider Framework Intel session program (prepare-session --loginwindow-bin).
//
// The open-source session program takes loginwindow's place so launchd runs it
// as com.apple.loginwindow and turns a domain into a graphical session. launchd
// lets only com.apple.loginwindow do that, so the program must be recorded in
// both of the job's representations in the writable session root:
//   - System/Library/xpc/launchd.plist (binary job cache launchd boots from)
//   - System/Library/LaunchDaemons/com.apple.loginwindow.plist (on-disk XML)
//
// Logic follows ref-apfelkern (GPL-3.0-or-later) tools/fwprep/intel_session.go:
// the program path is /<intelSessionProgramRel>, the job gets Program and
// ProgramArguments [program, "console", user], and the rewritten plists are made
// read-only. Implemented independently here for Cider's session layout. Only the
// private writable session root is written; every path is traversed without
// following symlinks, and the source root is never touched.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/blacktop/go-plist"
)

const (
	// intelSessionProgramRel is where the session program is copied inside the
	// session root. The base name stays "loginwindow" because WindowServer takes
	// its LaunchServices session only from the check-in of a program with that
	// name.
	intelSessionProgramRel = "Library/Application Support/Cider/loginwindow"

	// intelLoginwindowJobPath is the job's path inside the launchd job cache
	// (keys are guest-absolute paths) and the corresponding on-disk plist.
	intelLoginwindowJobPath = "/System/Library/LaunchDaemons/com.apple.loginwindow.plist"

	// intelLoginwindowDefaultUser is the console user handed to the session
	// program ("console <user>"). The public account table prepared in the
	// session carries root as its console-capable account.
	intelLoginwindowDefaultUser = "root"
)

var intelSessionUserPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// sessionJobArgs returns the ProgramArguments for a loginwindow session job:
// [program, "console", user].
func sessionJobArgs(program, user string) []any {
	return []any{program, "console", user}
}

// sessionJobUpdate writes Program and ProgramArguments into one decoded job
// dictionary.
func sessionJobUpdate(job map[string]any, program, user string) {
	job["Program"] = program
	job["ProgramArguments"] = sessionJobArgs(program, user)
}

// noSymlinkRegularUnder verifies that every component of rel under root is a
// real (non-symlink) directory and the final component is a regular file.
func noSymlinkRegularUnder(root, rel string) (string, fs.FileInfo, error) {
	cur := filepath.Clean(root)
	for i, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", nil, fmt.Errorf("path %q escapes session root", rel)
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if err != nil {
			return "", nil, err
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return "", nil, fmt.Errorf("%q is a symlink", cur)
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		last := i == len(parts)-1
		if last {
			if !st.Mode().IsRegular() {
				return "", nil, fmt.Errorf("%q is not a regular file", cur)
			}
			return cur, st, nil
		}
		if !st.IsDir() {
			return "", nil, fmt.Errorf("%q is not a directory", cur)
		}
	}
	return "", nil, fmt.Errorf("invalid path %q", rel)
}

// installIntelLoginwindowSession copies the session program into the writable
// session root and rewrites both job representations to run it.
//
// The source binary is read-only input. Nothing is written outside targetRoot;
// an existing symlink anywhere on the destination path is rejected before any
// write. All writes are atomic, and after writing every artifact is re-read and
// verified so a partial rewrite cannot succeed silently.
func installIntelLoginwindowSession(targetRoot, binPath, user string) error {
	if strings.TrimSpace(binPath) == "" {
		return fmt.Errorf("loginwindow-bin: empty path")
	}
	if user == "" {
		user = intelLoginwindowDefaultUser
	}
	if !intelSessionUserPattern.MatchString(user) {
		return fmt.Errorf("loginwindow-bin: invalid console user %q", user)
	}

	// Read the session program first: a missing or unreadable binary must fail
	// before anything in the session is modified.
	binStat, err := os.Stat(binPath)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: %w", err)
	}
	if !binStat.Mode().IsRegular() {
		return fmt.Errorf("loginwindow-bin: %q is not a regular file", binPath)
	}
	binData, err := os.ReadFile(binPath)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: read: %w", err)
	}
	if len(binData) == 0 {
		return fmt.Errorf("loginwindow-bin: %q is empty", binPath)
	}

	// Validate the destination job files before writing the binary so a
	// malformed session fails without leaving a half-applied change behind.
	cachePath, _, err := noSymlinkRegularUnder(targetRoot, intelLaunchdCacheRel)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: launchd cache: %w", err)
	}
	jobPath, _, err := noSymlinkRegularUnder(targetRoot, strings.TrimPrefix(intelLoginwindowJobPath, "/"))
	if err != nil {
		return fmt.Errorf("loginwindow-bin: loginwindow job: %w", err)
	}

	// The program is referenced by its guest path.
	program := "/" + intelSessionProgramRel

	// Decode both plists and update the loginwindow job in memory first.
	rawCache, err := os.ReadFile(cachePath)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: read launchd cache: %w", err)
	}
	var cache map[string]any
	if _, err := plist.Unmarshal(rawCache, &cache); err != nil {
		return fmt.Errorf("loginwindow-bin: parse launchd cache: %w", err)
	}
	daemons, _ := cache["LaunchDaemons"].(map[string]any)
	job, _ := daemons[intelLoginwindowJobPath].(map[string]any)
	if job == nil {
		return fmt.Errorf("loginwindow-bin: launchd cache has no %s job", intelLoginwindowJobPath)
	}
	sessionJobUpdate(job, program, user)
	newCache, err := plist.Marshal(cache, plist.BinaryFormat)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: marshal launchd cache: %w", err)
	}

	rawJob, err := os.ReadFile(jobPath)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: read loginwindow job: %w", err)
	}
	var jobDoc map[string]any
	if _, err := plist.Unmarshal(rawJob, &jobDoc); err != nil {
		return fmt.Errorf("loginwindow-bin: parse loginwindow job: %w", err)
	}
	sessionJobUpdate(jobDoc, program, user)
	newJob, err := plist.Marshal(jobDoc, plist.XMLFormat)
	if err != nil {
		return fmt.Errorf("loginwindow-bin: marshal loginwindow job: %w", err)
	}

	// Copy the program into the session root. mkdirUnderNoSymlink refuses to
	// traverse or reuse a symlink on the directory path.
	dir, err := mkdirUnderNoSymlink(targetRoot, filepath.Dir(intelSessionProgramRel))
	if err != nil {
		return fmt.Errorf("loginwindow-bin: create program dir: %w", err)
	}
	dest := filepath.Join(targetRoot, filepath.FromSlash(intelSessionProgramRel))
	if st, serr := os.Lstat(dest); serr == nil {
		if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return fmt.Errorf("loginwindow-bin: %q exists and is not a regular file", dest)
		}
	} else if !errors.Is(serr, fs.ErrNotExist) {
		return fmt.Errorf("loginwindow-bin: stat %q: %w", dest, serr)
	}
	_ = os.Chmod(dir, 0o755)
	if err := writeFileAtomicMode(dest, binData, 0o755); err != nil {
		return fmt.Errorf("loginwindow-bin: write program: %w", err)
	}
	if err := os.Chmod(dest, 0o755); err != nil {
		return fmt.Errorf("loginwindow-bin: chmod program: %w", err)
	}

	// Commit the rewritten job representations, then re-read and verify.
	if err := writeFileAtomicMode(cachePath, newCache, 0o444); err != nil {
		return fmt.Errorf("loginwindow-bin: write launchd cache: %w", err)
	}
	if err := os.Chmod(cachePath, 0o444); err != nil {
		return fmt.Errorf("loginwindow-bin: chmod launchd cache: %w", err)
	}
	if err := writeFileAtomicMode(jobPath, newJob, 0o444); err != nil {
		return fmt.Errorf("loginwindow-bin: write loginwindow job: %w", err)
	}
	if err := os.Chmod(jobPath, 0o444); err != nil {
		return fmt.Errorf("loginwindow-bin: chmod loginwindow job: %w", err)
	}

	if err := verifyLoginwindowSession(targetRoot, binData, program, user); err != nil {
		return fmt.Errorf("loginwindow-bin: verify: %w", err)
	}
	return nil
}

// verifyLoginwindowSession re-reads the copied program and both job
// representations to prove the session carries what was intended.
func verifyLoginwindowSession(targetRoot string, binData []byte, program, user string) error {
	dest, _, err := noSymlinkRegularUnder(targetRoot, intelSessionProgramRel)
	if err != nil {
		return err
	}
	st, err := os.Stat(dest)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable (mode %04o)", dest, st.Mode().Perm())
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, binData) {
		return fmt.Errorf("%s content differs from the source binary", dest)
	}

	checkJob := func(path string, wantBinary bool) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc map[string]any
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		var job map[string]any
		if wantBinary {
			daemons, _ := doc["LaunchDaemons"].(map[string]any)
			job, _ = daemons[intelLoginwindowJobPath].(map[string]any)
		} else {
			job = doc
		}
		if job == nil {
			return fmt.Errorf("%s: missing loginwindow job", path)
		}
		if job["Program"] != program {
			return fmt.Errorf("%s: Program = %v, want %q", path, job["Program"], program)
		}
		args, _ := job["ProgramArguments"].([]any)
		want := sessionJobArgs(program, user)
		if len(args) != len(want) {
			return fmt.Errorf("%s: ProgramArguments = %v, want %v", path, args, want)
		}
		for i := range want {
			if args[i] != want[i] {
				return fmt.Errorf("%s: ProgramArguments[%d] = %v, want %v", path, i, args[i], want[i])
			}
		}
		return nil
	}
	if err := checkJob(filepath.Join(targetRoot, filepath.FromSlash(intelLaunchdCacheRel)), true); err != nil {
		return err
	}
	return checkJob(filepath.Join(targetRoot, filepath.FromSlash(strings.TrimPrefix(intelLoginwindowJobPath, "/"))), false)
}
