// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveIntelPlatformOptions(t *testing.T) {
	def := DefaultIntelPlatformInfo()
	if p, specified, err := ResolveIntelPlatformOptions(IntelPlatformOptions{}); err != nil || specified || !EqualIntelPlatformInfo(p, def) {
		t.Fatalf("default selection = %+v specified=%v err=%v", p, specified, err)
	}
	for _, preset := range []string{"", "default", "MacBookPro16,2", "macbookpro16,2"} {
		p, specified, err := ResolveIntelPlatformOptions(IntelPlatformOptions{Preset: preset})
		if err != nil {
			t.Fatalf("preset %q: %v", preset, err)
		}
		if preset != "" && !specified {
			t.Fatalf("preset %q did not mark specified", preset)
		}
		if !EqualIntelPlatformInfo(p, def) {
			t.Fatalf("preset %q = %+v, want default", preset, p)
		}
	}
	if _, _, err := ResolveIntelPlatformOptions(IntelPlatformOptions{Preset: "nope"}); err == nil {
		t.Fatal("unknown preset accepted")
	}
	// Selecting the default model alone resolves the preset board-id.
	if p, specified, err := ResolveIntelPlatformOptions(IntelPlatformOptions{Model: intelModel}); err != nil || !specified || !EqualIntelPlatformInfo(p, def) {
		t.Fatalf("model-only default = %+v specified=%v err=%v", p, specified, err)
	}
	// Apple Silicon and malformed models are refused.
	for _, bad := range []string{"MacBookPro18,3", "MacBookAir10,1", "Mac14,2", "iMac20,1", "MacBookPro16", "MacBookPro16,x"} {
		if _, _, err := ResolveIntelPlatformOptions(IntelPlatformOptions{Model: bad, BoardID: "Mac-1234567890ABCDEF"}); err == nil {
			t.Errorf("model %q accepted", bad)
		}
	}
	// A custom Intel model requires an explicit matching board-id.
	if _, _, err := ResolveIntelPlatformOptions(IntelPlatformOptions{Model: "MacBookPro15,2"}); err == nil ||
		!strings.Contains(err.Error(), "platform-board-id") {
		t.Fatalf("custom model without board-id err = %v", err)
	}
	custom, _, err := ResolveIntelPlatformOptions(IntelPlatformOptions{
		Model: "MacBookPro15,2", BoardID: "Mac-1111111111111111",
	})
	if err != nil {
		t.Fatalf("custom Intel profile rejected: %v", err)
	}
	if custom.SystemType != intelSystemTypePortable || custom.ProductName != custom.Model || custom.TargetType != "Mac" {
		t.Fatalf("custom profile normalized wrong: %+v", custom)
	}
	// Cross-field conflicts.
	cases := []IntelPlatformOptions{
		{BoardID: "Mac-0000000000000000"},
		{ProductName: "MacBookPro15,2"},
		{TargetType: "J313"},
		{SystemType: 1},
		{Replace: true},
		{Preset: "default", BoardID: "Mac-1111111111111111"},
	}
	for _, c := range cases {
		if _, _, err := ResolveIntelPlatformOptions(c); err == nil {
			t.Errorf("conflicting options %+v accepted", c)
		}
	}
}

func TestIntelPlatformTextRoundTripAndValidation(t *testing.T) {
	p := DefaultIntelPlatformInfo()
	text := FormatIntelPlatformText(p)
	got, err := ParseIntelPlatformText(text)
	if err != nil || !EqualIntelPlatformInfo(got, p) {
		t.Fatalf("round trip = %+v err=%v", got, err)
	}
	bad := []string{
		"model=MacBookPro18,3\nboard_id=Mac-1111111111111111\n",
		"model=MacBookPro16,2\nboard_id=Mac-1111111111111111\n",
		"model=MacBookPro16,2\nboard_id=Mac-5F9802EFE386AA28\nproduct_name=MacBookPro15,2\n",
		"model=MacBookPro16,2\nboard_id=Mac-5F9802EFE386AA28\ntarget_type=J313\n",
		"model=MacBookPro16,2\nboard_id=Mac-5F9802EFE386AA28\nsystem_type=1\n",
		"model=MacBookPro16,2\n",
	}
	for _, b := range bad {
		if _, err := ParseIntelPlatformText(b); err == nil {
			t.Errorf("invalid platform text accepted:\n%s", b)
		}
	}
}

func TestIntelRegistryPlatformAndBatteryOptIn(t *testing.T) {
	profile := IntelPlatformInfo{
		Model: "MacBookPro15,2", BoardID: "Mac-1111111111111111",
		ProductName: "MacBookPro15,2", TargetType: "Mac", SystemType: 2,
	}
	reg := buildIntelRegistryWithOptions("Darwin Kernel Version 25.6.0: x/RELEASE_X86_64",
		IntelRegistryOptions{Platform: profile, Battery: true})
	v := nodeValue(reg)
	got, battery, err := intelRegistryPlatformFromValue(v)
	if err != nil || !battery || !EqualIntelPlatformInfo(got, profile) {
		t.Fatalf("registry platform = %+v battery=%v err=%v", got, battery, err)
	}
	batt := findIntelBatteryNodes(v)
	if len(batt) != 1 {
		t.Fatalf("battery nodes = %d, want 1", len(batt))
	}
	if v, _ := batt[0].get("BatteryInstalled"); v != vBool(false) {
		t.Fatalf("BatteryInstalled = %v, want false before a real report", v)
	}
	if v, _ := batt[0].get("CurrentCapacity"); v != vNum(0) {
		t.Fatalf("CurrentCapacity = %v, want 0 before a real report", v)
	}

	off := buildIntelRegistryWithOptions("", IntelRegistryOptions{Platform: profile, Battery: false})
	voff := nodeValue(off)
	got, battery, err = intelRegistryPlatformFromValue(voff)
	if err != nil || battery || !EqualIntelPlatformInfo(got, profile) {
		t.Fatalf("battery-off registry platform = %+v battery=%v err=%v", got, battery, err)
	}
	if nodes := findIntelBatteryNodes(voff); len(nodes) != 0 {
		t.Fatalf("battery node published without opt-in: %d", len(nodes))
	}
	if bytes.Contains(serializeRegistry(voff), []byte("AppleSmartBattery")) ||
		bytes.Contains(serializeRegistry(voff), []byte("IOPMPowerSource")) {
		t.Fatal("battery classes survive in default Intel registry")
	}
	entries := IntelDeviceEntriesFromRegistryFor(IntelRegistryOptions{Platform: profile, Battery: true})
	found := false
	for _, e := range entries {
		if e.Name == "battery" && e.Class == "AppleSmartBattery" {
			found = true
		}
	}
	if !found {
		t.Fatalf("opt-in device manifest lacks battery: %+v", entries)
	}
	for _, e := range IntelDeviceEntriesFromRegistry() {
		if e.Name == "battery" {
			t.Fatal("default Intel device manifest exposes battery")
		}
	}
}

func findIntelBatteryNodes(v value) []vDict {
	var out []vDict
	var walk func(value)
	walk = func(v value) {
		node, children, ok := registryNodes(v)
		if !ok {
			return
		}
		cls, _ := node.get("class")
		chain, _ := node.get("chain")
		if cls == vStr("AppleSmartBattery") || intelChainHas(chain, "IOPMPowerSource") {
			if props, idx := node.get("props"); idx >= 0 {
				if pd, ok := props.(vDict); ok {
					out = append(out, pd)
				}
			}
		}
		for _, c := range children {
			walk(c)
		}
	}
	walk(v)
	return out
}

func readSessionFile(t *testing.T, sessionRoot, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sessionRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

func TestPrepareSessionPlatformSelectionAndBattery(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess,
		"-platform-model", "MacBookPro15,2",
		"-platform-board-id", "Mac-1111111111111111",
		"-battery",
	}); err != nil {
		t.Fatalf("prepare-session custom platform failed: %v", err)
	}
	root := filepath.Join(sess, "root")
	idText := string(readSessionFile(t, root, registryDir+"/"+identityFile))
	platText := string(readSessionFile(t, root, registryDir+"/"+intelPlatformFile))
	regBytes := readSessionFile(t, root, registryDir+"/"+registryFile)
	id, err := ParseIntelIdentityText(idText)
	if err != nil {
		t.Fatalf("prepared identity: %v\n%s", err, idText)
	}
	want := IntelPlatformInfo{Model: "MacBookPro15,2", BoardID: "Mac-1111111111111111",
		ProductName: "MacBookPro15,2", TargetType: "Mac", SystemType: 2}
	if err := IntelIdentityMatchesPlatform(id, want); err != nil {
		t.Fatalf("identity mismatch: %v\n%s", err, idText)
	}
	plat, err := ParseIntelPlatformText(platText)
	if err != nil || !EqualIntelPlatformInfo(plat, want) {
		t.Fatalf("platform = %+v err=%v", plat, err)
	}
	regVal, err := parseIntelRegistryBytes(regBytes)
	if err != nil {
		t.Fatal(err)
	}
	regProfile, hasBattery, err := intelRegistryPlatformFromValue(regVal)
	if err != nil || !EqualIntelPlatformInfo(regProfile, want) {
		t.Fatalf("registry profile = %+v err=%v", regProfile, err)
	}
	if !hasBattery {
		t.Fatal("-battery did not publish IOPMPowerSource in registry")
	}
	if strings.Contains(idText, "MacBookPro16,2") || strings.Contains(platText, "MacBookPro16,2") {
		t.Fatal("custom selection leaked the default model")
	}
	// Serial / UUID defaults are not part of platform selection.
	if strings.Contains(idText, "serial") || strings.Contains(platText, "serial") {
		t.Fatalf("platform files must not carry serials:\n%s\n%s", idText, platText)
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))
}

func TestPrepareSessionPlatformConflictPreservesSession(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
		t.Fatalf("initial prepare failed: %v", err)
	}
	root := filepath.Join(sess, "root")
	paths := []string{
		registryDir + "/" + identityFile,
		registryDir + "/" + intelPlatformFile,
		registryDir + "/" + registryFile,
		registryDir + "/" + registryStamp,
		ciderPreparedMarker,
	}
	saved := map[string][]byte{}
	for _, p := range paths {
		saved[p] = append([]byte(nil), readSessionFile(t, root, p)...)
	}
	err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess,
		"-platform-model", "MacBookPro15,2",
		"-platform-board-id", "Mac-1111111111111111",
	})
	if err == nil || !strings.Contains(err.Error(), "conflicts with existing session platform") {
		t.Fatalf("conflicting platform err = %v", err)
	}
	for _, p := range paths {
		if got := readSessionFile(t, root, p); !bytes.Equal(got, saved[p]) {
			t.Fatalf("%s changed after rejected conflict", p)
		}
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))

	// Explicit replacement rewrites identity, platform and registry together.
	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess,
		"-platform-model", "MacBookPro15,2",
		"-platform-board-id", "Mac-1111111111111111",
		"-platform-replace",
	}); err != nil {
		t.Fatalf("platform replacement failed: %v", err)
	}
	plat, err := ParseIntelPlatformText(string(readSessionFile(t, root, registryDir+"/"+intelPlatformFile)))
	if err != nil || plat.Model != "MacBookPro15,2" || plat.BoardID != "Mac-1111111111111111" {
		t.Fatalf("replaced platform = %+v err=%v", plat, err)
	}
	id, err := ParseIntelIdentityText(string(readSessionFile(t, root, registryDir+"/"+identityFile)))
	if err != nil || id.Machine != "MacBookPro15,2" || id.BoardID != "Mac-1111111111111111" {
		t.Fatalf("replaced identity = %+v err=%v", id, err)
	}
	regVal, err := parseIntelRegistryBytes(readSessionFile(t, root, registryDir+"/"+registryFile))
	if err != nil {
		t.Fatal(err)
	}
	regProfile, _, err := intelRegistryPlatformFromValue(regVal)
	if err != nil || !EqualIntelPlatformInfo(regProfile, plat) {
		t.Fatalf("replaced registry profile = %+v err=%v", regProfile, err)
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))
}

func TestPrepareSessionPreservesLegacyPresetIdentity(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	if err := prepareSessionCmd([]string{
		"-root", src, "-session-dir", sess,
		"-platform-model", "MacBookPro15,2",
		"-platform-board-id", "Mac-1111111111111111",
	}); err != nil {
		t.Fatalf("initial prepare failed: %v", err)
	}
	root := filepath.Join(sess, "root")
	idPath := filepath.Join(root, filepath.FromSlash(registryDir+"/"+identityFile))
	legacy := "machine=MacBookPro15,2\nboard=MacBookPro15,2\ntarget_type=Mac\n" +
		"hostname=Mac\nos_version=" + testProductVersion + "\nos_build=" + testProductBuild + "\n"
	if err := os.WriteFile(idPath, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(registryDir+"/"+intelPlatformFile))); err != nil {
		t.Fatal(err)
	}
	// No explicit selection: adopt the preset from identity+registry, keep the
	// legal identity byte-for-byte, restore the sidecar from the same profile.
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
		t.Fatalf("legacy preserve prepare failed: %v", err)
	}
	if got := string(readSessionFile(t, root, registryDir+"/"+identityFile)); got != legacy {
		t.Fatalf("legal legacy identity was rewritten:\n%s", got)
	}
	plat, err := ParseIntelPlatformText(string(readSessionFile(t, root, registryDir+"/"+intelPlatformFile)))
	if err != nil || plat.Model != "MacBookPro15,2" || plat.BoardID != "Mac-1111111111111111" {
		t.Fatalf("restored platform = %+v err=%v", plat, err)
	}
}

func TestPrepareSessionRejectsIdentityRegistryConflict(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
		t.Fatalf("initial prepare failed: %v", err)
	}
	root := filepath.Join(sess, "root")
	idPath := filepath.Join(root, filepath.FromSlash(registryDir+"/"+identityFile))
	badIdentity := "machine=MacBookPro15,2\nboard=MacBookPro15,2\ntarget_type=Mac\n" +
		"hostname=Mac\nos_version=26.0\nos_build=25A1234\n"
	if err := os.WriteFile(idPath, []byte(badIdentity), 0o644); err != nil {
		t.Fatal(err)
	}
	err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess})
	if err == nil || !strings.Contains(err.Error(), "conflicts with") {
		t.Fatalf("identity/registry conflict err = %v", err)
	}
	if got := string(readSessionFile(t, root, registryDir+"/"+identityFile)); got != badIdentity {
		t.Fatalf("conflicting identity was modified:\n%s", got)
	}
}

func TestPrepareSessionRefusesSymlinkedPlatformSidecar(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sess, "root")
	platPath := filepath.Join(root, filepath.FromSlash(registryDir+"/"+intelPlatformFile))
	if err := os.Remove(platPath); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside-platform")
	if err := os.WriteFile(outside, []byte("model=MacBookPro16,2\nboard_id=Mac-5F9802EFE386AA28\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, platPath); err != nil {
		t.Fatal(err)
	}
	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
		t.Fatal("symlinked platform sidecar accepted")
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "model=MacBookPro16,2\nboard_id=Mac-5F9802EFE386AA28\n" {
		t.Fatalf("outside file changed through symlink: %q %v", b, err)
	}
}
