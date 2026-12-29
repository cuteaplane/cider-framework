// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var intelUUIDForm = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// walkIntel calls fn for every node. The parent is nil for the root.
func walkIntel(n *regNode, fn func(parent, node *regNode)) {
	intelWalk(n, fn)
}

func TestIntelRegistryPlatformAndDisplay(t *testing.T) {
	reg := buildIntelRegistry("Darwin Kernel Version 25.6.0: test/RELEASE_X86_64")

	// The root says it is x86_64.
	if v, _ := reg.props.get("OSKernelCPUType"); v != vU32(0x01000007) {
		t.Fatalf("OSKernelCPUType = %v", v)
	}
	if v, _ := reg.props.get("OSKernelCPUSubtype"); v != vU32(3) {
		t.Fatalf("OSKernelCPUSubtype = %v", v)
	}
	if v, _ := reg.props.get("IOKitBuildVersion"); v != vStr("Darwin Kernel Version 25.6.0: test/RELEASE_X86_64") {
		t.Fatalf("IOKitBuildVersion = %v", v)
	}

	classes := map[string]int{}
	var accelerators int
	var fb, conn, disp *regNode
	var fbParent *regNode
	walkIntel(reg, func(parent, n *regNode) {
		classes[n.class]++
		if n.class == "IOAccelerator" {
			accelerators++
		}
		for _, c := range n.chain {
			if c == "IOAccelerator" {
				accelerators++
			}
		}
		switch n.class {
		case "IONDRVFramebuffer":
			fb, fbParent = n, parent
		case "IODisplayConnect":
			conn = n
		case "AppleDisplay":
			disp = n
		}
	})

	// The platform is Intel: exactly one IOPlatformExpertDevice, no AppleARMPE, one ACPI.
	if classes["IOPlatformExpertDevice"] != 1 || classes["AppleARMPE"] != 0 || classes["AppleACPIPlatformExpert"] != 1 {
		t.Fatalf("platform classes = %v", classes)
	}
	// The services the window server and storage stack look up.
	for _, want := range []string{"IODisplayWrangler", "AppleGPUWrangler", "com_apple_filesystems_lifs"} {
		if classes[want] != 1 {
			t.Errorf("class %s count = %d, want 1", want, classes[want])
		}
	}

	// The display chain: PCI device -> IONDRVFramebuffer (IOFramebuffer / IOGraphicsDevice)
	// -> IODisplayConnect -> AppleDisplay.
	if fb == nil || conn == nil || disp == nil {
		t.Fatalf("display chain missing: fb=%v conn=%v disp=%v", fb, conn, disp)
	}
	if fbParent == nil || fbParent.class != "IOPCIDevice" {
		t.Fatalf("framebuffer parent = %v, want IOPCIDevice", fbParent)
	}
	has := func(chain []string, want string) bool {
		for _, c := range chain {
			if c == want {
				return true
			}
		}
		return false
	}
	if !has(fb.chain, "IOFramebuffer") || !has(fb.chain, "IOGraphicsDevice") {
		t.Fatalf("framebuffer chain = %v, want IOFramebuffer + IOGraphicsDevice", fb.chain)
	}
	if conn.children == nil || conn.children[0] != disp {
		t.Fatalf("IODisplayConnect does not parent AppleDisplay")
	}
	// IOAccelerator must stay unpublished (software compositing of the first frame).
	if accelerators != 0 {
		t.Fatalf("an IOAccelerator node is published (%d)", accelerators)
	}

	// The framebuffer reports the 1440x900 geometry and a full-size VRAM.
	check := func(k string, want uint64) {
		if v, _ := fb.props.get(k); v != vNum(want) && v != vU32(uint64(want)) {
			t.Errorf("%s = %v, want %d", k, v, want)
		}
	}
	check("IOFBWidth", intelScreenWidth)
	check("IOFBHeight", intelScreenHeight)
	check("IOFBMemorySize", intelScreenWidth*intelScreenHeight*4)
	check("IOFBCurrentPixelCount", intelScreenWidth*intelScreenHeight)
	check("IOFBCurrentPixelClock", 106500000)

	if len(serializeRegistry(nodeValue(reg))) < 1000 {
		t.Fatal("registry serializes to too little")
	}
}

func TestIntelEDIDValid(t *testing.T) {
	e := intelEDID()
	if len(e) != 128 || !bytes.Equal(e[:8], []byte{0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0}) {
		t.Fatalf("EDID header % x", e[:8])
	}
	var sum byte
	for _, b := range e {
		sum += b
	}
	if sum != 0 {
		t.Fatalf("EDID checksum: sum = %d", sum)
	}
	if e[18] != 1 || e[19] != 4 {
		t.Fatalf("EDID version %d.%d, want 1.4", e[18], e[19])
	}
	// The primaries read back as P3 within the 10-bit step.
	for i, want := range intelDisplayPrimaries {
		shift := uint(6 - 2*(i%4))
		v := uint16(e[27+i])<<2 | uint16(e[25+i/4]>>shift)&3
		if got := float64(v) / 1024; math.Abs(got-want) > 0.001 {
			t.Errorf("primaries[%d] = %.4f, want %.4f", i, got, want)
		}
	}
	if e[24]&4 != 0 {
		t.Error("the sRGB flag is set")
	}
	w := int(e[56]) | int(e[58]>>4)<<8
	h := int(e[59]) | int(e[61]>>4)<<8
	if w != intelScreenWidth || h != intelScreenHeight {
		t.Errorf("detailed timing %dx%d", w, h)
	}
}

func TestIntelAPFSMountsMatchKMacMounts(t *testing.T) {
	reg := buildIntelRegistry("")

	// Every mounted device resolves to exactly one IOMedia node.
	for _, m := range intelMounts {
		bsd := m.Device[len("/dev/"):]
		media := intelMediaForBSDName(reg, bsd)
		if len(media) != 1 {
			t.Errorf("mount %s device %s resolves to %d IOMedia nodes, want 1", m.On, m.Device, len(media))
		}
	}

	// Each BSD Name is of one medium across the whole tree (no duplicate disk0s1).
	names := map[string]int{}
	walkIntel(reg, func(parent, n *regNode) {
		if v, _ := n.props.get("BSD Name"); v != nil {
			names[string(v.(vStr))]++
		}
	})
	for name, count := range names {
		if count != 1 {
			t.Errorf("%d nodes carry BSD Name %s, want 1", count, name)
		}
	}

	// The three mounted volumes have the roles kMacMounts expects and correct groups.
	byBSD := map[string]*regNode{}
	walkIntel(reg, func(parent, n *regNode) {
		if n.class == "AppleAPFSVolume" {
			if v, _ := n.props.get("BSD Name"); v != nil {
				byBSD[string(v.(vStr))] = n
			}
		}
	})
	role := func(bsd string) uint64 {
		n := byBSD[bsd]
		if n == nil {
			t.Fatalf("no volume %s", bsd)
		}
		v, _ := n.props.get("RoleValue")
		if num, ok := v.(vNum); ok {
			return uint64(num)
		}
		return ^uint64(0)
	}
	if role("disk1s1") != 0x1 { // System
		t.Errorf("disk1s1 role = %#x, want System(0x1)", role("disk1s1"))
	}
	if role("disk1s2") != 0x40 { // Data
		t.Errorf("disk1s2 role = %#x, want Data(0x40)", role("disk1s2"))
	}
	if role("disk1s3") != 0x10 { // Preboot
		t.Errorf("disk1s3 role = %#x, want Preboot(0x10)", role("disk1s3"))
	}

	if role("disk1s4") != 0x8 || role("disk2s3") != 0x140 {
		t.Error("VM or Hardware has the wrong APFS role")
	}
	for name, unit := range map[string]vNum{
		"disk0": 0, "disk0s1": 0, "disk0s2": 0,
		"disk1s1": 1, "disk1s1s1": 1, "disk1s2": 1, "disk1s3": 1,
		"disk1s4": 1, "disk1s5": 1, "disk1s6": 1,
		"disk2s1": 2, "disk2s2": 2, "disk2s3": 2,
	} {
		media := intelMediaForBSDName(reg, name)
		if len(media) != 1 {
			t.Fatalf("expected one medium for %s, got %d", name, len(media))
		}
		if got, _ := media[0].props.get("BSD Unit"); got != unit {
			t.Errorf("%s BSD Unit = %v, want %d", name, got, unit)
		}
	}
	if got, _ := byBSD["disk1s1"].props.get("UUID"); got != vStr(intelValidUUID(macVolumeUUID("disk0s1s1"))) {
		t.Errorf("System UUID changed: %v", got)
	}

	// System and Data are one volume group; every other volume has the zero UUID.
	zero := value(vStr("00000000-0000-0000-0000-000000000000"))
	grouped := 0
	var sysGroup, dataGroup value
	for bsd, n := range byBSD {
		g, _ := n.props.get("VolGroupUUID")
		if g == zero {
			if bsd == "disk1s1" || bsd == "disk1s2" {
				t.Errorf("%s has no volume group", bsd)
			}
			continue
		}
		grouped++
		if bsd == "disk1s1" {
			sysGroup = g
		}
		if bsd == "disk1s2" {
			dataGroup = g
		}
	}
	if grouped != 2 || sysGroup == nil || sysGroup != dataGroup {
		t.Fatalf("volume group: grouped=%d sys=%v data=%v", grouped, sysGroup, dataGroup)
	}

	// Volume UUIDs are real UUIDs (diskarbitrationd rejects others).
	for bsd, n := range byBSD {
		if v, _ := n.props.get("UUID"); v != nil {
			if !intelUUIDForm.MatchString(string(v.(vStr))) {
				t.Errorf("%s UUID %v is not a real UUID", bsd, v)
			}
		}
	}
}

// TestIntelRegistryStripsSEPManager verifies the Intel profile runs with
// non-Apple-Silicon SEP semantics. buildMacRegistry publishes AppleSEPManager (and
// its AppleSEPManagerUserClient) for an Apple Silicon Mac; if buildIntelRegistry kept
// them, launchd would schedule the ARM64e-only data-protection task (seputil) and
// fail with ENOEXEC on an x86_64 guest.
func TestIntelRegistryStripsSEPManager(t *testing.T) {
	reg := buildIntelRegistry("")

	var leftovers []string
	walkIntel(reg, func(parent, n *regNode) {
		if n.name == "AppleSEPManager" || n.class == "AppleSEPManager" {
			leftovers = append(leftovers, "node "+n.name+"/"+n.class)
		}
		for _, p := range n.props {
			if s, ok := p.v.(vStr); ok && strings.Contains(string(s), "AppleSEPManager") {
				leftovers = append(leftovers, "property "+n.name+"."+p.k+"="+string(s))
			}
		}
	})
	if len(leftovers) > 0 {
		t.Fatalf("Intel registry still publishes AppleSEPManager: %v", leftovers)
	}

	// Prove neither name survives anywhere in the serialized tree (node name, class,
	// chain, or any string property value such as IOUserClientClass).
	blob := serializeRegistry(nodeValue(reg))
	for _, want := range []string{"AppleSEPManager", "AppleSEPManagerUserClient"} {
		if bytes.Contains(blob, []byte(want)) {
			t.Fatalf("serialized Intel registry still contains %q", want)
		}
	}
}

func TestInstallIntelRegistry(t *testing.T) {
	root := t.TempDir()
	kern := filepath.Join(root, "System/Library/Kernels/kernel")
	if err := os.MkdirAll(filepath.Dir(kern), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("junk Darwin Kernel Version 25.6.0: Sat Nov 1 2025/RELEASE_X86_64 more\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := installIntelRegistry(root); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, registryDir)
	for _, name := range []string{registryFile, registryStamp, identityFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	// The identity must carry the Intel model and kernel version.
	id, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(id, []byte("machine="+intelModel)) {
		t.Errorf("identity lacks the model: %s", id)
	}
	if !bytes.Contains(id, []byte("kern_version=Darwin Kernel Version 25.6.0")) {
		t.Errorf("identity lacks kern_version: %s", id)
	}
	// Intel and Apple Silicon sessions have different volume names.
	if b, err := os.ReadFile(filepath.Join(dir, registryStamp)); err != nil || string(b) != intelRegistryVersion {
		t.Errorf("stamp = %q err=%v", b, err)
	}
}

// generateIntelRegistry must produce the same triple as installIntelRegistry but
// write it outside the source root, leaving the source byte-for-byte unchanged.
func TestGenerateIntelRegistryOutsideSource(t *testing.T) {
	src := t.TempDir()
	kern := filepath.Join(src, "System/Library/Kernels/kernel")
	if err := os.MkdirAll(filepath.Dir(kern), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("junk Darwin Kernel Version 25.6.0: Sat Nov 1 2025/RELEASE_X86_64 more\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTestSystemVersion(t, src, nil)
	before := snapshotIntelTree(t, src)

	out := filepath.Join(t.TempDir(), "idroid")
	if err := generateIntelRegistry(src, out); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{identityFile, registryFile, registryStamp} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	id, err := os.ReadFile(filepath.Join(out, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(id, []byte("machine="+intelModel)) {
		t.Errorf("identity lacks the model: %s", id)
	}
	if !bytes.Contains(id, []byte("kern_version=Darwin Kernel Version 25.6.0")) {
		t.Errorf("identity lacks kern_version: %s", id)
	}
	if !bytes.Contains(id, []byte("os_build="+testProductBuild)) {
		t.Errorf("identity lacks os_build: %s", id)
	}
	if _, err := readRegistry(filepath.Join(out, registryFile)); err != nil {
		t.Errorf("generated registry.bin does not parse: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(out, registryStamp)); err != nil || string(b) != intelRegistryVersion {
		t.Errorf("stamp = %q err=%v", b, err)
	}

	after := snapshotIntelTree(t, src)
	if len(before) != len(after) {
		t.Fatalf("source gained/lost entries: %d -> %d", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("source entry %q changed: %q -> %q", rel, want, got)
		}
	}
}

// TestIntelRegistryRootIOConsoleUsersIsArray 验证 IOKit 根节点的 IOConsoleUsers 必须为数组类型，
// 避免 syspolicyd 等服务调用 -[NSArray count] 时因收到 CFBoolean 而抛出异常崩溃。
func TestIntelRegistryRootIOConsoleUsersIsArray(t *testing.T) {
	reg := buildIntelRegistry("Darwin Kernel Version 24.6.0")
	val, idx := reg.props.get("IOConsoleUsers")
	if idx < 0 {
		t.Fatal("Root registry node missing IOConsoleUsers property")
	}
	if _, ok := val.(vArray); !ok {
		t.Fatalf("Root IOConsoleUsers has type %T, want vArray", val)
	}
}

// TestIntelRegistryIOMediaRequiredProps 验证所有 IOMedia 节点均具备 diskarbitrationd
// 创建 DADisk 所需的完整标准属性（含 BSD Unit 与互不冲突的 BSD Minor）。
func TestIntelRegistryIOMediaRequiredProps(t *testing.T) {
	reg := buildIntelRegistry("Darwin Kernel Version 24.6.0")
	required := []string{"BSD Name", "BSD Major", "BSD Minor", "BSD Unit", "Preferred Block Size", "Ejectable"}
	seenMinor := map[uint64]string{}
	intelWalk(reg, func(parent, n *regNode) {
		isMedia := false
		for _, c := range n.chain {
			if c == "IOMedia" {
				isMedia = true
				break
			}
		}
		if !isMedia {
			return
		}
		bsd, _ := n.props.get("BSD Name")
		for _, key := range required {
			if _, idx := n.props.get(key); idx < 0 {
				t.Errorf("IOMedia %v (%s) missing required property %q", bsd, n.name, key)
			}
		}
		if mv, idx := n.props.get("BSD Minor"); idx >= 0 {
			if num, ok := mv.(vNum); ok {
				name := n.name
				if s, ok := bsd.(vStr); ok {
					name = string(s)
				}
				if prev, dup := seenMinor[uint64(num)]; dup {
					t.Errorf("duplicate BSD Minor %d on %s and %s", num, name, prev)
				}
				seenMinor[uint64(num)] = name
			}
		}
	})
}

// TestIntelRegistryIOMediaHasBlockStorageDeviceAncestor 验证每个 IOMedia 节点均可通过
// IOService 祖先链追溯到 IOBlockStorageDevice（diskarbitrationd DADiskCreateFromIOMedia 强依赖）。
func TestIntelRegistryIOMediaHasBlockStorageDeviceAncestor(t *testing.T) {
	reg := buildIntelRegistry("Darwin Kernel Version 24.6.0")
	parents := map[*regNode]*regNode{}
	intelWalk(reg, func(parent, n *regNode) {
		parents[n] = parent
	})
	mediaCount := 0
	intelWalk(reg, func(parent, n *regNode) {
		isMedia := false
		for _, c := range n.chain {
			if c == "IOMedia" {
				isMedia = true
				break
			}
		}
		if !isMedia {
			return
		}
		mediaCount++
		found := false
		for cur := parents[n]; cur != nil; cur = parents[cur] {
			for _, c := range cur.chain {
				if c == "IOBlockStorageDevice" {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			bsd, _ := n.props.get("BSD Name")
			t.Errorf("IOMedia %v (%s) has no IOBlockStorageDevice ancestor", bsd, n.name)
		}
	})
	if mediaCount == 0 {
		t.Fatal("expected at least one IOMedia node in Intel registry")
	}
}
