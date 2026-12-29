// SPDX-License-Identifier: GPL-3.0-or-later

// Intel IOKit registry for a desktop macOS guest.
//
// An Intel Mac has no device tree in its firmware: the tree that macOS keeps in
// the IODeviceTree plane is assembled by the boot loader from EFI. So the registry
// for one model is written here by hand on top of buildMacRegistry (macos.go),
// which supplies the generic services that are not the processor's (IOResources,
// power, storage, HID input). Only the parts that make the platform Intel are
// replaced: the platform expert, the ACPI platform expert, and a software-only
// display chain.
//
// The node and property names match what macOS on an Intel Mac reports with
// `ioreg -p IODeviceTree` and `ioreg -c IOPlatformExpertDevice`. The values that
// name one machine (serial numbers, UUIDs, addresses) are synthesized.
//
// Reference: the Apfelkern project (GPL-3.0-or-later), tools/fwprep/intel_registry.go
// (f80b051). This file reuses its logic for the Intel tree, display EDID and disk
// layout. Intel volume BSD names follow kernel/bsd_fs.cpp:kMacMounts.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The Intel Mac this root is: the 13-inch MacBook Pro of 2020 with four ports. It
// is in the list of macOS 26 and its only graphics processor is the Intel one.
const (
	intelModel   = "MacBookPro16,2"
	intelBoardID = "Mac-5F9802EFE386AA28"
	intelSerial  = "C02ILNX0IDRD"
	intelUUID    = "6B0E3C9A-DAC0-4F2A-9C11-DAC000000086"
)

// Intel prepare-session must replace mac-7 registries with legacy disk0sNsM
// volume names. Keep the shared Apple Silicon registry stamp unchanged.
const intelRegistryVersion = "intel-1\n"

// The size of the screen in pixels.
const (
	intelScreenWidth   = 1440
	intelScreenHeight  = 900
	intelScreenRefresh = 60
)

// IntelRegistryOptions selects the machine's PlatformInfo profile and whether
// the opt-in IOPMPowerSource battery node is published.
type IntelRegistryOptions struct {
	Platform IntelPlatformInfo
	Battery  bool
}

// DefaultIntelRegistryOptions keeps the existing Intel default preset with no
// battery node: a desktop without a battery provider must not advertise one.
func DefaultIntelRegistryOptions() IntelRegistryOptions {
	return IntelRegistryOptions{Platform: DefaultIntelPlatformInfo()}
}

func dtString(s string) []byte { return append([]byte(s), 0) }

// EFI hands text over as UTF-16.
func dtUTF16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s + "\x00")) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func dtMake(name string, props []dtProp, children ...*dtNode) *dtNode {
	return &dtNode{props: append([]dtProp{{name: "name", value: dtString(name)}}, props...), children: children}
}

// intelTree is the IODeviceTree plane of the Intel Mac, in the form buildMacRegistry
// reads. It deliberately carries no ARM or mobile display nodes: the Intel display is
// synthesized separately (intelDisplay), so the ARM disp0 / IOMobileFramebufferShim
// default never reaches this tree.
func intelTree() *dtNode { return intelTreeFor(DefaultIntelPlatformInfo()) }

// intelTreeFor builds the IODeviceTree plane from one validated PlatformInfo
// profile so model, board-id, product-name, target-type and system-type always
// come from the same source.
func intelTreeFor(profile IntelPlatformInfo) *dtNode {
	profile = NormalizeIntelPlatformInfo(profile)
	uuid := []byte{0x6B, 0x0E, 0x3C, 0x9A, 0xDA, 0xC0, 0x4F, 0x2A, 0x9C, 0x11, 0xDA, 0xC0, 0x00, 0x00, 0x00, 0x86}
	root := dtMake("device-tree", []dtProp{
		{name: "model", value: dtString(profile.Model)},
		{name: "compatible", value: dtString(profile.Model)},
		{name: "board-id", value: dtString(profile.BoardID)},
		{name: "manufacturer", value: dtString("Apple Inc.")},
		{name: "product-name", value: dtString(profile.ProductName)},
		{name: "version", value: dtString("1.0")},
		{name: "system-type", value: []byte{byte(profile.SystemType)}},
		{name: "serial-number", value: dtString(intelSerial)},
		{name: "IOPlatformSerialNumber", value: dtString(intelSerial)},
		{name: "target-type", value: dtString(profile.TargetType)},
		{name: "clock-frequency", value: u32(1000000000)},
		{name: "#address-cells", value: u32(2)},
		{name: "#size-cells", value: u32(2)},
	},
		dtMake("chosen", []dtProp{
			{name: "boot-args", value: dtString("")},
			{name: "boot-file", value: dtString("")},
			{name: "booter-name", value: dtString("bootbase.efi")},
			// Keep the System UUID derived from the original buildMacRegistry key.
			{name: "boot-uuid", value: dtString(intelValidUUID(macVolumeUUID("disk0s1s1")))},
			{name: "machine-signature", value: u32(0)},
		},
			dtMake("memory-map", nil),
		),
		dtMake("efi", []dtProp{
			{name: "firmware-abi", value: dtString("EFI64")},
			{name: "firmware-vendor", value: dtUTF16("Apple")},
			{name: "firmware-revision", value: u32(0x0001000A)},
		},
			dtMake("platform", []dtProp{
				{name: "Model", value: dtUTF16(profile.Model)},
				{name: "SystemSerialNumber", value: dtUTF16(intelSerial)},
				{name: "system-id", value: uuid},
				{name: "FSBFrequency", value: u64(400000000)},
				{name: "StartupPowerEvents", value: u64(0)},
				{name: "InitialTSC", value: u64(0)},
				{name: "DevicePathsSupported", value: u32(1)},
			}),
			dtMake("runtime-services", nil),
			dtMake("kernel-compatibility", []dtProp{{name: "x86_64", value: u32(1)}}),
		),
		dtMake("options", []dtProp{
			{name: "SystemAudioVolume", value: []byte{0x40}},
			{name: "csr-active-config", value: u32(0)},
			{name: "prev-lang:kbd", value: []byte("en-US:0")},
			{name: "platform-uuid", value: uuid},
		}),
		dtMake("rom", []dtProp{
			{name: "version", value: dtString("2075.100.3.0.3")},
			{name: "vendor", value: dtString("Apple Inc.")},
		}),
	)
	return root
}

// intelValidUUID normalizes a volume identifier made by macVolumeUUID into a real
// UUID. macVolumeUUID puts 12 hex digits in the first group; a UUID has 8 there and
// diskarbitrationd drops a medium whose UUID it cannot read. The 4 extra digits move
// to the second group.
func intelValidUUID(id string) string {
	if m := intelLongUUID.FindStringSubmatch(id); m != nil {
		return m[2] + "-" + m[1] + m[3]
	}
	return id
}

var intelLongUUID = regexp.MustCompile(`^([0-9A-Fa-f]{4})([0-9A-Fa-f]{8})-0000(-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})$`)

// The color primaries of the display: Display P3, the color space of the panels of
// Mac laptops since 2016. With a correct EDID, ColorSync keeps P3 pictures in 8-bit
// instead of widening them into 16-bit floats that WindowServer composites per pixel
// in software.
var intelDisplayPrimaries = [8]float64{
	0.680, 0.320, // red x, y
	0.265, 0.690, // green
	0.150, 0.060, // blue
	0.3127, 0.3290, // white (D65)
}

// intelEDID is the EDID 1.4 block of the display: the vendor and product of
// DisplayVendorID/DisplayProductID, the P3 primaries, and one detailed timing for the
// screen size (60 Hz, the pixel clock of IOFBCurrentPixelClock), with a valid checksum.
func intelEDID() []byte {
	e := make([]byte, 128)
	copy(e, []byte{0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00})
	e[8], e[9] = 0x55, 0xcb // "UNK" in three 5-bit letters
	binary.LittleEndian.PutUint16(e[10:], 0x717)
	e[17] = 2020 - 1990 // year of manufacture
	e[18], e[19] = 1, 4 // EDID 1.4
	e[20] = 0xa5        // digital input, 8 bits for each color, DisplayPort
	e[21], e[22] = 33, 21
	e[23] = 120  // gamma 2.2
	e[24] = 0x02 // the first detailed timing is the preferred mode, not sRGB
	var c [8]uint16
	for i, v := range intelDisplayPrimaries {
		c[i] = uint16(math.Round(v * 1024))
	}
	e[25] = byte((c[0]&3)<<6 | (c[1]&3)<<4 | (c[2]&3)<<2 | c[3]&3)
	e[26] = byte((c[4]&3)<<6 | (c[5]&3)<<4 | (c[6]&3)<<2 | c[7]&3)
	for i := range c {
		e[27+i] = byte(c[i] >> 2)
	}
	for i := 38; i < 54; i += 2 {
		e[i], e[i+1] = 1, 1 // no standard timings
	}
	// The detailed timing: 1440x900, blanking 464x34, sync offset 80x3, sync width 152x6.
	const hActive, hBlank, vActive, vBlank = intelScreenWidth, 464, intelScreenHeight, 34
	d := e[54:72]
	binary.LittleEndian.PutUint16(d, 106500000/10000)
	d[2], d[3], d[4] = byte(hActive&0xff), byte(hBlank&0xff), byte(hActive>>8<<4|hBlank>>8)
	d[5], d[6], d[7] = byte(vActive&0xff), byte(vBlank&0xff), byte(vActive>>8<<4|vBlank>>8)
	d[8], d[9], d[10], d[11] = 80, 152, 3<<4|6, 0
	d[12], d[13], d[14] = 330&0xff, 210, 330>>8<<4|210>>8
	d[17] = 0x1c // digital separate sync, vertical sync positive
	// The name of the display, and two empty descriptors.
	copy(e[72:90], append([]byte{0, 0, 0, 0xfc, 0}, []byte("Cider\n      ")...))
	copy(e[90:95], []byte{0, 0, 0, 0x10, 0})
	copy(e[108:113], []byte{0, 0, 0, 0x10, 0})
	var sum byte
	for _, b := range e[:127] {
		sum += b
	}
	e[127] = -sum
	return e
}

// intelDisplay is the display hardware: a graphics card that has only a frame buffer,
// with no driver for its processor, as a virtual machine with a plain VGA card has.
// macOS draws on such a card with the CPU. The classes are those of IOGraphicsFamily:
// a PCI device, the frame buffer (IONDRVFramebuffer, matching IOFramebuffer and
// IOGraphicsDevice), the connection, the display. IOAccelerator is deliberately not
// published: the target is software compositing of the first frame.
func intelDisplay() *regNode { return intelDisplayFor(intelModel) }

func intelDisplayFor(model string) *regNode {
	id := uint64(0x1000000e0)
	next := func() uint64 { id++; return id - 1 }
	display := &regNode{
		name: "AppleDisplay", class: "AppleDisplay",
		chain:  []string{"AppleDisplay", "IODisplay", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: next(),
		props: vDict{
			{"IOClass", vStr("AppleDisplay")},
			{"IOProviderClass", vStr("IODisplayConnect")},
			{"DisplayVendorID", vU32(0x756e6b6e)}, // 'unkn'
			{"DisplayProductID", vU32(0x717)},
			{"DisplaySerialNumber", vU32(0)},
			{"IODisplayConnectFlags", vData(u32(0x800))}, // built in
			{"IODisplayPrefsKey", vStr("IOService:/" + model + "/PCI0@0/display@2/IONDRVFramebuffer/display0/AppleDisplay-756e6b6e-717")},
			{"IODisplayEDID", vData(intelEDID())},
			{"IODisplayEDIDOriginal", vData(intelEDID())},
			{"IOPowerManagement", vDict{{"CurrentPowerState", vNum(3)}, {"MaxPowerState", vNum(3)}}},
		},
	}
	connect := &regNode{
		name: "display0", class: "IODisplayConnect",
		chain:  []string{"IODisplayConnect", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: next(), children: []*regNode{display},
		props: vDict{{"IOProviderClass", vStr("IOFramebuffer")}},
	}
	framebuffer := &regNode{
		name: "IONDRVFramebuffer", class: "IONDRVFramebuffer",
		chain:  []string{"IONDRVFramebuffer", "IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: next(), children: []*regNode{connect},
		props: vDict{
			{"IOClass", vStr("IONDRVFramebuffer")},
			{"IOProviderClass", vStr("IOPCIDevice")},
			{"IOUserClientClass", vStr("IOFramebufferUserClient")},
			{"IOFBDependentID", vNum(0x1000000e3)},
			{"IOFBDependentIndex", vNum(0)},
			{"IOFramebufferOpenGLIndex", vNum(0)},
			{"IOFBWidth", vU32(intelScreenWidth)},
			{"IOFBHeight", vU32(intelScreenHeight)},
			{"IOFBMemorySize", vNum(intelScreenWidth * intelScreenHeight * 4)},
			{"IOFBCurrentPixelCount", vNum(intelScreenWidth * intelScreenHeight)},
			{"IOFBCurrentPixelClock", vNum(106500000)},
			{"IOFBUIScale", vData(u32(1))},
			{"IOGeneralInterest", vStr("IOCommand is not serializable")},
			{"IOPowerManagement", vDict{{"CurrentPowerState", vNum(2)}, {"MaxPowerState", vNum(2)}}},
		},
	}
	card := &regNode{
		name: "display", class: "IOPCIDevice",
		chain:  []string{"IOPCIDevice", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: next(), children: []*regNode{framebuffer},
		props: vDict{
			{"name", vData(dtString("display"))},
			{"device_type", vData(dtString("display"))},
			{"vendor-id", vData(u32(0x1234))},
			{"device-id", vData(u32(0x1111))},
			{"class-code", vData(u32(0x030000))},
			{"revision-id", vData(u32(2))},
			{"AAPL,boot-display", vData(nil)},
			{"built-in", vData([]byte{0})},
			{"model", vData(dtString("Cider frame buffer"))},
			{"IOName", vStr("display")},
			{"pcidebug", vStr("0:2:0")},
		},
	}
	return &regNode{
		name: "PCI0", class: "IOPCIBridge",
		chain:  []string{"IOPCIBridge", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: next(), children: []*regNode{card},
		props: vDict{{"IOClass", vStr("AppleACPIPCI")}},
	}
}

// intelWalk visits every node depth first.
func intelWalk(n *regNode, fn func(parent, node *regNode)) {
	fn(nil, n)
	var walk func(parent, n *regNode)
	walk = func(parent, n *regNode) {
		for _, c := range n.children {
			fn(n, c)
			walk(n, c)
		}
	}
	walk(nil, n)
}

func intelRemoveChild(parent, child *regNode) {
	kept := parent.children[:0]
	for _, c := range parent.children {
		if c != child {
			kept = append(kept, c)
		}
	}
	parent.children = kept
}

// buildIntelRegistry is the registry of the Intel Mac. It starts from buildMacRegistry
// (the generic services, storage, HID and generic nodes of macos.go) and replaces the
// parts that make the platform Intel: the platform expert, the ACPI platform expert,
// the display, and the APFS mount layout that kernel/bsd_fs.cpp:kMacMounts mounts.
func buildIntelRegistry(kernVersion string) *regNode {
	return buildIntelRegistryWithOptions(kernVersion, DefaultIntelRegistryOptions())
}

// buildIntelRegistryWithOptions builds the Intel IORegistry for one profile.
// The serial/platform UUID defaults stay the existing synthesized Intel values;
// device_id still overrides them at runtime, so this never touches activation or
// host identity.
func buildIntelRegistryWithOptions(kernVersion string, opts IntelRegistryOptions) *regNode {
	profile := NormalizeIntelPlatformInfo(opts.Platform)
	if profile.Model == "" {
		profile = DefaultIntelPlatformInfo()
	}
	reg := buildMacRegistry(intelTreeFor(profile))

	// The root: what the kernel says of itself. 0x01000007 is CPU_TYPE_X86_64.
	reg.props.set("OSKernelCPUType", vU32(0x01000007))
	reg.props.set("OSKernelCPUSubtype", vU32(3))
	if kernVersion != "" {
		reg.props.set("IOKitBuildVersion", vStr(kernVersion))
	}

	// The platform expert: an Intel Mac's has the model's name and the tree's own
	// properties, with the ACPI platform expert and the display below it. The generic
	// services buildMacRegistry put in place are kept.
	for _, n := range reg.children {
		if n.class != "AppleARMPE" {
			continue
		}
		n.name = profile.Model
		n.class = "IOPlatformExpertDevice"
		n.chain = []string{"IOPlatformExpertDevice", "IOService", "IORegistryEntry", "OSObject"}
		n.props = vDict{
			{"IOPlatformSerialNumber", vStr(intelSerial)},
			{"IOPlatformUUID", vStr(intelUUID)},
			{"model", vData(dtString(profile.Model))},
			{"compatible", vData(dtString(profile.Model))},
			{"board-id", vData(dtString(profile.BoardID))},
			{"manufacturer", vData(dtString("Apple Inc."))},
			{"product-name", vData(dtString(profile.ProductName))},
			{"version", vData(dtString("1.0"))},
			{"system-type", vData([]byte{byte(profile.SystemType)})},
			{"target-type", vData(dtString(profile.TargetType))},
			{"serial-number", vData(dtString(intelSerial))},
			{"clock-frequency", vData(u32(1000000000))},
			{"IOPolledInterface", vStr("")},
			{"IOBusyInterest", vStr("IOCommand is not serializable")},
		}
		acpi := &regNode{
			name: "AppleACPIPlatformExpert", class: "AppleACPIPlatformExpert",
			chain:  []string{"AppleACPIPlatformExpert", "IOACPIPlatformExpert", "IOPlatformExpert", "IOService", "IORegistryEntry", "OSObject"},
			planes: 1, id: 0x1000000f0,
			props: vDict{
				{"IOClass", vStr("AppleACPIPlatformExpert")},
				{"IOProviderClass", vStr("IOPlatformExpertDevice")},
				{"IONameMatch", vStr("ACPI")},
			},
		}
		n.children = append(n.children, acpi, intelDisplayFor(profile.Model))
	}

	// The display wrangler and the GPU wrangler: the services the window server finds
	// the displays' power and the graphics cards through. LiveFS (filesystem modules)
	// is here too: without it fskitd stops at its start and diskarbitrationd waits.
	for _, n := range reg.children {
		if n.class != "IOResources" {
			continue
		}
		n.children = append(n.children,
			&regNode{
				name: "IODisplayWrangler", class: "IODisplayWrangler",
				chain:  []string{"IODisplayWrangler", "IOService", "IORegistryEntry", "OSObject"},
				planes: 1, id: 0x1000000f1,
				props: vDict{
					{"IOClass", vStr("IODisplayWrangler")},
					{"IOProviderClass", vStr("IOResources")},
					{"IOGraphicsPrefsParameters", vDict{}},
					{"IOPowerManagement", vDict{{"CurrentPowerState", vNum(4)}, {"MaxPowerState", vNum(4)}, {"DevicePowerState", vNum(4)}}},
				},
			},
			&regNode{
				name: "AppleGPUWrangler", class: "AppleGPUWrangler",
				chain:  []string{"AppleGPUWrangler", "IOService", "IORegistryEntry", "OSObject"},
				planes: 1, id: 0x1000000f2,
				props: vDict{
					{"IOClass", vStr("AppleGPUWrangler")},
					{"IOProviderClass", vStr("IOResources")},
					{"IOUserClientClass", vStr("AppleGPUWranglerClient")},
				},
			},
			&regNode{
				name: "com_apple_filesystems_lifs", class: "com_apple_filesystems_lifs",
				chain:  []string{"com_apple_filesystems_lifs", "IOService", "IORegistryEntry", "OSObject"},
				planes: 1, id: 0x1000000f5,
				props: vDict{
					{"IOClass", vStr("com_apple_filesystems_lifs")},
					{"IOProviderClass", vStr("IOResources")},
					{"IOUserClientClass", vStr("com_apple_filesystems_lifs_user_client")},
				},
			},
		)
	}

	// Separate out the ARM / mobile display defaults that buildMacRegistry adds for an
	// Apple Silicon tree: a touchscreen HID service and the chosen-node iBoot display
	// properties (display-scale, housing-color, syscfg-v2-data). An Intel desktop has no
	// touchscreen and no iBoot syscfg; leaving them makes MobileGestalt treat the guest
	// as an ARM device with a mobile panel.
	intelStripMobileDefaults(reg)

	// An Intel Mac has no Apple Silicon SEP: drop the SEP services buildMacRegistry
	// publishes, or launchd schedules the ARM64e-only data-protection (seputil) task.
	intelStripSEPManager(reg)

	// The battery is opt-in on Intel: without a host provider the desktop must not
	// publish an IOPMPowerSource that looks like hardware. When opted in, keep the
	// upstream-compatible AppleSmartBattery node (BatteryInstalled=false until a
	// real report arrives; the kernel overlays every reading).
	if !opts.Battery {
		intelStripBattery(reg)
	}

	intelDiskLayout(reg)
	return reg
}

// intelStripBattery removes the inherited AppleSmartBattery/IOPMPowerSource
// service when battery reporting was not explicitly enabled.
func intelStripBattery(reg *regNode) {
	type drop struct{ parent, child *regNode }
	var drops []drop
	intelWalk(reg, func(parent, n *regNode) {
		if parent == nil {
			return
		}
		if n.class == "AppleSmartBattery" || n.name == "AppleSmartBattery" || intelChainContains(n.chain, "IOPMPowerSource") {
			drops = append(drops, drop{parent, n})
		}
	})
	for _, d := range drops {
		intelRemoveChild(d.parent, d.child)
	}
}

func intelChainContains(chain []string, want string) bool {
	for _, c := range chain {
		if c == want {
			return true
		}
	}
	return false
}

// intelStripSEPManager removes the Apple SEP services buildMacRegistry publishes for
// an Apple Silicon Mac. buildIntelRegistry reuses that function for the generic
// services, so AppleSEPManager / its AppleSEPManagerUserClient come along even though
// a 13-inch Intel MacBook Pro has no Apple Silicon SEP. Publishing the service makes
// launchd schedule the data-protection boot task (/usr/libexec/seputil), which ships
// only an ARM64e slice and fails with ENOEXEC on an x86_64 guest. Without it launchd
// treats the device as a non-SEP Intel Mac and skips data-protection, the correct
// x86_64 semantics. It collects the nodes to drop first so it never mutates a child
// slice while iterating it.
func intelStripSEPManager(reg *regNode) {
	type drop struct{ parent, child *regNode }
	var drops []drop
	intelWalk(reg, func(parent, n *regNode) {
		if parent == nil {
			return
		}
		if n.name == "AppleSEPManager" || n.class == "AppleSEPManager" {
			drops = append(drops, drop{parent, n})
		}
	})
	for _, d := range drops {
		intelRemoveChild(d.parent, d.child)
	}
}

// intelStripMobileDefaults removes what buildMacRegistry adds for an Apple Silicon
// mobile tree and an Intel desktop does not have. It collects the nodes to drop first
// so it never mutates a child slice while iterating it.
func intelStripMobileDefaults(reg *regNode) {
	type drop struct{ parent, child *regNode }
	var drops []drop
	intelWalk(reg, func(parent, n *regNode) {
		if parent == nil {
			return
		}
		if n.name == "touchscreen" || n.name == "disp0" || n.class == "IOMobileFramebufferShim" {
			drops = append(drops, drop{parent, n})
			return
		}
		if n.name == "chosen" && n.class == "IOService" {
			n.props.del("display-scale")
			n.props.del("housing-color")
			n.props.del("syscfg-v2-data")
		}
	})
	for _, d := range drops {
		intelRemoveChild(d.parent, d.child)
	}
}

// intelMount is one entry of the mount table kernel/bsd_fs.cpp:kMacMounts uses on macOS
// SSV roots. The device is the BSD Name the registry must publish for that mount.
type intelMount struct {
	On     string
	Device string
}

// kMacMounts uses the same Preboot device for the OS cryptex.
var intelMounts = []intelMount{
	{"/", "/dev/disk1s1"},
	{"/System/Volumes/Data", "/dev/disk1s2"},
	{"/System/Volumes/Preboot", "/dev/disk1s3"},
	{"/System/Cryptexes/OS", "/dev/disk1s3"},
	{"/System/Volumes/Hardware", "/dev/disk2s3"},
}

// intelDiskLayout maps the shared tree to the native Intel mount table and
// makes each mounted BSD Name resolve to exactly one IOMedia:
//
//   - the AppleAPFSContainer node carries no BSD Name (the physical store IOMedia
//     "Container" is the single node named disk0s1, so disk0s1 is not duplicated);
//   - System and Data share a VolGroupUUID (PackageKit reads it); every other volume
//     gets the zero UUID so libAPFS's APFSContainerVolumeGroupGetVolumes does not fail;
//   - every volume gets a Content Hint equal to its Content, so the APFS file system
//     bundle matches it instead of stalling diskarbitrationd on FSKit;
//   - each volume UUID is normalized to a real UUID that diskarbitrationd accepts.
func intelDiskLayout(reg *regNode) {
	groupUUID := intelValidUUID(macVolumeUUID("group"))
	const zeroUUID = "00000000-0000-0000-0000-000000000000"
	intelWalk(reg, func(parent, n *regNode) {
		if n.class == "AppleAPFSContainer" {
			n.props.del("BSD Name")
		}
		if n.class != "AppleAPFSVolume" && n.class != "AppleAPFSSnapshot" {
			return
		}
		// Keep physical stores, minor numbers, volume UUIDs and parentage
		// intact. A snapshot retains the suffix of its parent volume.
		bsd, _ := n.props.get("BSD Name")
		name, _ := bsd.(vStr)
		if suffix, ok := strings.CutPrefix(string(name), "disk0s1s"); ok {
			n.props.set("BSD Name", vStr("disk1s"+suffix))
			n.props.set("BSD Unit", vNum(1))
		} else if suffix, ok := strings.CutPrefix(string(name), "disk0s2s"); ok {
			n.props.set("BSD Name", vStr("disk2s"+suffix))
			n.props.set("BSD Unit", vNum(2))
		}
		if n.class == "AppleAPFSSnapshot" {
			return
		}
		switch string(name) {
		case "disk0s1s1", "disk0s1s2":
			n.props.set("VolGroupUUID", vStr(groupUUID))
		default:
			n.props.set("VolGroupUUID", vStr(zeroUUID))
		}
		if id, idx := n.props.get("UUID"); idx >= 0 {
			if s, ok := id.(vStr); ok {
				n.props.set("UUID", vStr(intelValidUUID(string(s))))
			}
		}
		if _, idx := n.props.get("Content Hint"); idx < 0 {
			if c, idx := n.props.get("Content"); idx >= 0 {
				n.props.set("Content Hint", c)
			}
		}
	})
	// Give the physical store medium an icon so diskarbitrationd accepts it. This is
	// the same bundle/resource a Mac reports for an internal SSD.
	intelWalk(reg, func(parent, n *regNode) {
		if bsd, _ := n.props.get("BSD Name"); n.class == "IOMedia" && bsd == value(vStr("disk0")) {
			if _, idx := n.props.get("IOMediaIcon"); idx < 0 {
				n.props.set("IOMediaIcon", vDict{
					{"CFBundleIdentifier", vStr("com.apple.iokit.IOStorageFamily")},
					{"IOBundleResourceFile", vStr("Internal.icns")},
				})
			}
		}
	})
}

// intelMediaForBSDName returns every IOMedia node (chain contains IOMedia) whose BSD
// Name equals name. A correct Intel registry has exactly one for each mount device.
func intelMediaForBSDName(reg *regNode, name string) []*regNode {
	var out []*regNode
	intelWalk(reg, func(parent, n *regNode) {
		isMedia := false
		for _, c := range n.chain {
			if c == "IOMedia" {
				isMedia = true
			}
		}
		if !isMedia {
			return
		}
		if bsd, _ := n.props.get("BSD Name"); bsd == value(vStr(name)) {
			out = append(out, n)
		}
	})
	return out
}

var darwinVersion = regexp.MustCompile(`Darwin Kernel Version ([0-9]+\.[0-9]+\.[0-9]+): [ -~]*/RELEASE_X86_64`)

// intelKernelVersion is what the XNU of the root says of itself: the text ikernel
// answers kern.version with, and the release in it.
func intelKernelVersion(root string) (version, release string) {
	b, err := os.ReadFile(filepath.Join(root, "System/Library/Kernels/kernel"))
	if err != nil {
		return "", ""
	}
	m := darwinVersion.FindSubmatch(b)
	if m == nil {
		return "", ""
	}
	return string(bytes.TrimRight(m[0], "\x00")), string(m[1])
}

// installIntelRegistry writes the registry and the identity of an Intel root.
func installIntelRegistry(root string) error {
	return installIntelRegistryWithOptions(root, DefaultIntelRegistryOptions())
}

// installIntelRegistryWithOptions writes the identity, platform sidecar, registry
// and stamp for one validated Intel profile. The root is the writable target
// (prepare-session's session copy or a throwaway skeleton); the read-only source
// root is never passed here.
func installIntelRegistryWithOptions(root string, opts IntelRegistryOptions) error {
	profile := NormalizeIntelPlatformInfo(opts.Platform)
	if profile.Model == "" {
		profile = DefaultIntelPlatformInfo()
	}
	if err := ValidateIntelPlatformInfo(profile); err != nil {
		return fmt.Errorf("intel registry platform: %w", err)
	}
	dir := filepath.Join(root, registryDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeIntelIdentity(dir, root, profile); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, intelPlatformFile), []byte(FormatIntelPlatformText(profile))); err != nil {
		return err
	}
	version, _ := intelKernelVersion(root)
	return writeRegistryAndStamp(dir, nodeValue(buildIntelRegistryWithOptions(version, opts)), intelRegistryVersion)
}

// writeIntelIdentity writes the Intel identity from the same profile as the
// device tree and registry. Optional PlatformInfo fields are included so boot
// can cross-check all three sources; serials/UUIDs are not written here.
func writeIntelIdentity(dir, root string, profile IntelPlatformInfo) error {
	profile = NormalizeIntelPlatformInfo(profile)
	lines := []string{
		"machine=" + profile.Model,
		"board=" + profile.Model,
		"target_type=" + profile.TargetType,
		"board_id=" + profile.BoardID,
		"product_name=" + profile.ProductName,
		"system_type=" + strconv.Itoa(profile.SystemType),
		"hostname=Mac",
	}
	if build, version, err := readIntelBuild(root); err == nil {
		if version != "" {
			lines = append(lines, "os_version="+version)
		}
		if build != "" {
			lines = append(lines, "os_build="+build)
		}
	}
	if version, release := intelKernelVersion(root); version != "" {
		lines = append(lines, "kern_version="+version, "os_release="+release)
	}
	return writeFileAtomic(filepath.Join(dir, identityFile), []byte(strings.Join(lines, "\n")+"\n"))
}

// generateIntelRegistry regenerates the Intel identity, registry.bin and
// registry.version that srcRoot names, writing the three files into outDir.
// It reads the kernel version and SystemVersion from srcRoot but never writes
// under srcRoot: installIntelRegistry runs against a throwaway skeleton whose
// only read sources are symlinks into srcRoot, and only the three produced
// files are copied out. This keeps the read-only source byte-for-byte unchanged
// while reusing the exact production install path.
func generateIntelRegistry(srcRoot, outDir string) error {
	return generateIntelRegistryWithOptions(srcRoot, outDir, DefaultIntelRegistryOptions())
}

func generateIntelRegistryWithOptions(srcRoot, outDir string, opts IntelRegistryOptions) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	skel, err := os.MkdirTemp("", "cider-regskel-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(skel)

	kernelsDir := filepath.Join(skel, "System/Library/Kernels")
	coreServicesDir := filepath.Join(skel, "System/Library/CoreServices")
	for _, d := range []string{kernelsDir, coreServicesDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if src := filepath.Join(srcRoot, "System/Library/Kernels/kernel"); intelFileExists(src) {
		if err := os.Symlink(src, filepath.Join(kernelsDir, "kernel")); err != nil {
			return err
		}
	}
	if src := filepath.Join(srcRoot, "System/Library/CoreServices/SystemVersion.plist"); intelFileExists(src) {
		if err := os.Symlink(src, filepath.Join(coreServicesDir, "SystemVersion.plist")); err != nil {
			return err
		}
	}
	if err := installIntelRegistryWithOptions(skel, opts); err != nil {
		return err
	}
	srcDir := filepath.Join(skel, registryDir)
	for _, name := range []string{identityFile, intelPlatformFile, registryFile, registryStamp} {
		b, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return fmt.Errorf("generate intel registry: read %s: %w", name, err)
		}
		if err := writeFileAtomicMode(filepath.Join(outDir, name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// intelFileExists reports whether path is an existing regular file.
func intelFileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}
