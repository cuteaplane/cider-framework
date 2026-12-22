// SPDX-License-Identifier: GPL-3.0-or-later

package main

// OpenCore PlatformInfo-style configuration for the Intel macOS guest.
//
// One canonical platform profile (SystemProductName/model, BoardProduct/board-id,
// product-name, target-type and system-type) feeds the device tree, the platform
// expert, the identity file and the session-side platform file. Serial numbers,
// platform UUIDs, device-identity state and network addresses are deliberately
// not part of this profile: they keep their own sources and are never invented
// or changed here.
//
// The profile is persisted as a key=value file beside identity/registry
// (System/Library/Caches/idroid/platform) and is validated against the identity
// and the registry before any prepared session is rewritten.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// intelPlatformFile is the profile sidecar written beside identity and registry.
const intelPlatformFile = "platform"

const (
	intelPlatformTargetType = "Mac"
	intelSystemTypeDesktop  = 1
	intelSystemTypePortable = 2
)

// IntelPlatformInfo is the OpenCore PlatformInfo subset this Intel guest needs.
// Field names follow PlatformInfo's meaning: Model is SystemProductName (and
// hw.model/model in IODeviceTree), BoardID is SMBIOS BoardProduct (board-id),
// ProductName is IODeviceTree product-name, TargetType is target-type and
// SystemType is system-type (1 desktop, 2 portable).
type IntelPlatformInfo struct {
	Model       string `json:"model"`
	BoardID     string `json:"board_id"`
	ProductName string `json:"product_name"`
	TargetType  string `json:"target_type"`
	SystemType  int    `json:"system_type"`
}

// IntelPlatformPreset is one named legal Intel platform preset.
type IntelPlatformPreset struct {
	Name string            `json:"name"`
	Info IntelPlatformInfo `json:"platform"`
}

// DefaultIntelPlatformInfo returns the existing verified Intel Mac preset
// (MacBookPro16,2, board-id Mac-5F9802EFE386AA28).
func DefaultIntelPlatformInfo() IntelPlatformInfo {
	return IntelPlatformInfo{
		Model:       intelModel,
		BoardID:     intelBoardID,
		ProductName: intelModel,
		TargetType:  intelPlatformTargetType,
		SystemType:  intelSystemTypePortable,
	}
}

// intelPlatformPresets contains only verified Intel presets. The default entry
// and its model name both resolve to the same preset so "-platform-preset
// default" and "-platform-preset MacBookPro16,2" are equivalent.
var intelPlatformPresets = []IntelPlatformPreset{
	{Name: "default", Info: DefaultIntelPlatformInfo()},
	{Name: intelModel, Info: DefaultIntelPlatformInfo()},
}

// IntelPlatformPresetNames returns the selectable preset names in display order.
func IntelPlatformPresetNames() []string {
	names := make([]string, 0, len(intelPlatformPresets))
	for _, p := range intelPlatformPresets {
		names = append(names, p.Name)
	}
	return names
}

// LookupIntelPlatformPreset resolves a preset name ("default" or a model).
func LookupIntelPlatformPreset(name string) (IntelPlatformInfo, bool) {
	want := strings.TrimSpace(name)
	if want == "" {
		return DefaultIntelPlatformInfo(), true
	}
	for _, p := range intelPlatformPresets {
		if strings.EqualFold(p.Name, want) {
			return p.Info, true
		}
	}
	return IntelPlatformInfo{}, false
}

// LookupIntelPlatformPresetByModel resolves a known model to its preset.
func LookupIntelPlatformPresetByModel(model string) (IntelPlatformInfo, bool) {
	want := strings.TrimSpace(model)
	for _, p := range intelPlatformPresets {
		if strings.EqualFold(p.Info.Model, want) {
			return p.Info, true
		}
	}
	return IntelPlatformInfo{}, false
}

var (
	intelModelRe   = regexp.MustCompile(`^Mac([A-Za-z]*)([0-9]+),([0-9]+)$`)
	intelBoardIDRe = regexp.MustCompile(`^Mac-[0-9A-F]{16}$`)
)

// intelModelFamily splits a Mac model into its family and major generation.
func intelModelFamily(model string) (family string, major int, ok bool) {
	m := intelModelRe.FindStringSubmatch(strings.TrimSpace(model))
	if m == nil {
		return "", 0, false
	}
	major, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, false
	}
	return m[1], major, true
}

// intelModelIsAppleSilicon reports known Apple Silicon model generations. The
// guest reports Intel x86_64 hardware; selecting an Apple Silicon SMBIOS would
// contradict the CPU/registry identity, so those models are rejected.
func intelModelIsAppleSilicon(model string) bool {
	family, major, ok := intelModelFamily(model)
	if !ok {
		return false
	}
	switch family {
	case "BookPro": // MacBookPro17,1 (M1 13-inch) and later
		return major >= 17
	case "BookAir": // MacBookAir10,1 (M1) and later
		return major >= 10
	case "Book": // Intel MacBook ends at MacBook10,1
		return major >= 11
	case "mini": // Macmini9,1 (M1) and later
		return major >= 9
	case "": // Mac13,x, Mac14,x, Mac15,x, Mac16,x are Apple Silicon
		return major >= 13
	}
	return false
}

// intelSystemTypeForModel derives portable/desktop from the model family.
func intelSystemTypeForModel(model string) int {
	family, _, ok := intelModelFamily(model)
	if !ok {
		return 0
	}
	if strings.HasPrefix(family, "Book") {
		return intelSystemTypePortable
	}
	if family == "mini" || family == "Pro" {
		return intelSystemTypeDesktop
	}
	return 0
}

// NormalizeIntelPlatformInfo fills the optional fields from the model. It does
// not accept invalid values silently; ValidateIntelPlatformInfo must follow.
func NormalizeIntelPlatformInfo(p IntelPlatformInfo) IntelPlatformInfo {
	p.Model = strings.TrimSpace(p.Model)
	p.BoardID = strings.TrimSpace(p.BoardID)
	p.ProductName = strings.TrimSpace(p.ProductName)
	p.TargetType = strings.TrimSpace(p.TargetType)
	if p.ProductName == "" {
		p.ProductName = p.Model
	}
	if p.TargetType == "" {
		p.TargetType = intelPlatformTargetType
	}
	if p.SystemType == 0 {
		p.SystemType = intelSystemTypeForModel(p.Model)
	}
	return p
}

// ValidateIntelPlatformInfo checks model/board-id/product/board-type coherence.
func ValidateIntelPlatformInfo(p IntelPlatformInfo) error {
	_, _, modelOK := intelModelFamily(p.Model)
	if !modelOK {
		return fmt.Errorf("invalid Intel Mac model %q (want SystemProductName such as %s)", p.Model, intelModel)
	}
	if intelModelIsAppleSilicon(p.Model) {
		return fmt.Errorf("model %q is an Apple Silicon Mac; the Intel guest cannot use it", p.Model)
	}
	if !intelBoardIDRe.MatchString(p.BoardID) {
		return fmt.Errorf("invalid board-id %q (want Mac- followed by 16 uppercase hex digits)", p.BoardID)
	}
	if p.ProductName != p.Model {
		return fmt.Errorf("product-name %q conflicts with model %q (OpenCore PlatformInfo keeps them equal)", p.ProductName, p.Model)
	}
	if p.TargetType != intelPlatformTargetType {
		return fmt.Errorf("target-type %q conflicts with Intel Mac target-type %q", p.TargetType, intelPlatformTargetType)
	}
	if p.SystemType != intelSystemTypeDesktop && p.SystemType != intelSystemTypePortable {
		return fmt.Errorf("system-type %d must be %d (desktop) or %d (portable)", p.SystemType, intelSystemTypeDesktop, intelSystemTypePortable)
	}
	if want := intelSystemTypeForModel(p.Model); want != 0 && want != p.SystemType {
		return fmt.Errorf("system-type %d conflicts with model %q (want %d)", p.SystemType, p.Model, want)
	}
	if preset, ok := LookupIntelPlatformPresetByModel(p.Model); ok && preset.BoardID != p.BoardID {
		return fmt.Errorf("board-id %q conflicts with preset %s board-id %q", p.BoardID, p.Model, preset.BoardID)
	}
	return nil
}

// EqualIntelPlatformInfo reports whether two normalized profiles are identical.
func EqualIntelPlatformInfo(a, b IntelPlatformInfo) bool {
	a = NormalizeIntelPlatformInfo(a)
	b = NormalizeIntelPlatformInfo(b)
	return a == b
}

// MatchIntelPlatformInfo returns a descriptive error for the first conflicting
// field between two profiles.
func MatchIntelPlatformInfo(got, want IntelPlatformInfo) error {
	got = NormalizeIntelPlatformInfo(got)
	want = NormalizeIntelPlatformInfo(want)
	switch {
	case got.Model != want.Model:
		return fmt.Errorf("model %q != %q", got.Model, want.Model)
	case got.BoardID != want.BoardID:
		return fmt.Errorf("board-id %q != %q", got.BoardID, want.BoardID)
	case got.ProductName != want.ProductName:
		return fmt.Errorf("product-name %q != %q", got.ProductName, want.ProductName)
	case got.TargetType != want.TargetType:
		return fmt.Errorf("target-type %q != %q", got.TargetType, want.TargetType)
	case got.SystemType != want.SystemType:
		return fmt.Errorf("system-type %d != %d", got.SystemType, want.SystemType)
	}
	return nil
}

// IntelPlatformOptions are the explicit PlatformInfo selection knobs exposed by
// fwprep prepare-session.
type IntelPlatformOptions struct {
	Preset      string
	Model       string
	BoardID     string
	ProductName string
	TargetType  string
	SystemType  int
	Replace     bool
}

// Specified reports whether any profile field (not -platform-replace) was set.
func (o IntelPlatformOptions) Specified() bool {
	return strings.TrimSpace(o.Preset) != "" ||
		strings.TrimSpace(o.Model) != "" ||
		strings.TrimSpace(o.BoardID) != "" ||
		strings.TrimSpace(o.ProductName) != "" ||
		strings.TrimSpace(o.TargetType) != "" ||
		o.SystemType != 0
}

// ResolveIntelPlatformOptions merges flags over a preset/default and validates.
// The boolean result reports whether the caller explicitly selected a profile.
func ResolveIntelPlatformOptions(o IntelPlatformOptions) (IntelPlatformInfo, bool, error) {
	specified := o.Specified()
	if o.Replace && !specified {
		return IntelPlatformInfo{}, false, fmt.Errorf("-platform-replace requires an explicit platform selection (-platform-preset/-platform-model/-platform-board-id)")
	}
	if !specified {
		return DefaultIntelPlatformInfo(), false, nil
	}
	base := DefaultIntelPlatformInfo()
	if strings.TrimSpace(o.Preset) != "" {
		p, ok := LookupIntelPlatformPreset(o.Preset)
		if !ok {
			return IntelPlatformInfo{}, true, fmt.Errorf("unknown platform preset %q (want %s)", o.Preset, strings.Join(IntelPlatformPresetNames(), ", "))
		}
		base = p
	}
	modelFlag := strings.TrimSpace(o.Model)
	if modelFlag != "" && !strings.EqualFold(modelFlag, base.Model) {
		if p, ok := LookupIntelPlatformPresetByModel(modelFlag); ok {
			base = p
		} else {
			// A custom Intel model needs its matching board-id from the caller;
			// silently keeping the default board-id would fabricate a pairing.
			if strings.TrimSpace(o.BoardID) == "" {
				return IntelPlatformInfo{}, true, fmt.Errorf("model %q is not a known preset; specify -platform-board-id for a custom Intel profile", modelFlag)
			}
			base.Model = modelFlag
			base.ProductName = modelFlag
			base.SystemType = 0
		}
	}
	if modelFlag != "" {
		base.Model = modelFlag
	}
	if v := strings.TrimSpace(o.BoardID); v != "" {
		base.BoardID = v
	}
	if v := strings.TrimSpace(o.ProductName); v != "" {
		base.ProductName = v
	}
	if v := strings.TrimSpace(o.TargetType); v != "" {
		base.TargetType = v
	}
	if o.SystemType != 0 {
		base.SystemType = o.SystemType
	}
	base = NormalizeIntelPlatformInfo(base)
	if err := ValidateIntelPlatformInfo(base); err != nil {
		return IntelPlatformInfo{}, true, err
	}
	return base, true, nil
}

// FormatIntelPlatformText renders the canonical platform sidecar.
func FormatIntelPlatformText(p IntelPlatformInfo) string {
	p = NormalizeIntelPlatformInfo(p)
	lines := []string{
		"model=" + p.Model,
		"board_id=" + p.BoardID,
		"product_name=" + p.ProductName,
		"target_type=" + p.TargetType,
		"system_type=" + strconv.Itoa(p.SystemType),
	}
	return strings.Join(lines, "\n") + "\n"
}

// ParseIntelPlatformText parses and validates the platform sidecar.
func ParseIntelPlatformText(text string) (IntelPlatformInfo, error) {
	kv := parseKeyValueLines(text)
	p := IntelPlatformInfo{
		Model:       strings.TrimSpace(kv["model"]),
		BoardID:     strings.TrimSpace(kv["board_id"]),
		ProductName: strings.TrimSpace(kv["product_name"]),
		TargetType:  strings.TrimSpace(kv["target_type"]),
	}
	if p.Model == "" {
		return IntelPlatformInfo{}, fmt.Errorf("platform profile has no model")
	}
	if p.BoardID == "" {
		return IntelPlatformInfo{}, fmt.Errorf("platform profile has no board_id")
	}
	if v, ok := kv["system_type"]; ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return IntelPlatformInfo{}, fmt.Errorf("platform profile system_type %q is not an integer", v)
		}
		p.SystemType = n
	}
	p = NormalizeIntelPlatformInfo(p)
	if err := ValidateIntelPlatformInfo(p); err != nil {
		return IntelPlatformInfo{}, err
	}
	return p, nil
}

func parseKeyValueLines(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		out[line[:eq]] = line[eq+1:]
	}
	return out
}

// intelIdentityInfo is the parsed subset of System/Library/Caches/idroid/identity.
type intelIdentityInfo struct {
	Machine      string
	Board        string
	TargetType   string
	Hostname     string
	OSBuild      string
	OSVersion    string
	KernVersion  string
	BoardID      string
	ProductName  string
	SystemType   int
	HasBoardID   bool
	HasProduct   bool
	HasSystemTyp bool
}

// ParseIntelIdentityText parses an identity file. Missing required fields make
// it invalid; optional PlatformInfo fields may be absent on legacy presets.
func ParseIntelIdentityText(text string) (intelIdentityInfo, error) {
	kv := parseKeyValueLines(text)
	id := intelIdentityInfo{
		Machine:     strings.TrimSpace(kv["machine"]),
		Board:       strings.TrimSpace(kv["board"]),
		TargetType:  strings.TrimSpace(kv["target_type"]),
		Hostname:    strings.TrimSpace(kv["hostname"]),
		OSBuild:     strings.TrimSpace(kv["os_build"]),
		OSVersion:   strings.TrimSpace(kv["os_version"]),
		KernVersion: strings.TrimSpace(kv["kern_version"]),
	}
	if v, ok := kv["board_id"]; ok {
		id.BoardID = strings.TrimSpace(v)
		id.HasBoardID = id.BoardID != ""
	}
	if v, ok := kv["product_name"]; ok {
		id.ProductName = strings.TrimSpace(v)
		id.HasProduct = id.ProductName != ""
	}
	if v, ok := kv["system_type"]; ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return intelIdentityInfo{}, fmt.Errorf("identity system_type %q is not an integer", v)
		}
		id.SystemType = n
		id.HasSystemTyp = true
	}
	if err := ValidateIntelIdentityStandalone(id); err != nil {
		return intelIdentityInfo{}, err
	}
	return id, nil
}

// ValidateIntelIdentityStandalone validates the model/board/product fields of
// an identity file without requiring a session platform sidecar.
func ValidateIntelIdentityStandalone(id intelIdentityInfo) error {
	if id.Machine == "" {
		return fmt.Errorf("missing machine")
	}
	if _, _, ok := intelModelFamily(id.Machine); !ok || intelModelIsAppleSilicon(id.Machine) {
		return fmt.Errorf("machine %q is not a supported Intel Mac model", id.Machine)
	}
	if id.Board == "" {
		return fmt.Errorf("missing board")
	}
	if id.Board != id.Machine {
		return fmt.Errorf("board %q conflicts with machine %q", id.Board, id.Machine)
	}
	if id.TargetType == "" {
		return fmt.Errorf("missing target_type")
	}
	if id.TargetType != intelPlatformTargetType {
		return fmt.Errorf("target_type %q conflicts with Intel target-type %q", id.TargetType, intelPlatformTargetType)
	}
	if id.OSBuild == "" {
		return fmt.Errorf("missing os_build")
	}
	if id.OSVersion == "" {
		return fmt.Errorf("missing os_version")
	}
	if id.HasBoardID && !intelBoardIDRe.MatchString(id.BoardID) {
		return fmt.Errorf("invalid board_id %q", id.BoardID)
	}
	if id.HasProduct && id.ProductName != id.Machine {
		return fmt.Errorf("product_name %q conflicts with machine %q", id.ProductName, id.Machine)
	}
	if id.HasSystemTyp {
		if id.SystemType != intelSystemTypeDesktop && id.SystemType != intelSystemTypePortable {
			return fmt.Errorf("system_type %d must be %d or %d", id.SystemType, intelSystemTypeDesktop, intelSystemTypePortable)
		}
		if want := intelSystemTypeForModel(id.Machine); want != 0 && want != id.SystemType {
			return fmt.Errorf("system_type %d conflicts with model %q (want %d)", id.SystemType, id.Machine, want)
		}
	}
	return nil
}

// IntelIdentityMatchesPlatform checks an identity against the chosen profile.
// Optional fields absent from legacy identities are filled from the profile.
func IntelIdentityMatchesPlatform(id intelIdentityInfo, p IntelPlatformInfo) error {
	p = NormalizeIntelPlatformInfo(p)
	if id.Machine != p.Model {
		return fmt.Errorf("identity machine %q conflicts with platform model %q", id.Machine, p.Model)
	}
	if id.Board != p.Model {
		return fmt.Errorf("identity board %q conflicts with platform model %q", id.Board, p.Model)
	}
	if id.TargetType != p.TargetType {
		return fmt.Errorf("identity target_type %q conflicts with platform target-type %q", id.TargetType, p.TargetType)
	}
	if id.HasBoardID && id.BoardID != p.BoardID {
		return fmt.Errorf("identity board_id %q conflicts with platform board-id %q", id.BoardID, p.BoardID)
	}
	if id.HasProduct && id.ProductName != p.ProductName {
		return fmt.Errorf("identity product_name %q conflicts with platform product-name %q", id.ProductName, p.ProductName)
	}
	if id.HasSystemTyp && id.SystemType != p.SystemType {
		return fmt.Errorf("identity system_type %d conflicts with platform system-type %d", id.SystemType, p.SystemType)
	}
	return nil
}

// IntelPlatformFromIdentity derives the profile represented by an identity,
// using the preset table when the legacy identity has no board_id.
func IntelPlatformFromIdentity(id intelIdentityInfo) (IntelPlatformInfo, error) {
	p := IntelPlatformInfo{
		Model:       id.Machine,
		BoardID:     id.BoardID,
		ProductName: id.ProductName,
		TargetType:  id.TargetType,
		SystemType:  id.SystemType,
	}
	if !id.HasProduct {
		p.ProductName = id.Machine
	}
	if !id.HasSystemTyp {
		p.SystemType = 0
	}
	if p.BoardID == "" {
		if preset, ok := LookupIntelPlatformPresetByModel(id.Machine); ok {
			p.BoardID = preset.BoardID
		} else {
			return IntelPlatformInfo{}, fmt.Errorf("existing identity for model %q has no board_id and no known preset", id.Machine)
		}
	}
	p = NormalizeIntelPlatformInfo(p)
	if err := ValidateIntelPlatformInfo(p); err != nil {
		return IntelPlatformInfo{}, err
	}
	return p, nil
}

// --- registry inspection helpers ------------------------------------------------

func intelPropString(props vDict, key string) string {
	v, _ := props.get(key)
	switch x := v.(type) {
	case vStr:
		return string(x)
	case vData:
		return string(bytes.SplitN(x, []byte{0}, 2)[0])
	}
	return ""
}

func intelPropByte(props vDict, key string) (int, bool) {
	v, _ := props.get(key)
	switch x := v.(type) {
	case vData:
		if len(x) > 0 {
			return int(x[0]), true
		}
	case vNum:
		return int(x), true
	case vU32:
		return int(x), true
	}
	return 0, false
}

func intelPlatformFromProps(props vDict) (IntelPlatformInfo, bool) {
	model := intelPropString(props, "model")
	boardID := intelPropString(props, "board-id")
	if model == "" || boardID == "" {
		return IntelPlatformInfo{}, false
	}
	p := IntelPlatformInfo{
		Model:       model,
		BoardID:     boardID,
		ProductName: intelPropString(props, "product-name"),
		TargetType:  intelPropString(props, "target-type"),
	}
	if sys, ok := intelPropByte(props, "system-type"); ok {
		p.SystemType = sys
	}
	return NormalizeIntelPlatformInfo(p), true
}

func intelChainHas(chainVal value, cls string) bool {
	arr, ok := chainVal.(vArray)
	if !ok {
		return false
	}
	for _, item := range arr {
		if s, ok := item.(vStr); ok && string(s) == cls {
			return true
		}
	}
	return false
}

// intelRegistryPlatformFromValue extracts the platform profile and battery-node
// presence from a parsed registry tree.
func intelRegistryPlatformFromValue(root value) (IntelPlatformInfo, bool, error) {
	var platformProps []vDict
	var treeProps []vDict
	sawArm := false
	battery := false
	var walk func(value)
	walk = func(v value) {
		node, children, ok := registryNodes(v)
		if !ok {
			return
		}
		cls, _ := node.get("class")
		name, _ := node.get("name")
		chain, _ := node.get("chain")
		if s, ok := cls.(vStr); ok {
			switch string(s) {
			case "AppleARMPE":
				sawArm = true
			case "IOPlatformExpertDevice":
				if pv, _ := node.get("props"); pv != nil {
					if props, ok := pv.(vDict); ok {
						platformProps = append(platformProps, props)
					}
				}
			case "AppleSmartBattery":
				battery = true
			}
		}
		if intelChainHas(chain, "IOPMPowerSource") {
			battery = true
		}
		if pv, _ := node.get("props"); pv != nil {
			if props, ok := pv.(vDict); ok {
				ns, _ := name.(vStr)
				cs, _ := cls.(vStr)
				if (string(ns) == "device-tree" || string(cs) == "IODeviceTree" || string(cs) == "IOService") && intelPropString(props, "board-id") != "" {
					treeProps = append(treeProps, props)
				}
			}
		}
		for _, child := range children {
			walk(child)
		}
	}
	walk(root)

	if len(platformProps) == 0 {
		if sawArm {
			return IntelPlatformInfo{}, battery, fmt.Errorf("registry is an Apple Silicon Mac registry (AppleARMPE), not an Intel IOPlatformExpertDevice")
		}
		return IntelPlatformInfo{}, battery, fmt.Errorf("registry has no IOPlatformExpertDevice platform node")
	}
	if len(platformProps) > 1 {
		return IntelPlatformInfo{}, battery, fmt.Errorf("registry has %d IOPlatformExpertDevice nodes, want 1", len(platformProps))
	}
	platform, ok := intelPlatformFromProps(platformProps[0])
	if !ok {
		return IntelPlatformInfo{}, battery, fmt.Errorf("IOPlatformExpertDevice has no model/board-id")
	}
	if compat := intelPropString(platformProps[0], "compatible"); compat != "" && compat != platform.Model {
		return IntelPlatformInfo{}, battery, fmt.Errorf("IOPlatformExpertDevice compatible %q conflicts with model %q", compat, platform.Model)
	}
	if len(treeProps) > 0 {
		tree, ok := intelPlatformFromProps(treeProps[0])
		if !ok {
			return IntelPlatformInfo{}, battery, fmt.Errorf("IODeviceTree root has incomplete platform properties")
		}
		if err := MatchIntelPlatformInfo(tree, platform); err != nil {
			return IntelPlatformInfo{}, battery, fmt.Errorf("IODeviceTree/IOPlatformExpertDevice conflict: %w", err)
		}
		for _, props := range treeProps[1:] {
			other, ok := intelPlatformFromProps(props)
			if ok {
				if err := MatchIntelPlatformInfo(other, platform); err != nil {
					return IntelPlatformInfo{}, battery, fmt.Errorf("multiple IODeviceTree platform nodes conflict: %w", err)
				}
			}
		}
	}
	if err := ValidateIntelPlatformInfo(platform); err != nil {
		return IntelPlatformInfo{}, battery, fmt.Errorf("invalid registry platform profile: %w", err)
	}
	return platform, battery, nil
}

func parseIntelRegistryBytes(data []byte) (value, error) {
	if len(data) < 4 || binary.LittleEndian.Uint32(data) != 0xd3 {
		return nil, fmt.Errorf("invalid registry signature")
	}
	r := registryReader{data: data[4:]}
	v, err := r.value(0)
	if err != nil {
		return nil, err
	}
	if _, _, ok := registryNodes(v); !ok || len(r.data) != 0 {
		return nil, fmt.Errorf("invalid registry root")
	}
	return v, nil
}

// --- existing session inspection -------------------------------------------------

type intelExistingState struct {
	Profile          *IntelPlatformInfo
	HasIdentity      bool
	HasPlatformFile  bool
	HasRegistry      bool
	HasRegistryStamp bool
	IdentityText     string
	PlatformText     string
	RegistryBytes    []byte
	RegistryBattery  bool
	RegistryStamp    string
}

// readIntelFileNoSymlink reads root/rel only through real directories and a
// regular file. A missing file reports exists=false; a symlink or non-regular
// component is an error, so a session import can never redirect a read outside
// the session root.
func readIntelFileNoSymlink(root, rel string) (data []byte, exists bool, err error) {
	cur := filepath.Clean(root)
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, false, fmt.Errorf("path %q escapes %s", rel, root)
		}
		cur = filepath.Join(cur, seg)
		st, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("stat %s: %w", cur, lerr)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, false, fmt.Errorf("%s is a symbolic link", cur)
		}
		if !st.IsDir() && cur != filepath.Join(filepath.Clean(root), filepath.FromSlash(rel)) {
			return nil, false, fmt.Errorf("%s is not a directory", cur)
		}
	}
	final := filepath.Join(filepath.Clean(root), filepath.FromSlash(rel))
	st, lerr := os.Lstat(final)
	if lerr != nil {
		if os.IsNotExist(lerr) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat %s: %w", final, lerr)
	}
	if !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", final)
	}
	b, rerr := os.ReadFile(final)
	if rerr != nil {
		return nil, false, fmt.Errorf("read %s: %w", final, rerr)
	}
	return b, true, nil
}

// inspectIntelExistingPlatform reads and cross-checks the existing session's
// identity, platform sidecar and registry without modifying anything.
func inspectIntelExistingPlatform(root string) (intelExistingState, error) {
	var st intelExistingState
	identityRel := path.Join(registryDir, identityFile)
	platformRel := path.Join(registryDir, intelPlatformFile)
	registryRel := path.Join(registryDir, registryFile)
	stampRel := path.Join(registryDir, registryStamp)

	idData, hasID, err := readIntelFileNoSymlink(root, identityRel)
	if err != nil {
		return st, fmt.Errorf("inspect existing identity: %w", err)
	}
	platformData, hasPlatform, err := readIntelFileNoSymlink(root, platformRel)
	if err != nil {
		return st, fmt.Errorf("inspect existing platform profile: %w", err)
	}
	regData, hasReg, err := readIntelFileNoSymlink(root, registryRel)
	if err != nil {
		return st, fmt.Errorf("inspect existing registry: %w", err)
	}
	stampData, hasStamp, err := readIntelFileNoSymlink(root, stampRel)
	if err != nil {
		return st, fmt.Errorf("inspect existing registry stamp: %w", err)
	}
	st.HasIdentity, st.HasPlatformFile, st.HasRegistry, st.HasRegistryStamp = hasID, hasPlatform, hasReg, hasStamp
	st.IdentityText = string(idData)
	st.PlatformText = string(platformData)
	st.RegistryBytes = regData
	st.RegistryStamp = strings.TrimSpace(string(stampData))
	if !hasID && !hasPlatform && !hasReg {
		return st, nil
	}

	var idInfo intelIdentityInfo
	if hasID {
		idInfo, err = ParseIntelIdentityText(st.IdentityText)
		if err != nil {
			return st, fmt.Errorf("existing session identity is present but invalid (%w); refusing to overwrite it", err)
		}
	}
	var platformProfile IntelPlatformInfo
	if hasPlatform {
		platformProfile, err = ParseIntelPlatformText(st.PlatformText)
		if err != nil {
			return st, fmt.Errorf("existing session platform profile is present but invalid (%w); refusing to overwrite it", err)
		}
	}
	var registryProfile IntelPlatformInfo
	if hasReg {
		v, perr := parseIntelRegistryBytes(regData)
		if perr != nil {
			return st, fmt.Errorf("existing session registry.bin is invalid (%w); refusing to overwrite it", perr)
		}
		registryProfile, st.RegistryBattery, err = intelRegistryPlatformFromValue(v)
		if err != nil {
			return st, fmt.Errorf("existing session registry platform: %w", err)
		}
	}

	var profile *IntelPlatformInfo
	switch {
	case hasPlatform:
		p := platformProfile
		profile = &p
		if hasReg {
			if err := MatchIntelPlatformInfo(registryProfile, platformProfile); err != nil {
				return st, fmt.Errorf("existing session platform profile conflicts with IORegistry: %w", err)
			}
		}
		if hasID {
			if err := IntelIdentityMatchesPlatform(idInfo, platformProfile); err != nil {
				return st, fmt.Errorf("existing session identity conflicts with platform profile: %w", err)
			}
		}
	case hasReg:
		p := registryProfile
		profile = &p
		if hasID {
			if err := IntelIdentityMatchesPlatform(idInfo, registryProfile); err != nil {
				return st, fmt.Errorf("existing session identity conflicts with IORegistry: %w", err)
			}
		}
	case hasID:
		p, derr := IntelPlatformFromIdentity(idInfo)
		if derr != nil {
			return st, fmt.Errorf("existing session identity: %w", derr)
		}
		profile = &p
	}
	if profile != nil {
		if err := ValidateIntelPlatformInfo(*profile); err != nil {
			return st, fmt.Errorf("existing session platform profile: %w", err)
		}
		st.Profile = profile
	}
	return st, nil
}
