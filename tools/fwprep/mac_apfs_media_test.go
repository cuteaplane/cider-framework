// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func legacyMacRegistry(t *testing.T) value {
	t.Helper()
	dt, err := parseDT(tinyMacTree())
	if err != nil {
		t.Fatal(err)
	}
	return nodeValue(buildMacRegistry(dt))
}

func TestMacAPFSMedia(t *testing.T) {
	root := legacyMacRegistry(t)
	dir := t.TempDir()
	input, output := filepath.Join(dir, "registry.bin"), filepath.Join(dir, "layer.bin")
	original := serializeRegistry(root)
	if err := os.WriteFile(input, original, 0644); err != nil {
		t.Fatal(err)
	}
	if err := registryCmd([]string{"-mac-apfs-media", input, output}); err != nil {
		t.Fatal(err)
	}
	if err := macAPFSMedia(input, input); err == nil {
		t.Fatal("overwrote input registry")
	}
	if err := macAPFSMedia(input, output); err == nil {
		t.Fatal("overwrote existing layer")
	}
	if err := macAPFSMedia(output, filepath.Join(dir, "duplicate")); err == nil {
		t.Fatal("nested APFS media")
	}
	if data, err := os.ReadFile(input); err != nil || !bytes.Equal(data, original) {
		t.Fatal("changed input")
	}
	got, err := readRegistry(output)
	if err != nil {
		t.Fatal(err)
	}
	if maxRegistryID(got) != maxRegistryID(root)+4 {
		t.Fatal("unexpected registry ID allocation")
	}

	// Resolve each volume through the scheme and its whole disk to the physical store.
	names := map[vStr]bool{}
	minors := map[value]bool{}
	count := 0
	var walk func(value, []vDict)
	walk = func(v value, path []vDict) {
		n, ch, _ := registryNodes(v)
		cls, _ := n.get("class")
		p, _ := n.get("props")
		props := p.(vDict)
		if bsd, ok := props.get("BSD Name"); ok >= 0 {
			name := bsd.(vStr)
			if names[name] {
				t.Fatalf("duplicate %s", name)
			}
			names[name] = true
			if m, i := props.get("BSD Minor"); i >= 0 {
				if minors[m] {
					t.Fatalf("duplicate minor %v", m)
				}
				minors[m] = true
			}
		}
		if cls == vStr("AppleAPFSVolume") {
			count++
			ancestors := path[len(path)-4:]
			for i, want := range []vStr{"IOMedia", "AppleAPFSContainer", "AppleAPFSMedia", "AppleAPFSContainerScheme"} {
				if c, _ := ancestors[i].get("class"); c != want {
					t.Fatalf("ancestor %d: %v", i, c)
				}
			}
			store, _ := ancestors[0].get("props")
			disk, _ := ancestors[2].get("props")
			bsd, _ := store.(vDict).get("BSD Name")
			whole, _ := disk.(vDict).get("Whole")
			name, _ := disk.(vDict).get("BSD Name")
			size, _ := disk.(vDict).get("Size")
			physicalSize, _ := store.(vDict).get("Size")
			if whole != vBool(true) || size != physicalSize || name != map[value]vStr{vStr("disk0s1"): "disk1", vStr("disk0s2"): "disk2"}[bsd] {
				t.Fatalf("wrong whole disk for %v", bsd)
			}
		}
		for _, c := range ch {
			walk(c, append(path, n))
		}
	}
	walk(got, nil)
	if count != 9 || !names["disk0s1s1"] || !names["disk0s1s2"] || !names["disk0s1s3"] || !names["disk0s1s1s1"] {
		t.Fatal("lost a mounted volume or snapshot")
	}
}

func TestMacAPFSMediaRefusesConflicts(t *testing.T) {
	for _, key := range []string{"BSD Name", "BSD Minor", "id"} {
		t.Run(key, func(t *testing.T) {
			n, _, _ := registryNodes(legacyMacRegistry(t))
			switch key {
			case "BSD Name":
				n.set("props", vDict{{key, vStr("disk2")}})
			case "BSD Minor":
				n.set("props", vDict{{key, vNum(0xffffff)}})
			case "id":
				n.set(key, vNum(^uint64(0)))
			}
			before := serializeRegistry(n)
			if addMacAPFSMedia(n) == nil || !bytes.Equal(before, serializeRegistry(n)) {
				t.Fatal("accepted or partially changed conflicting registry")
			}
		})
	}
}
