// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
)

// The legacy Mac registry hangs volumes directly off AppleAPFSContainer.
// DADiskCopyWholeDisk then walks all the way to disk0. StorageKit looks two
// parents above that whole disk for IOMedia physical stores and schedules
// another notification after 100 ms when it finds none. Give each container
// its own whole medium, keeping the BSD paths published by Cider's guest VFS.
func macAPFSMedia(input, output string) error {
	root, err := readRegistry(input)
	if err != nil {
		return err
	}
	if err := addMacAPFSMedia(root); err != nil {
		return err
	}
	// Only create a new overlay file, even when given the input or a symlink.
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, err = f.Write(serializeRegistry(root))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(output)
	}
	return err
}

func addMacAPFSMedia(root value) error {
	// Only accept fwprep's two legacy physical stores. Do not infer disk
	// numbers from traversal order or rewrite an already synthesized layout.
	type store struct {
		container vDict
		props     vDict
		volumes   vArray
	}
	var stores [2]store
	var minor uint64
	var visit func(value, vDict) error
	visit = func(v value, parent vDict) error {
		node, children, ok := registryNodes(v)
		if !ok {
			return fmt.Errorf("invalid registry node")
		}
		class, _ := node.get("class")
		p, _ := node.get("props")
		props, _ := p.(vDict)
		bsd, _ := props.get("BSD Name")
		if class == vStr("AppleAPFSMedia") || bsd == vStr("disk1") || bsd == vStr("disk2") {
			return fmt.Errorf("registry already contains synthesized disks")
		}
		if m, i := props.get("BSD Minor"); i >= 0 {
			n, ok := m.(vNum)
			if !ok || n > 0xfffffd {
				return fmt.Errorf("unsupported BSD minor")
			}
			minor = max(minor, uint64(n))
		}
		if class == vStr("AppleAPFSContainer") {
			pc, _ := parent.get("class")
			pp, _ := parent.get("props")
			physical, _ := pp.(vDict)
			name, _ := physical.get("BSD Name")
			whole, _ := physical.get("Whole")
			major, _ := physical.get("BSD Major")
			size, _ := physical.get("Size")
			bytes, _ := size.(vNum)
			block, _ := physical.get("Preferred Block Size")
			sector, _ := block.(vNum)
			writable, _ := physical.get("Writable")
			_, hasWritable := writable.(vBool)
			if pc != vStr("IOMedia") || whole != vBool(false) || major != vNum(1) || len(children) == 0 ||
				(name != vStr("disk0s1") && name != vStr("disk0s2")) || bsd != name || !hasWritable || sector == 0 || bytes < sector || bytes%sector != 0 {
				return fmt.Errorf("unsupported APFS physical store")
			}
			index := 0
			if name == vStr("disk0s2") {
				index = 1
			}
			if stores[index].container != nil {
				return fmt.Errorf("duplicate APFS store %s", name)
			}
			for _, child := range children {
				vol, _, _ := registryNodes(child)
				vc, _ := vol.get("class")
				if vc != vStr("AppleAPFSVolume") {
					return fmt.Errorf("expected legacy APFS volumes")
				}
			}
			stores[index] = store{node, physical, children}
		}
		for _, child := range children {
			if err := visit(child, node); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(root, nil); err != nil {
		return err
	}
	high := maxRegistryID(root)
	if high > ^uint64(0)-4 || stores[0].container == nil || stores[1].container == nil {
		return fmt.Errorf("expected a legacy Mac APFS registry with two stores and space for four IDs")
	}
	next := &ids{high + 1}
	for i, s := range stores {
		unit := i + 1
		name := fmt.Sprintf("disk%d", unit)
		size, _ := s.props.get("Size")
		block, _ := s.props.get("Preferred Block Size")
		writable, _ := s.props.get("Writable")
		p, _ := s.container.get("props")
		props := p.(vDict)
		props.del("BSD Name") // Only the physical store owns disk0sN.
		s.container.set("props", props)
		media := nodeValue(&regNode{name: name, class: "AppleAPFSMedia",
			chain:  []string{"AppleAPFSMedia", "IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"},
			planes: 1, id: next.take(), props: vDict{
				{"BSD Name", vStr(name)}, {"BSD Major", vNum(1)}, {"BSD Minor", vNum(minor + uint64(unit))},
				{"BSD Unit", vNum(unit)}, {"Size", size}, {"Preferred Block Size", block},
				{"Whole", vBool(true)}, {"Leaf", vBool(false)}, {"Writable", writable},
				{"Ejectable", vBool(false)}, {"Removable", vBool(false)},
				{"Content", vStr("EF57347C-0000-11AA-AA11-00306543ECAC")},
			}}).(vDict)
		scheme := nodeValue(&regNode{name: "AppleAPFSContainerScheme", class: "AppleAPFSContainerScheme",
			chain:  []string{"AppleAPFSContainerScheme", "IOPartitionScheme", "IOStorage", "IOService", "IORegistryEntry", "OSObject"},
			planes: 1, id: next.take()}).(vDict)
		scheme.set("children", s.volumes)
		media.set("children", vArray{scheme})
		s.container.set("children", vArray{media})
	}
	return nil
}
