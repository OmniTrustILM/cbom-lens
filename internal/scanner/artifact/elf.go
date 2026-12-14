package artifact

import (
	"bytes"
	"cmp"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

const (
	elfMagic           = "\x7fELF"
	truncatedELFHeader = "truncated-elf-header"
)

type elfRegion struct {
	offset  uint64
	data    []byte
	section string
}

func isELF(data []byte) bool {
	return bytes.HasPrefix(data, []byte(elfMagic))
}

func (inv *inventory) inspectELF(ctx context.Context, file *artifactFile, data []byte) {
	file.format = "elf"
	if reason := checkELFHeaders(file, data); reason != "" {
		result := partial
		if reason == "unsupported-elf-encoding" || reason == "unsupported-elf-class" {
			result = unsupported
		}
		file.incomplete(result, reason)
		return
	}
	executable, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		file.incomplete(partial, "invalid-elf-header")
		return
	}
	if executable.Type != elf.ET_EXEC && executable.Type != elf.ET_DYN {
		file.incomplete(unsupported, "unsupported-elf-type")
		return
	}

	regions := elfRegions(file, executable, data)
	if inv.inspectELFRegions(ctx, file, regions) {
		inv.inspectELFLibraries(ctx, file, executable, data)
	}
}

func (inv *inventory) inspectELFRegions(ctx context.Context, file *artifactFile, regions []elfRegion) bool {
	if len(regions) == 0 {
		file.incomplete(partial, "no-readable-elf-regions")
	}
	slices.SortFunc(regions, func(a, b elfRegion) int { return cmp.Compare(a.offset, b.offset) })
	var end uint64
	for _, region := range regions {
		if region.offset < end {
			file.incomplete(partial, "overlapping-elf-regions")
			if end-region.offset >= uint64(len(region.data)) {
				continue
			}
			region.data = region.data[end-region.offset:]
			region.offset = end
		}
		inv.inspectCertificates(ctx, file, region.data, int(region.offset), region.section)
		end = region.offset + uint64(len(region.data))
		if ctx.Err() != nil {
			return false
		}
	}
	return true
}

func elfRegions(file *artifactFile, executable *elf.File, data []byte) []elfRegion {
	regions := elfSectionRegions(file, executable, data)
	for _, program := range executable.Progs {
		if program.Filesz == 0 {
			continue
		}
		body := elfRange(data, program.Off, program.Filesz)
		switch {
		case body == nil:
			file.incomplete(partial, "truncated-elf-segment")
		case program.Type == elf.PT_NOTE && file.buildID == "":
			file.buildID = gnuBuildID(body, executable.ByteOrder)
		case program.Type == elf.PT_LOAD && len(executable.Sections) == 0:
			regions = append(regions, elfRegion{offset: program.Off, data: body})
		}
	}
	return regions
}

func elfSectionRegions(file *artifactFile, executable *elf.File, data []byte) []elfRegion {
	var regions []elfRegion
	for i, section := range executable.Sections {
		if section.Type == elf.SHT_NULL || section.Type == elf.SHT_NOBITS || section.FileSize == 0 {
			continue
		}
		body := elfRange(data, section.Offset, section.FileSize)
		switch {
		case body == nil:
			file.incomplete(partial, "truncated-elf-section")
		case section.Flags&elf.SHF_COMPRESSED != 0:
			if section.Flags&elf.SHF_ALLOC != 0 {
				file.incomplete(partial, "compressed-elf-section")
			}
		case section.Type == elf.SHT_NOTE:
			if file.buildID == "" {
				file.buildID = gnuBuildID(body, executable.ByteOrder)
			}
		case section.Type == elf.SHT_PROGBITS && section.Flags&elf.SHF_ALLOC != 0:
			regions = append(regions, elfRegion{section.Offset, body, elfSectionName(section, i)})
		}
	}
	return regions
}

func elfRange(data []byte, offset, size uint64) []byte {
	if offset > uint64(len(data)) || size > uint64(len(data))-offset {
		return nil
	}
	return data[offset : offset+size]
}

func checkELFHeaders(file *artifactFile, data []byte) string {
	const (
		maxPrograms = 128
		maxSections = 512
	)
	if len(data) < 20 {
		return truncatedELFHeader
	}
	var order binary.ByteOrder
	switch elf.Data(data[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
		file.byteOrder = "little-endian"
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
		file.byteOrder = "big-endian"
	default:
		return "unsupported-elf-encoding"
	}
	file.architecture = elfArchitecture(elf.Machine(order.Uint16(data[18:])))

	var phOff, shOff uint64
	var phNum, phSize, shNum, shSize, namesIndex uint16
	var minSectionSize, minProgramSize uint16
	class := elf.Class(data[elf.EI_CLASS])
	switch class {
	case elf.ELFCLASS32:
		file.elfClass = "ELF32"
		var header elf.Header32
		if _, err := binary.Decode(data, order, &header); err != nil {
			return truncatedELFHeader
		}
		phOff, shOff = uint64(header.Phoff), uint64(header.Shoff)
		phNum, phSize, shNum, shSize, namesIndex = header.Phnum, header.Phentsize, header.Shnum, header.Shentsize, header.Shstrndx
		minSectionSize, minProgramSize = 40, 32
	case elf.ELFCLASS64:
		file.elfClass = "ELF64"
		var header elf.Header64
		if _, err := binary.Decode(data, order, &header); err != nil {
			return truncatedELFHeader
		}
		phOff, shOff = header.Phoff, header.Shoff
		phNum, phSize, shNum, shSize, namesIndex = header.Phnum, header.Phentsize, header.Shnum, header.Shentsize, header.Shstrndx
		minSectionSize, minProgramSize = 64, 56
	default:
		return "unsupported-elf-class"
	}
	if phNum > maxPrograms || shNum > maxSections || (shNum == 0 && shOff != 0) {
		return "elf-table-limit"
	}
	if !elfEntrySizeValid(phNum, phSize, minProgramSize) || !elfEntrySizeValid(shNum, shSize, minSectionSize) {
		return "invalid-elf-table"
	}
	sections := elfRange(data, shOff, uint64(shNum)*uint64(shSize))
	if sections == nil || elfRange(data, phOff, uint64(phNum)*uint64(phSize)) == nil {
		return "truncated-elf-table"
	}
	return checkELFSectionNames(data, sections, order, class, shNum, shSize, namesIndex)
}

func elfEntrySizeValid(count, entrySize, minimum uint16) bool {
	return count == 0 || entrySize >= minimum
}

func checkELFSectionNames(data, sections []byte, order binary.ByteOrder, class elf.Class, shNum, shSize, namesIndex uint16) string {
	if namesIndex == 0 {
		return ""
	}
	if namesIndex >= shNum {
		return "invalid-elf-section-names"
	}

	// debug/elf reads the whole name table and follows every name offset.
	// Keep it in the snapshot and cap both table and individual string reads.
	namesHeader := sections[int(namesIndex)*int(shSize):]
	var flags, offset, size uint64
	if class == elf.ELFCLASS64 {
		flags = order.Uint64(namesHeader[8:])
		offset, size = order.Uint64(namesHeader[24:]), order.Uint64(namesHeader[32:])
	} else {
		flags = uint64(order.Uint32(namesHeader[8:]))
		offset, size = uint64(order.Uint32(namesHeader[16:])), uint64(order.Uint32(namesHeader[20:]))
	}
	const maxNames = 16 << 10
	if elf.SectionFlag(flags)&elf.SHF_COMPRESSED != 0 || size > maxNames {
		return "elf-section-names-limit"
	}
	names := elfRange(data, offset, size)
	for i := 0; i < int(shNum); i++ {
		nameOffset := uint64(order.Uint32(sections[i*int(shSize):]))
		if elfString(names, nameOffset, 128) == nil {
			return "invalid-elf-section-names"
		}
	}
	return ""
}

func elfString(table []byte, offset uint64, limit int) []byte {
	if offset >= uint64(len(table)) {
		return nil
	}
	value := table[offset:]
	end := bytes.IndexByte(value[:min(len(value), limit+1)], 0)
	if end < 0 {
		return nil
	}
	return value[:end]
}

func elfSectionName(section *elf.Section, index int) string {
	name := section.Name
	if len(name) != 0 {
		for _, character := range name {
			if character != '.' && character != '_' && character != '-' &&
				(character < '0' || character > '9') &&
				(character < 'A' || character > 'Z') &&
				(character < 'a' || character > 'z') {
				return "section:" + strconv.Itoa(index)
			}
		}
		return name
	}
	return "section:" + strconv.Itoa(index)
}

func elfArchitecture(machine elf.Machine) string {
	switch machine {
	case elf.EM_386:
		return "386"
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_AARCH64:
		return "arm64"
	case elf.EM_MIPS:
		return "mips"
	case elf.EM_PPC:
		return "powerpc"
	case elf.EM_PPC64:
		return "powerpc64"
	case elf.EM_S390:
		return "s390"
	case elf.EM_RISCV:
		return "riscv"
	case elf.EM_NONE:
		return ""
	default:
		name := machine.String()
		if strings.ContainsRune(name, '+') {
			return "elf-machine:" + strconv.FormatUint(uint64(machine), 10)
		}
		return name
	}
}

func gnuBuildID(notes []byte, order binary.ByteOrder) string {
	// Process a limited prefix of conventional 4-byte-aligned ELF notes.
	notes = notes[:min(len(notes), 16<<10)]
	for len(notes) >= 12 {
		nameSize := uint64(order.Uint32(notes))
		descriptionSize := uint64(order.Uint32(notes[4:]))
		typ := order.Uint32(notes[8:])
		descriptionOffset := 12 + ((nameSize + 3) &^ 3)
		next := descriptionOffset + ((descriptionSize + 3) &^ 3)
		if next > uint64(len(notes)) {
			break
		}
		const gnuBuildIDType = 3
		if typ == gnuBuildIDType && nameSize == 4 && string(notes[12:16]) == "GNU\x00" &&
			descriptionSize > 0 && descriptionSize <= 64 {
			return hex.EncodeToString(notes[descriptionOffset : descriptionOffset+descriptionSize])
		}
		notes = notes[next:]
	}
	return ""
}
