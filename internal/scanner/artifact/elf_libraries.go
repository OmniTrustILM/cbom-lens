package artifact

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const maxELFMetadataBytes = 512 << 10

type elfLibraryPosition struct {
	name   string
	offset int
}

type elfDynamicEvidence struct {
	references []elfLibraryPosition
	soname     elfLibraryPosition
	hasSONAME  bool
}

func (inv *inventory) inspectELFLibraries(ctx context.Context, file *artifactFile, executable *elf.File, data []byte) {
	dynamic := executable.SectionByType(elf.SHT_DYNAMIC)
	if dynamic == nil {
		if slices.ContainsFunc(executable.Progs, func(program *elf.Prog) bool { return program.Type == elf.PT_DYNAMIC }) {
			file.incomplete(partial, "unreadable-elf-dynamic-table")
		}
		return
	}
	evidence := readELFDynamicEvidence(ctx, file, executable, data, dynamic, inv.references)
	if evidence == nil {
		return
	}
	section := elfSectionName(dynamic, slices.Index(executable.Sections, dynamic))
	inv.references -= len(evidence.references)
	for _, reference := range evidence.references {
		observation := file.observation(model.EvidenceLibraryReference, "elf-dt-needed", section, new(reference.offset))
		inv.addLibrary(reference.name, model.EvidenceLibraryReference, "artifact-library-reference@"+reference.name, []model.Observation{observation})
	}
	soname := evidence.soname
	family := cryptoLibraryFamily(soname.name)
	if family == "" {
		return
	}
	identity := file.observation(model.EvidenceUnresolvedHint, "elf-dt-soname", section, new(soname.offset))
	identity.Context.Artifact.SONAME = soname.name
	if executable.Type == elf.ET_DYN {
		exports := exportedCryptoSymbols(ctx, file, executable, data, family)
		if len(exports) >= 2 {
			identity.Context.Role = model.EvidenceLibraryCapability
			inv.addLibrary(soname.name, model.EvidenceLibraryCapability, "artifact-library-capability@"+file.ref()+"/"+soname.name, append(exports, identity))
			return
		}
	}
	file.hint = &identity
}

func readELFDynamicEvidence(ctx context.Context, file *artifactFile, executable *elf.File, data []byte, dynamic *elf.Section, referenceLimit int) *elfDynamicEvidence {
	dynamicData, names := elfLinkedTable(executable, data, dynamic)
	entrySize := 8
	if executable.Class == elf.ELFCLASS64 {
		entrySize = 16
	}
	if len(dynamicData) == 0 || len(dynamicData)%entrySize != 0 || names == nil {
		file.incomplete(partial, "unreadable-elf-dynamic-table")
		return nil
	}
	evidence := &elfDynamicEvidence{}
	for offset := 0; offset < len(dynamicData); offset += entrySize {
		if ctx.Err() != nil {
			return nil
		}
		tag, value := elfDynamicEntry(executable.ByteOrder, dynamicData[offset:offset+entrySize])
		if tag == elf.DT_NULL {
			return evidence
		}
		if !evidence.recordName(file, tag, names, value, int(dynamic.Offset)+offset, referenceLimit) {
			return nil
		}
	}
	file.incomplete(partial, "unterminated-elf-dynamic-table")
	return nil
}

func elfDynamicEntry(order binary.ByteOrder, entry []byte) (elf.DynTag, uint64) {
	if len(entry) == 16 {
		return elf.DynTag(order.Uint64(entry)), order.Uint64(entry[8:])
	}
	return elf.DynTag(order.Uint32(entry)), uint64(order.Uint32(entry[4:]))
}

func (e *elfDynamicEvidence) recordName(file *artifactFile, tag elf.DynTag, names []byte, nameOffset uint64, entryOffset, referenceLimit int) bool {
	if tag != elf.DT_NEEDED && tag != elf.DT_SONAME {
		return true
	}
	if nameOffset >= uint64(len(names)) {
		file.incomplete(partial, "invalid-elf-dynamic-name-offset")
		return true
	}
	nameBytes := elfString(names, nameOffset, 64)
	if nameBytes == nil {
		file.incomplete(partial, "unreadable-elf-dynamic-name")
		return true
	}
	name := string(nameBytes)
	if tag == elf.DT_SONAME {
		if e.hasSONAME && e.soname.name != name {
			file.incomplete(partial, "ambiguous-elf-soname")
			return false
		}
		e.soname = elfLibraryPosition{name, entryOffset}
		e.hasSONAME = true
		return true
	}
	if cryptoLibraryFamily(name) == "" {
		return true
	}
	if len(e.references) == referenceLimit {
		file.incomplete(partial, "elf-library-reference-limit")
		return true
	}
	e.references = append(e.references, elfLibraryPosition{name, entryOffset})
	return true
}

// A recognized SONAME denotes an ABI family. It can be shared by different
// implementations providing that ABI.
func cryptoLibraryFamily(name string) string {
	switch name {
	case "libcrypto.so", "libcrypto.so.1.0.0", "libcrypto.so.1.0.2", "libcrypto.so.1.1", "libcrypto.so.3":
		return "libcrypto"
	case "libssl.so", "libssl.so.1.0.0", "libssl.so.1.0.2", "libssl.so.1.1", "libssl.so.3":
		return "libssl"
	default:
		return ""
	}
}

func cryptoExport(family, symbol string) bool {
	switch family {
	case "libcrypto":
		return symbol == "EVP_EncryptInit_ex" || symbol == "EVP_DigestInit_ex" || symbol == "EVP_PKEY_new"
	case "libssl":
		return symbol == "SSL_connect" || symbol == "SSL_accept" || symbol == "SSL_read" || symbol == "SSL_write"
	default:
		return false
	}
}

func elfLinkedTable(executable *elf.File, data []byte, table *elf.Section) (entries, names []byte) {
	if table.FileSize > maxELFMetadataBytes || table.Flags&elf.SHF_COMPRESSED != 0 ||
		table.Flags&elf.SHF_ALLOC == 0 || uint64(table.Link) >= uint64(len(executable.Sections)) {
		return nil, nil
	}
	strings := executable.Sections[table.Link]
	if strings.FileSize > maxELFMetadataBytes || strings.Type != elf.SHT_STRTAB || strings.Flags&elf.SHF_COMPRESSED != 0 {
		return nil, nil
	}
	return elfRange(data, table.Offset, table.FileSize), elfRange(data, strings.Offset, strings.FileSize)
}

func exportedCryptoSymbols(ctx context.Context, file *artifactFile, executable *elf.File, data []byte, family string) []model.Observation {
	table := executable.SectionByType(elf.SHT_DYNSYM)
	if table == nil {
		return nil
	}
	entries, names := elfLinkedTable(executable, data, table)
	entrySize := elf.Sym32Size
	if executable.Class == elf.ELFCLASS64 {
		entrySize = elf.Sym64Size
	}
	if len(entries) == 0 || len(entries)%entrySize != 0 || names == nil {
		file.incomplete(partial, "unreadable-elf-symbol-table")
		return nil
	}
	order := executable.ByteOrder
	lastTerminator := bytes.LastIndexByte(names, 0)
	symbols := make(map[string]bool)
	positions := make(map[int]bool)
	var observations []model.Observation
	for offset := entrySize; offset < len(entries); offset += entrySize {
		if ctx.Err() != nil {
			return nil
		}
		entry := entries[offset : offset+entrySize]
		name := elfSymbolName(file, names, uint64(order.Uint32(entry)), lastTerminator)
		if !cryptoExport(family, name) || symbols[name] {
			continue
		}
		index, value, size, defined := elfDefinedExport(order, entry, len(executable.Sections))
		if !defined {
			continue
		}
		section := executable.Sections[index]
		position, ok := executableSymbolPosition(executable, section, data, value, size)
		if !ok || positions[position] {
			continue
		}
		symbols[name], positions[position] = true, true
		observation := file.observation(model.EvidenceLibraryCapability, "elf-soname-and-defined-export", elfSectionName(section, int(index)), new(position))
		observation.Symbol = name
		observations = append(observations, observation)
	}
	return observations
}

func elfSymbolName(file *artifactFile, names []byte, offset uint64, lastTerminator int) string {
	if offset >= uint64(len(names)) {
		file.incomplete(partial, "invalid-elf-symbol-name-offset")
		return ""
	}
	if int(offset) > lastTerminator {
		file.incomplete(partial, "unterminated-elf-symbol-name")
		return ""
	}
	return string(elfString(names, offset, 64))
}

func elfDefinedExport(order binary.ByteOrder, entry []byte, sectionCount int) (index uint16, value, size uint64, defined bool) {
	info, other := entry[12], entry[13]
	index = order.Uint16(entry[14:])
	value, size = uint64(order.Uint32(entry[4:])), uint64(order.Uint32(entry[8:]))
	if len(entry) == elf.Sym64Size {
		info, other, index = entry[4], entry[5], order.Uint16(entry[6:])
		value, size = order.Uint64(entry[8:]), order.Uint64(entry[16:])
	}
	binding, visibility := elf.ST_BIND(info), elf.ST_VISIBILITY(other)
	defined = elf.ST_TYPE(info) == elf.STT_FUNC && (binding == elf.STB_GLOBAL || binding == elf.STB_WEAK) &&
		(visibility == elf.STV_DEFAULT || visibility == elf.STV_PROTECTED) && index != 0 && int(index) < sectionCount
	return index, value, size, defined
}

func executableSymbolPosition(executable *elf.File, section *elf.Section, data []byte, value, size uint64) (int, bool) {
	const code = elf.SHF_ALLOC | elf.SHF_EXECINSTR
	if executable.Machine == elf.EM_ARM {
		// ARM Thumb function values encode the instruction-set state in bit zero.
		value &^= 1
	}
	if section.Type != elf.SHT_PROGBITS || section.Flags&code != code || section.Flags&elf.SHF_COMPRESSED != 0 ||
		value < section.Addr || size == 0 || elfRange(data, section.Offset, section.FileSize) == nil {
		return 0, false
	}
	within := value - section.Addr
	if within > section.FileSize || size > section.FileSize-within {
		return 0, false
	}
	offset := section.Offset + within
	for _, program := range executable.Progs {
		if program.Type == elf.PT_LOAD && program.Flags&elf.PF_X != 0 &&
			offset >= program.Off && value >= program.Vaddr &&
			offset-program.Off == value-program.Vaddr &&
			offset-program.Off <= program.Filesz && size <= program.Filesz-(offset-program.Off) &&
			elfRange(data, program.Off, program.Filesz) != nil {
			return int(offset), true
		}
	}
	return 0, false
}

func (inv *inventory) addLibrary(name string, role model.EvidenceRole, ref string, observations []model.Observation) {
	component := cdx.Component{
		Type: cdx.ComponentTypeLibrary, Name: name, BOMRef: ref,
		Properties: &[]cdx.Property{{Name: propertyPrefix + "claim", Value: string(role)}},
	}
	inv.detections = append(inv.detections, model.Detection{
		Source:       "ARTIFACT",
		Location:     observations[0].Location,
		Components:   []cdx.Component{component},
		Observations: observations,
	})
}
