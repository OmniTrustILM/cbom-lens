package artifact

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

func TestELFLibraryEvidence(t *testing.T) {
	for _, input := range []struct {
		name   string
		edit   func(*elf.Sym64)
		claims []string
	}{
		{"two distinct exports", nil, []string{"library-reference", "library-capability"}},
		{"local symbol", func(symbol *elf.Sym64) { symbol.Info = elf.ST_INFO(elf.STB_LOCAL, elf.STT_FUNC) }, []string{"library-reference"}},
		{"undefined symbol", func(symbol *elf.Sym64) { symbol.Shndx = 0 }, []string{"library-reference"}},
		{"aliased symbol", func(symbol *elf.Sym64) { symbol.Value -= 8 }, []string{"library-reference"}},
	} {
		t.Run(input.name, func(t *testing.T) {
			image := elfLibraryFixture(t, input.edit)
			detections := scanFixture(t, image)
			file := detections[len(detections)-1]
			root := file.Components[0]
			require.Equal(t, "complete", artifactProperty(root, "status"))
			require.Equal(t, "amd64", artifactProperty(root, "architecture"))
			require.Equal(t, "01234567", artifactProperty(root, "build-id"))
			var claims []string
			for _, detection := range detections[:len(detections)-1] {
				component := detection.Components[0]
				require.Equal(t, cdx.ComponentTypeLibrary, component.Type)
				claim := artifactProperty(component, "claim")
				claims = append(claims, claim)
				for _, observation := range detection.Observations {
					require.Equal(t, claim, string(observation.Context.Role))
					require.Equal(t, "static-analysis", observation.Context.Method)
					require.Equal(t, root.BOMRef, observation.Context.Target.Ref)
					require.Equal(t, "sha256:"+fingerprint(image), observation.Context.Origin.Digest)
					require.Equal(t, "01234567", observation.Context.Artifact.BuildID)
				}
				checkELFLibraryClaim(t, detection, claim)
			}
			require.Equal(t, input.claims, claims)
			if input.edit == nil {
				require.Len(t, file.Observations, 1)
			} else {
				require.Len(t, file.Observations, 2)
				hint := file.Observations[1]
				require.Equal(t, model.EvidenceUnresolvedHint, hint.Context.Role)
				require.Equal(t, "libcrypto.so.3", hint.Context.Artifact.SONAME)
				require.Equal(t, root.BOMRef, hint.Context.Target.Ref)
				checkLibraryPosition(t, hint, "elf-dt-soname", ".dynamic", "", 160)
			}
		})
	}
}

func TestELFARMThumbLibraryEvidence(t *testing.T) {
	detections := scanFixture(t, elfARMThumbLibraryFixture(t))
	require.Len(t, detections, 2)
	library, file := detections[0], detections[1].Components[0]
	require.Equal(t, "complete", artifactProperty(file, "status"))
	require.Equal(t, "arm", artifactProperty(file, "architecture"))
	require.Equal(t, "libcrypto.so.3", library.Components[0].Name)
	require.Equal(t, "library-capability", artifactProperty(library.Components[0], "claim"))
	require.Len(t, library.Observations, 3)
	checkLibraryPosition(t, library.Observations[0], "elf-soname-and-defined-export", ".text", "EVP_EncryptInit_ex", 128)
	checkLibraryPosition(t, library.Observations[1], "elf-soname-and-defined-export", ".text", "EVP_DigestInit_ex", 136)
}

func TestELFLibraryEvidenceInZIP(t *testing.T) {
	image := elfLibraryFixture(t, nil)
	archive := zipFixture(t, zip.Store, [][]byte{image})
	detections := scanFixture(t, archive)
	require.Len(t, detections, 4)
	member := detections[2].Components[0]
	require.NotNil(t, member.Hashes)
	require.Contains(t, *member.Hashes, cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: fingerprint(image)})
	for _, detection := range detections[:2] {
		require.Equal(t, cdx.ComponentTypeLibrary, detection.Components[0].Type)
		for _, observation := range detection.Observations {
			require.Equal(t, model.OriginArchive, observation.Context.Origin.Kind)
			require.Equal(t, "sha256:"+fingerprint(archive), observation.Context.Origin.Digest)
			require.Equal(t, "member-0", observation.Context.Origin.Member)
			require.Equal(t, new(0), observation.Context.Artifact.MemberIndex)
			require.Equal(t, member.BOMRef, observation.Context.Target.Ref)
		}
	}
}

func TestELFDynamicNameOutsideLinkedTable(t *testing.T) {
	for _, input := range []struct {
		name      string
		offset    int
		remaining string
	}{
		{name: "DT_NEEDED", offset: 144, remaining: "library-capability"},
		{name: "DT_SONAME", offset: 160, remaining: "library-reference"},
	} {
		t.Run(input.name, func(t *testing.T) {
			image := elfLibraryFixture(t, nil)
			binary.LittleEndian.PutUint64(image[input.offset+8:], uint64(len(image)))
			detections := scanFixture(t, image)
			require.Len(t, detections, 2)
			require.Equal(t, input.remaining, artifactProperty(detections[0].Components[0], "claim"))
			file := detections[1]
			require.Len(t, file.Observations, 1)
			root := file.Components[0]
			require.Equal(t, "partial", artifactProperty(root, "status"))
			require.Equal(t, "invalid-elf-dynamic-name-offset", artifactProperty(root, "reason"))
		})
	}
}

func TestELFUnreadableDynamicNamePreservesOtherEntries(t *testing.T) {
	const readable = "\x00libssl.so.3\x00libcrypto.so.3\x00"
	for _, input := range []struct {
		name   string
		tag    elf.DynTag
		broken string
	}{
		{name: "unterminated needed name", tag: elf.DT_NEEDED, broken: "unterminated"},
		{name: "SONAME past read limit", tag: elf.DT_SONAME, broken: strings.Repeat("x", 65) + "\x00"},
	} {
		t.Run(input.name, func(t *testing.T) {
			names := []byte(readable + input.broken)
			file := artifactFile{status: complete}
			evidence := elfDynamicEvidence{}
			sonameOffset := uint64(strings.Index(readable, "libcrypto.so.3"))
			require.True(t, evidence.recordName(&file, elf.DT_SONAME, names, sonameOffset, 16, 1))
			require.True(t, evidence.recordName(&file, input.tag, names, uint64(len(readable)), 32, 1))
			require.True(t, evidence.recordName(&file, elf.DT_NEEDED, names, 1, 48, 1))
			require.Equal(t, elfLibraryPosition{"libcrypto.so.3", 16}, evidence.soname)
			require.Equal(t, []elfLibraryPosition{{"libssl.so.3", 48}}, evidence.references)
			require.Equal(t, partial, file.status)
			require.Equal(t, "unreadable-elf-dynamic-name", file.reason)
		})
	}
}

func TestELFSymbolNameValidationPreservesOtherExports(t *testing.T) {
	for _, input := range []struct {
		name   string
		suffix string
		status status
		reason string
	}{
		{name: "out of range", status: partial, reason: "invalid-elf-symbol-name-offset"},
		{name: "unterminated", suffix: "unterminated", status: partial, reason: "unterminated-elf-symbol-name"},
		{name: "long unrelated name", suffix: strings.Repeat("x", 65) + "\x00", status: complete},
	} {
		t.Run(input.name, func(t *testing.T) {
			image := elfLibraryFixture(t, nil)
			executable, err := elf.NewFile(bytes.NewReader(image))
			require.NoError(t, err)
			symbols, names := executable.Section(".dynsym"), executable.Section(".dynstr")
			require.NotNil(t, symbols)
			require.NotNil(t, names)
			firstSymbol := symbols.Offset + elf.Sym64Size
			binary.LittleEndian.PutUint32(image[firstSymbol:], uint32(names.FileSize))
			if input.suffix != "" {
				original := image[names.Offset : names.Offset+names.FileSize]
				names.Offset = uint64(len(image))
				image = append(image, original...)
				image = append(image, input.suffix...)
				names.FileSize += uint64(len(input.suffix))
			}

			file := artifactFile{status: complete}
			observations := exportedCryptoSymbols(t.Context(), &file, executable, image, "libcrypto")
			require.Len(t, observations, 1)
			checkLibraryPosition(t, observations[0], "elf-soname-and-defined-export", ".text", "EVP_DigestInit_ex", 136)
			require.Equal(t, input.status, file.status)
			require.Equal(t, input.reason, file.reason)
		})
	}
}

func checkELFLibraryClaim(t *testing.T, detection model.Detection, claim string) {
	t.Helper()
	component := detection.Components[0]
	observations := detection.Observations
	switch claim {
	case "library-reference":
		require.Equal(t, "libssl.so.3", component.Name)
		require.Len(t, observations, 1)
		checkLibraryPosition(t, observations[0], "elf-dt-needed", ".dynamic", "", 144)
	case "library-capability":
		require.Equal(t, "libcrypto.so.3", component.Name)
		require.Len(t, observations, 3)
		checkLibraryPosition(t, observations[0], "elf-soname-and-defined-export", ".text", "EVP_EncryptInit_ex", 128)
		checkLibraryPosition(t, observations[1], "elf-soname-and-defined-export", ".text", "EVP_DigestInit_ex", 136)
		checkLibraryPosition(t, observations[2], "elf-dt-soname", ".dynamic", "", 160)
	}
}

func checkLibraryPosition(t *testing.T, evidence model.Observation, detector, section, symbol string, offset int) {
	t.Helper()
	require.NotNil(t, evidence.Offset)
	require.Equal(t, offset, *evidence.Offset)
	require.Equal(t, detector, evidence.Context.Detector)
	require.Equal(t, section, evidence.Context.Artifact.Section)
	require.Equal(t, symbol, evidence.Symbol)
}

// elfLibraryFixture builds a synthetic ELF64 object with metadata only. The
// executable segment is zero-filled, so the file contains no usable function.
func elfLibraryFixture(t *testing.T, edit func(*elf.Sym64)) []byte {
	t.Helper()
	const (
		va         = 0x400000
		textOffset = 128
		textSize   = 16
		dynOffset  = textOffset + textSize
		symOffset  = dynOffset + 3*16
		strOffset  = symOffset + 3*elf.Sym64Size
		dynstr     = "\x00libssl.so.3\x00libcrypto.so.3\x00EVP_EncryptInit_ex\x00EVP_DigestInit_ex\x00"
		noteOffset = (strOffset + len(dynstr) + 3) &^ 3
		nameOffset = noteOffset + 20
		shstr      = "\x00.text\x00.dynamic\x00.dynsym\x00.dynstr\x00.note.gnu.build-id\x00.shstrtab\x00"
		shOffset   = (nameOffset + len(shstr) + 7) &^ 7
	)
	sections := []elf.Section64{
		{},
		{Name: uint32(strings.Index(shstr, ".text")), Type: uint32(elf.SHT_PROGBITS),
			Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: va + textOffset, Off: textOffset, Size: textSize},
		{Name: uint32(strings.Index(shstr, ".dynamic")), Type: uint32(elf.SHT_DYNAMIC),
			Flags: uint64(elf.SHF_ALLOC), Off: dynOffset, Size: 3 * 16, Link: 4, Entsize: 16},
		{Name: uint32(strings.Index(shstr, ".dynsym")), Type: uint32(elf.SHT_DYNSYM),
			Flags: uint64(elf.SHF_ALLOC), Off: symOffset, Size: 3 * elf.Sym64Size, Link: 4, Entsize: elf.Sym64Size},
		{Name: uint32(strings.Index(shstr, ".dynstr")), Type: uint32(elf.SHT_STRTAB), Off: strOffset, Size: uint64(len(dynstr))},
		{Name: uint32(strings.Index(shstr, ".note.gnu.build-id")), Type: uint32(elf.SHT_NOTE), Off: uint64(noteOffset), Size: 20},
		{Name: uint32(strings.Index(shstr, ".shstrtab")), Type: uint32(elf.SHT_STRTAB), Off: uint64(nameOffset), Size: uint64(len(shstr))},
	}
	image := make([]byte, shOffset+len(sections)*64)
	header := elf.Header64{
		Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1,
		Phoff: 64, Shoff: uint64(shOffset), Ehsize: 64, Phentsize: 56, Phnum: 1,
		Shentsize: 64, Shnum: uint16(len(sections)), Shstrndx: 6,
	}
	copy(header.Ident[:], "\x7fELF\x02\x01\x01")
	program := elf.Prog64{
		Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: textOffset,
		Vaddr: va + textOffset, Filesz: textSize, Memsz: textSize, Align: 8,
	}
	dynamic := [3]elf.Dyn64{
		{Tag: int64(elf.DT_NEEDED), Val: uint64(strings.Index(dynstr, "libssl.so.3"))},
		{Tag: int64(elf.DT_SONAME), Val: uint64(strings.Index(dynstr, "libcrypto.so.3"))},
		{Tag: int64(elf.DT_NULL)},
	}
	symbols := [3]elf.Sym64{
		{},
		{Name: uint32(strings.Index(dynstr, "EVP_EncryptInit_ex")), Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Shndx: 1, Value: va + textOffset, Size: 8},
		{Name: uint32(strings.Index(dynstr, "EVP_DigestInit_ex")), Info: elf.ST_INFO(elf.STB_WEAK, elf.STT_FUNC), Shndx: 1, Value: va + textOffset + 8, Size: 8},
	}
	if edit != nil {
		edit(&symbols[2])
	}
	for _, block := range []struct {
		offset int
		value  any
	}{{0, header}, {64, program}, {dynOffset, dynamic}, {symOffset, symbols}, {shOffset, sections}} {
		_, err := binary.Encode(image[block.offset:], binary.LittleEndian, block.value)
		require.NoError(t, err)
	}
	copy(image[strOffset:], dynstr)
	copy(image[nameOffset:], shstr)
	copy(image[noteOffset:], "\x04\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00GNU\x00\x01\x23\x45\x67")
	return image
}

func elfARMThumbLibraryFixture(t *testing.T) []byte {
	t.Helper()
	const (
		programOffset = 52
		base          = 0x400000
		textOffset    = 128
		textSize      = 16
		dynOffset     = textOffset + textSize
		dynSize       = 16
		symOffset     = dynOffset + dynSize
		strOffset     = symOffset + 3*elf.Sym32Size
		dynstr        = "\x00libcrypto.so.3\x00EVP_EncryptInit_ex\x00EVP_DigestInit_ex\x00"
		nameOffset    = strOffset + len(dynstr)
		shstr         = "\x00.text\x00.dynamic\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
		shOffset      = (nameOffset + len(shstr) + 3) &^ 3
	)
	sections := []elf.Section32{
		{},
		{Name: uint32(strings.Index(shstr, ".text")), Type: uint32(elf.SHT_PROGBITS),
			Flags: uint32(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: base + textOffset, Off: textOffset, Size: textSize},
		{Name: uint32(strings.Index(shstr, ".dynamic")), Type: uint32(elf.SHT_DYNAMIC),
			Flags: uint32(elf.SHF_ALLOC), Addr: base + dynOffset, Off: dynOffset, Size: dynSize, Link: 4, Entsize: 8},
		{Name: uint32(strings.Index(shstr, ".dynsym")), Type: uint32(elf.SHT_DYNSYM),
			Flags: uint32(elf.SHF_ALLOC), Off: symOffset, Size: 3 * elf.Sym32Size, Link: 4, Entsize: elf.Sym32Size},
		{Name: uint32(strings.Index(shstr, ".dynstr")), Type: uint32(elf.SHT_STRTAB), Off: strOffset, Size: uint32(len(dynstr))},
		{Name: uint32(strings.Index(shstr, ".shstrtab")), Type: uint32(elf.SHT_STRTAB), Off: uint32(nameOffset), Size: uint32(len(shstr))},
	}
	header := elf.Header32{
		Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_ARM), Version: 1,
		Phoff: programOffset, Shoff: uint32(shOffset), Ehsize: programOffset, Phentsize: 32, Phnum: 2,
		Shentsize: 40, Shnum: uint16(len(sections)), Shstrndx: 5,
	}
	copy(header.Ident[:], "\x7fELF\x01\x01\x01")
	programs := [2]elf.Prog32{
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: textOffset,
			Vaddr: base + textOffset, Filesz: uint32(nameOffset - textOffset), Memsz: uint32(nameOffset - textOffset), Align: 4},
		{Type: uint32(elf.PT_DYNAMIC), Flags: uint32(elf.PF_R), Off: dynOffset,
			Vaddr: base + dynOffset, Filesz: dynSize, Memsz: dynSize, Align: 4},
	}
	dynamic := [2]elf.Dyn32{{Tag: int32(elf.DT_SONAME), Val: 1}, {Tag: int32(elf.DT_NULL)}}
	symbols := [3]elf.Sym32{
		{},
		{Name: uint32(strings.Index(dynstr, "EVP_EncryptInit_ex")), Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Shndx: 1, Value: (base + textOffset) | 1, Size: 8},
		{Name: uint32(strings.Index(dynstr, "EVP_DigestInit_ex")), Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Shndx: 1, Value: (base + textOffset + 8) | 1, Size: 8},
	}
	image := make([]byte, shOffset+len(sections)*40)
	for _, block := range []struct {
		offset int
		value  any
	}{{0, header}, {programOffset, programs}, {dynOffset, dynamic}, {symOffset, symbols}, {shOffset, sections}} {
		_, err := binary.Encode(image[block.offset:], binary.LittleEndian, block.value)
		require.NoError(t, err)
	}
	copy(image[strOffset:], dynstr)
	copy(image[nameOffset:], shstr)
	return image
}

func TestZIPPEMBundlePreservesValidCertificates(t *testing.T) {
	certificate, err := os.ReadFile("../../bom/testdata/fixtures/ed25519-cert.pem")
	require.NoError(t, err)
	const invalid = pemBegin + "\nYWJj\n" + pemEnd + "\n"
	const unterminated = pemBegin + "\nYWJj\n"
	for _, input := range []struct {
		name      string
		broken    string
		continues bool
	}{
		{name: "invalid certificate before a valid block", broken: invalid, continues: true},
		{name: "unterminated block before a valid block", broken: unterminated, continues: true},
		{name: "unterminated final block", broken: unterminated},
	} {
		t.Run(input.name, func(t *testing.T) {
			member := append(bytes.Clone(certificate), input.broken...)
			offsets := []int{0}
			if input.continues {
				offsets = append(offsets, len(member))
				member = append(member, certificate...)
			}
			archive := zipFixture(t, zip.Store, [][]byte{member})
			detections := scanFixture(t, archive)
			require.Len(t, detections, len(offsets)+2)
			for index, offset := range offsets {
				require.Len(t, detections[index].Observations, 1)
				observation := detections[index].Observations[0]
				require.Equal(t, "x509-PEM", observation.Context.Detector)
				require.Equal(t, new(offset), observation.Offset)
			}
			memberFile, bundleFile := detections[len(offsets)].Components[0], detections[len(offsets)+1].Components[0]
			require.Equal(t, "partial", artifactProperty(memberFile, "status"))
			require.Equal(t, "invalid-certificate", artifactProperty(memberFile, "reason"))
			require.Equal(t, "partial", artifactProperty(bundleFile, "status"))
			require.Equal(t, "incomplete-members", artifactProperty(bundleFile, "reason"))
		})
	}
}

func TestZIPInspectionLimitsAndIntegrity(t *testing.T) {
	payload := []byte("public fixture data")
	archive := zipFixture(t, zip.Store, [][]byte{payload})
	corrupt := bytes.Clone(archive)
	corrupt[bytes.Index(corrupt, payload)] = 'X'
	localEncryption := bytes.Clone(archive)
	localEncryption[6] |= 1 // Only the local header claims encryption.
	badLocalHeader := bytes.Clone(archive)
	binary.LittleEndian.PutUint16(badLocalHeader[26:], 0xffff)
	zip64 := bytes.Clone(archive)
	binary.LittleEndian.PutUint16(zip64[len(zip64)-12:], 0xffff)
	nested := zipFixture(t, zip.Store, [][]byte{archive})
	large := zipFixture(t, zip.Deflate, [][]byte{make([]byte, maxMemberBytes+1)})
	member := make([]byte, maxMemberBytes)
	expansion := zipFixture(t, zip.Deflate, [][]byte{member, member, member, member, member})
	many := zipFixture(t, zip.Store, make([][]byte, maxZIPEntries+1))

	for _, input := range []struct {
		name         string
		content      []byte
		rootReason   string
		memberReason string
	}{
		{"nested ZIP", nested, "incomplete-members", "nested-zip"},
		{"member expansion", large, "incomplete-members", "expansion-limit"},
		{"total expansion", expansion, "incomplete-members", "expansion-limit"},
		{"entry limit", many, "zip-directory-limit", ""},
		{"CRC integrity", corrupt, "incomplete-members", "unreadable-member"},
		{"local header bounds", badLocalHeader, "incomplete-members", "invalid-member-header"},
		{"local encryption", localEncryption, "incomplete-members", "zip-encryption"},
		{"ZIP64 basic trailer", zip64, "unsupported-zip-layout", ""},
		{"invalid framed DER", zipFixture(t, zip.Store, [][]byte{{0x30, 7, 0x30, 0, 0x30, 0, 3, 1, 0}}), "incomplete-members", "invalid-certificate"},
		{"invalid PEM", zipFixture(t, zip.Store, [][]byte{[]byte(pemBegin + "\n!\n" + pemEnd + "\n")}), "incomplete-members", "invalid-certificate"},
	} {
		t.Run(input.name, func(t *testing.T) {
			detections := scanFixture(t, input.content)
			root := detections[len(detections)-1].Components[0]
			require.Equal(t, input.rootReason, artifactProperty(root, "reason"))
			if input.memberReason == "" {
				require.Len(t, detections, 1)
				return
			}
			require.Greater(t, len(detections), 1)
			for _, detection := range detections[:len(detections)-1] {
				require.Equal(t, cdx.ComponentTypeFile, detection.Components[0].Type)
			}
			lastMember := detections[len(detections)-2].Components[0]
			require.Equal(t, input.memberReason, artifactProperty(lastMember, "reason"))
		})
	}
}

func zipFixture(t *testing.T, method uint16, members [][]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for i, contents := range members {
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("member-%d", i), Method: method})
		require.NoError(t, err)
		_, err = entry.Write(contents)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return output.Bytes()
}

func TestScanInputSizeAndCancellation(t *testing.T) {
	oversize := make([]byte, maxArtifactBytes+1)
	detections := scanFixture(t, oversize)
	require.Len(t, detections, 1)
	root := detections[0].Components[0]
	require.Equal(t, "input-size-limit", artifactProperty(root, "reason"))
	require.Nil(t, root.Hashes, "a prefix digest cannot identify the complete input")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scan(ctx, "fixture", bytes.NewReader(nil))
	require.ErrorIs(t, err, context.Canceled)

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	_, err = Scan(ctx, "fixture", cancelOnRead{cancel})
	require.ErrorIs(t, err, context.Canceled)
}

func TestScanOwnReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		detections, err := Scan(t.Context(), "fixture", delayedArtifactRead{})
		require.NoError(t, err)
		require.Len(t, detections, 1)
		root := detections[0].Components[0]
		require.Equal(t, "partial", artifactProperty(root, "status"))
		require.Equal(t, "time-limit", artifactProperty(root, "reason"))
		require.Nil(t, root.Hashes)

		readError := fmt.Errorf("fixture I/O failure")
		_, err = Scan(t.Context(), "fixture", delayedArtifactRead{err: readError})
		require.ErrorIs(t, err, readError)
	})
}

func TestZIPMemberReadDeadline(t *testing.T) {
	archive := zipFixture(t, zip.Store, [][]byte{[]byte("fixture")})
	locals, directoryOffset, reason := zipDirectory(archive)
	require.Empty(t, reason)
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	require.NoError(t, err)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	inv := inventory{}
	member := artifactFile{status: complete}
	budget := zipBudget{expanded: maxExpandedBytes, compressed: maxCompressedReads}
	hash := inv.inspectMember(ctx, &member, reader.File[0], archive, locals[0], directoryOffset, &budget)
	require.Empty(t, hash)
	require.Equal(t, partial, member.status)
	require.Equal(t, "time-limit", member.reason)
}

type delayedArtifactRead struct{ err error }

func (r delayedArtifactRead) Read(data []byte) (int, error) {
	time.Sleep(inspectionTime + time.Second)
	return copy(data, "fixture prefix"), r.err
}

type cancelOnRead struct{ cancel context.CancelFunc }

func (r cancelOnRead) Read([]byte) (int, error) {
	r.cancel()
	return 0, io.EOF
}

func scanFixture(t *testing.T, input []byte) []model.Detection {
	t.Helper()
	detections, err := Scan(t.Context(), "fixture", bytes.NewReader(input))
	require.NoError(t, err)
	require.NotEmpty(t, detections)
	return detections
}

func artifactProperty(component cdx.Component, suffix string) string {
	if component.Properties == nil {
		return ""
	}
	for _, property := range *component.Properties {
		if property.Name == propertyPrefix+suffix {
			return property.Value
		}
	}
	return ""
}

func TestELF32CertificateCandidateLimit(t *testing.T) {
	// Shape matches a DER certificate envelope but omits required fields.
	invalid := []byte{0x30, 7, 0x30, 0, 0x30, 0, 3, 1, 0}
	contents := bytes.Repeat(invalid, maxCandidates+1)
	const dataOffset = 52 + 32
	header := elf.Header32{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_ARM), Version: 1,
		Phoff: 52, Ehsize: 52, Phentsize: 32, Phnum: 1,
	}
	copy(header.Ident[:], "\x7fELF\x01\x02\x01")
	program := elf.Prog32{
		Type: uint32(elf.PT_LOAD), Off: dataOffset, Vaddr: dataOffset,
		Filesz: uint32(len(contents)), Memsz: uint32(len(contents)), Flags: uint32(elf.PF_R), Align: 4,
	}
	var input bytes.Buffer
	require.NoError(t, binary.Write(&input, binary.BigEndian, header))
	require.NoError(t, binary.Write(&input, binary.BigEndian, program))
	input.Write(contents)
	detections := scanFixture(t, input.Bytes())
	require.Len(t, detections, 1)
	root := detections[0].Components[0]
	require.Equal(t, "arm", artifactProperty(root, "architecture"))
	require.Equal(t, "ELF32", artifactProperty(root, "elf-class"))
	require.Equal(t, "big-endian", artifactProperty(root, "byte-order"))
	require.Equal(t, "partial", artifactProperty(root, "status"))
	require.Equal(t, "certificate-candidate-limit", artifactProperty(root, "reason"))
}

func TestELFArchitectureWithOtherMachineCodes(t *testing.T) {
	require.Equal(t, "EM_XTENSA", elfArchitecture(elf.EM_XTENSA))
	require.Equal(t, "elf-machine:65535", elfArchitecture(0xffff))
	require.Empty(t, elfArchitecture(elf.EM_NONE))
}

func TestELFHeaderBoundsAndUnsupportedEncodings(t *testing.T) {
	fixture := elfLibraryFixture(t, nil)
	for _, input := range []struct {
		name   string
		edit   func([]byte)
		status string
	}{
		{"unsupported-elf-encoding", func(data []byte) { data[elf.EI_DATA] = 0 }, "unsupported"},
		{"unsupported-elf-class", func(data []byte) { data[elf.EI_CLASS] = 0 }, "unsupported"},
		{"unsupported-elf-type", func(data []byte) { binary.LittleEndian.PutUint16(data[16:], uint16(elf.ET_REL)) }, "unsupported"},
		{"invalid-elf-header", func(data []byte) { data[elf.EI_VERSION] = 0 }, "partial"},
		{"invalid-elf-table", func(data []byte) { binary.LittleEndian.PutUint16(data[54:], 1) }, "partial"},
		{"elf-table-limit", func(data []byte) { binary.LittleEndian.PutUint16(data[60:], 0xffff) }, "partial"},
		{"invalid-elf-section-names", func(data []byte) { binary.LittleEndian.PutUint16(data[62:], 0xffff) }, "partial"},
	} {
		t.Run(input.name, func(t *testing.T) {
			image := bytes.Clone(fixture)
			input.edit(image)
			detections := scanFixture(t, image)
			require.Len(t, detections, 1)
			root := detections[0].Components[0]
			require.Equal(t, input.status, artifactProperty(root, "status"))
			require.Equal(t, input.name, artifactProperty(root, "reason"))
		})
	}
}
