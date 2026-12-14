//go:build !sensor_minimal

package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/OmniTrustILM/cbom-lens/internal/bom"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/stretchr/testify/require"
)

const (
	artifactFixtureData = 128
	artifactOpaqueBytes = "opaque-local-fixture-only"
	artifactDecoy       = "diagnostic: CAMELLIA-256-GCM EVP_EncryptInit_ex " + artifactOpaqueBytes + "\n"
)

func TestScanArtifactEvidence(t *testing.T) {
	certificate, certificatePEM := artifactTestCertificate(t)
	contents := bytes.Join([][]byte{[]byte(artifactDecoy), certificatePEM, []byte("\x00gap\n"), certificatePEM}, nil)
	first := artifactFixtureData + len(artifactDecoy)
	second := first + len(certificatePEM) + len("\x00gap\n")
	executable := artifactTestELF(contents, true)
	strippedContents := bytes.Join([][]byte{contents[:second-artifactFixtureData], certificate}, nil)
	stripped := artifactTestELF(strippedContents, false)
	dynamic := artifactTestELFWithDynamicSegment(t, bytes.Clone(stripped))
	firmware := artifactTestZIP(t,
		artifactZIPMember{"boot/crypto.elf", zip.Deflate, executable},
		artifactZIPMember{"trust/anchor.der", zip.Store, certificate},
	)
	validator, err := bom.NewValidator(cdx.SpecVersion1_6, cdx.SpecVersion1_7)
	require.NoError(t, err)

	for _, version := range []string{"1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			for _, input := range []struct {
				name, format, architecture, section string
				contents                            []byte
				positions                           map[string][]int
				partialReason                       string
			}{
				{"program.elf", "elf", "arm64", ".rodata", executable, map[string][]int{"": {first, second}}, ""},
				{"firmware.zip", "zip", "", ".rodata", firmware, map[string][]int{"boot/crypto.elf": {first, second}, "trust/anchor.der": {0}}, ""},
				{"stripped.elf", "elf", "arm64", "", stripped, map[string][]int{"": {first, second}}, ""},
				{"stripped-dynamic.elf", "elf", "arm64", "", dynamic, map[string][]int{"": {first, second}}, "unreadable-elf-dynamic-table"},
			} {
				t.Run(input.name, func(t *testing.T) {
					doc, raw := scanArtifactFixture(t, input.name, version, input.contents)
					require.Equal(t, version, doc.SpecVersion.String())
					require.NoError(t, validator.ValidateBytes(raw))
					artifact, digest := artifactTestRoot(t, doc, input.contents)
					require.Equal(t, input.format, artifactTestProperty(artifact, "format"))
					require.Equal(t, input.architecture, artifactTestProperty(artifact, "architecture"))
					status := "complete"
					if input.partialReason != "" {
						status = "partial"
					}
					require.Equal(t, status, artifactTestProperty(artifact, "status"))
					require.Equal(t, input.partialReason, artifactTestProperty(artifact, "reason"))
					require.NotContains(t, string(raw), artifactOpaqueBytes)
					require.NotContains(t, string(raw), "BEGIN CERTIFICATE")
					checkArtifactCertificate(t, doc, digest, certificate, input.section, input.positions)
				})
			}
		})
	}
}

func TestScanArtifactUnreadableContent(t *testing.T) {
	_, certificatePEM := artifactTestCertificate(t)
	encrypted := artifactTestZIP(t, artifactZIPMember{"locked.pem", zip.Store, certificatePEM})
	for _, signature := range []struct {
		magic string
		flags int
	}{{"PK\x03\x04", 6}, {"PK\x01\x02", 8}} {
		offset := bytes.Index(encrypted, []byte(signature.magic))
		require.GreaterOrEqual(t, offset, 0)
		encrypted[offset+signature.flags] |= 1 // General-purpose ZIP encryption flag.
	}

	for _, input := range []struct {
		name       string
		contents   []byte
		rootStatus string
		member     string
	}{
		{"unknown.img", []byte(artifactDecoy), "unsupported", ""},
		{"truncated.elf", artifactTestELF(certificatePEM, true)[:70], "partial", ""},
		{"truncated.zip", encrypted[:40], "partial", ""},
		{"encrypted.zip", encrypted, "partial", "encrypted"},
	} {
		t.Run(input.name, func(t *testing.T) {
			doc, raw := scanArtifactFixture(t, input.name, "", input.contents)
			require.Equal(t, cdx.SpecVersion1_7, doc.SpecVersion)
			root, _ := artifactTestRoot(t, doc, input.contents)
			require.Equal(t, input.rootStatus, artifactTestProperty(root, "status"))
			var memberStatus string
			for _, component := range *doc.Components {
				require.NotEqual(t, cdx.ComponentTypeCryptographicAsset, component.Type)
				if component.BOMRef != root.BOMRef {
					memberStatus = artifactTestProperty(component, "status")
				}
			}
			require.Equal(t, input.member, memberStatus)
			require.NotContains(t, string(raw), artifactOpaqueBytes)
		})
	}
}

func scanArtifactFixture(t *testing.T, name, version string, contents []byte) (cdx.BOM, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, contents, 0600))
	cmd := newScanArtifactCommand()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	args := []string{path}
	if version != "" {
		args = append(args, "--cbom-version", version)
	}
	cmd.SetArgs(args)
	require.NoError(t, cmd.Execute())
	unchanged, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, contents, unchanged)
	var doc cdx.BOM
	require.NoError(t, cdx.NewBOMDecoder(bytes.NewReader(output.Bytes()), cdx.BOMFileFormatJSON).Decode(&doc))
	return doc, output.Bytes()
}

func artifactTestRoot(t *testing.T, doc cdx.BOM, contents []byte) (cdx.Component, string) {
	t.Helper()
	sum := sha256.Sum256(contents)
	digest := hex.EncodeToString(sum[:])
	require.NotNil(t, doc.Components)
	for _, component := range *doc.Components {
		if component.Type != cdx.ComponentTypeFile || component.Hashes == nil {
			continue
		}
		for _, hash := range *component.Hashes {
			if hash.Algorithm == cdx.HashAlgoSHA256 && hash.Value == digest {
				return component, "sha256:" + digest
			}
		}
	}
	t.Fatal("root artifact digest not found")
	return cdx.Component{}, ""
}

func checkArtifactCertificate(t *testing.T, doc cdx.BOM, digest string, certificate []byte, section string, want map[string][]int) {
	t.Helper()
	var matches []cdx.Component
	for _, component := range *doc.Components {
		require.NotEqual(t, cdx.ComponentTypeLibrary, component.Type, "plain text is not a library identification")
		if component.Type == cdx.ComponentTypeCryptographicAsset {
			require.NotContains(t, strings.ToLower(component.Name), "camellia")
		}
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			matches = append(matches, component)
		}
	}
	require.Len(t, matches, 1)
	cert := matches[0]
	sum := sha256.Sum256(certificate)
	require.NotNil(t, cert.Hashes)
	require.Contains(t, *cert.Hashes, cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: hex.EncodeToString(sum[:])})
	require.NotNil(t, cert.Evidence)
	require.NotNil(t, cert.Evidence.Occurrences)
	got := make(map[string][]int)
	for _, occurrence := range *cert.Evidence.Occurrences {
		var details model.ObservationContext
		require.NoError(t, json.Unmarshal([]byte(occurrence.AdditionalContext), &details))
		require.Equal(t, digest, details.Origin.Digest)
		require.Equal(t, model.EvidenceStoredArtifact, details.Role)
		require.Equal(t, "static-analysis", details.Method)
		require.NotEmpty(t, details.Target.Ref)
		if details.Origin.Member != "" {
			require.Contains(t, occurrence.Location, "!/"+details.Origin.Member)
		}
		switch details.Origin.Member {
		case "":
			require.Nil(t, details.Artifact.MemberIndex)
		case "boot/crypto.elf":
			require.Equal(t, new(0), details.Artifact.MemberIndex)
		case "trust/anchor.der":
			require.Equal(t, new(1), details.Artifact.MemberIndex)
			require.Empty(t, details.Artifact.Section)
			require.Equal(t, "der", details.Artifact.Format)
		}
		if details.Artifact.Format == "elf" {
			require.Equal(t, "arm64", details.Artifact.Architecture)
			require.Equal(t, "ELF64", details.Artifact.ELFClass)
			require.Equal(t, "little-endian", details.Artifact.ByteOrder)
			require.Equal(t, section, details.Artifact.Section)
		} else {
			require.Equal(t, "trust/anchor.der", details.Origin.Member)
		}
		require.NotNil(t, occurrence.Offset)
		got[details.Origin.Member] = append(got[details.Origin.Member], *occurrence.Offset)
	}
	require.Equal(t, want, got)
}

func artifactTestProperty(component cdx.Component, name string) string {
	if component.Properties != nil {
		for _, property := range *component.Properties {
			if property.Name == "cbom-lens:artifact:"+name {
				return property.Value
			}
		}
	}
	return ""
}

func artifactTestCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(288),
		Subject:      pkix.Name{CommonName: "Artifact fixture"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func artifactTestELFWithDynamicSegment(t *testing.T, data []byte) []byte {
	t.Helper()
	const (
		headerSize  = 64
		programSize = 56
		entrySize   = 16
	)
	order := binary.LittleEndian
	programOffset := len(data)
	data = append(data, data[headerSize:headerSize+programSize]...)
	program := elf.Prog64{
		Type: uint32(elf.PT_DYNAMIC), Flags: uint32(elf.PF_R),
		Off: uint64(programOffset + 2*programSize), Filesz: entrySize, Memsz: entrySize,
	}
	data, err := binary.Append(data, order, program)
	require.NoError(t, err)
	data = append(data, make([]byte, entrySize)...)
	order.PutUint64(data[32:], uint64(programOffset))
	order.PutUint16(data[56:], 2)
	return data
}

// artifactTestELF creates a little-endian AArch64 ET_EXEC whose one loadable
// segment contains only data. Stripping the section table preserves the data.
func artifactTestELF(contents []byte, sections bool) []byte {
	order := binary.LittleEndian
	end := artifactFixtureData + len(contents)
	const names = "\x00.rodata\x00.shstrtab\x00"
	sectionTable := (end + len(names) + 7) &^ 7
	length := end
	if sections {
		length = sectionTable + 3*64
	}
	data := make([]byte, length)
	copy(data, "\x7fELF\x02\x01\x01")
	order.PutUint16(data[16:], uint16(elf.ET_EXEC))
	order.PutUint16(data[18:], uint16(elf.EM_AARCH64))
	order.PutUint32(data[20:], 1)  // e_version
	order.PutUint64(data[32:], 64) // e_phoff
	order.PutUint16(data[52:], 64) // e_ehsize
	order.PutUint16(data[54:], 56) // e_phentsize
	order.PutUint16(data[56:], 1)  // e_phnum
	program := data[64:120]
	order.PutUint32(program, uint32(elf.PT_LOAD))
	order.PutUint32(program[4:], uint32(elf.PF_R))
	order.PutUint64(program[8:], artifactFixtureData)
	order.PutUint64(program[16:], 0x10000+artifactFixtureData)
	order.PutUint64(program[32:], uint64(len(contents)))
	order.PutUint64(program[40:], uint64(len(contents)))
	order.PutUint64(program[48:], 8)
	copy(data[artifactFixtureData:], contents)
	if sections {
		copy(data[end:], names)
		order.PutUint64(data[40:], uint64(sectionTable))
		order.PutUint16(data[58:], 64)
		order.PutUint16(data[60:], 3)
		order.PutUint16(data[62:], 2)
		rodata := data[sectionTable+64:]
		order.PutUint32(rodata, 1)
		order.PutUint32(rodata[4:], uint32(elf.SHT_PROGBITS))
		order.PutUint64(rodata[8:], uint64(elf.SHF_ALLOC))
		order.PutUint64(rodata[16:], 0x10000+artifactFixtureData)
		order.PutUint64(rodata[24:], artifactFixtureData)
		order.PutUint64(rodata[32:], uint64(len(contents)))
		order.PutUint64(rodata[48:], 8)
		strtab := data[sectionTable+128:]
		order.PutUint32(strtab, 9)
		order.PutUint32(strtab[4:], uint32(elf.SHT_STRTAB))
		order.PutUint64(strtab[24:], uint64(end))
		order.PutUint64(strtab[32:], uint64(len(names)))
		order.PutUint64(strtab[48:], 1)
	}
	return data
}

type artifactZIPMember struct {
	name     string
	method   uint16
	contents []byte
}

func artifactTestZIP(t *testing.T, members ...artifactZIPMember) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, member := range members {
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: member.name, Method: member.method})
		require.NoError(t, err)
		_, err = entry.Write(member.contents)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return output.Bytes()
}
