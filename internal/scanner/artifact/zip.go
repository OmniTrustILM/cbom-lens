package artifact

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"strings"
	"unicode"
)

const (
	maxZIPEntries        = 256
	maxZIPDirectoryBytes = 256 << 10
	maxMemberBytes       = 4 << 20
	maxExpandedBytes     = 16 << 20
	maxCompressedReads   = 32 << 20

	zipLocalMagic     = "PK\x03\x04"
	zipDirectoryMagic = "PK\x01\x02"
	zipEndMagic       = "PK\x05\x06"

	zipInvalidDirectory    = "invalid-zip-directory"
	zipEncryptedMember     = "zip-encryption"
	zipInvalidMemberHeader = "invalid-member-header"
)

func isZIP(data []byte) bool {
	return bytes.HasPrefix(data, []byte(zipLocalMagic)) || bytes.HasPrefix(data, []byte(zipEndMagic))
}

type zipBudget struct {
	expanded   uint64
	compressed uint64
}

func (inv *inventory) inspectZIP(ctx context.Context, root *artifactFile, data []byte) {
	root.format = "zip"
	locals, directoryOffset, reason := zipDirectory(data)
	if reason != "" {
		result := partial
		if reason == "unsupported-zip-layout" {
			result = unsupported
		}
		root.incomplete(result, reason)
		return
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if (err != nil && !errors.Is(err, zip.ErrInsecurePath)) || reader == nil || len(reader.File) != len(locals) {
		root.incomplete(partial, zipInvalidDirectory)
		return
	}
	budget := zipBudget{expanded: maxExpandedBytes, compressed: maxCompressedReads}
	for index, entry := range reader.File {
		if ctx.Err() != nil {
			root.incomplete(partial, "time-limit")
			return
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		member := artifactFile{
			name: entry.Name, member: entry.Name, memberIndex: new(index),
			digest: root.digest, scope: root.scope, status: complete,
		}
		hash := inv.inspectMember(ctx, &member, entry, data, locals[index], directoryOffset, &budget)
		inv.detections = append(inv.detections, member.detection(hash))
		if member.status != complete {
			root.incomplete(partial, "incomplete-members")
		}
	}
}

// zipDirectory checks the complete central directory before archive/zip allocates
// member metadata. The entry count in the trailer alone does not bound that work.
func zipDirectory(data []byte) ([]uint32, uint32, string) {
	const endSize = 22
	if len(data) < endSize {
		return nil, 0, "missing-zip-directory"
	}
	tail := max(0, len(data)-(endSize+0xffff))
	index := bytes.LastIndex(data[tail:len(data)-endSize+4], []byte(zipEndMagic))
	end := tail + index
	if index < 0 || end+endSize+int(binary.LittleEndian.Uint16(data[end+20:])) != len(data) {
		return nil, 0, "missing-zip-directory"
	}
	trailer := data[end:]
	le := binary.LittleEndian
	count := int(le.Uint16(trailer[10:]))
	size, start := le.Uint32(trailer[12:]), le.Uint32(trailer[16:])
	if le.Uint16(trailer[4:]) != 0 || le.Uint16(trailer[6:]) != 0 ||
		int(le.Uint16(trailer[8:])) != count || count == 0xffff || size == 0xffffffff || start == 0xffffffff ||
		(end >= 20 && string(data[end-20:end-16]) == "PK\x06\x07") {
		return nil, 0, "unsupported-zip-layout"
	}
	if count > maxZIPEntries || size > maxZIPDirectoryBytes {
		return nil, 0, "zip-directory-limit"
	}
	if uint64(start)+uint64(size) != uint64(end) {
		return nil, 0, zipInvalidDirectory
	}

	locals := zipDirectoryEntries(data[start:end], count)
	if locals == nil {
		return nil, 0, zipInvalidDirectory
	}
	return locals, start, ""
}

func zipDirectoryEntries(central []byte, count int) []uint32 {
	const entrySize = 46
	le := binary.LittleEndian
	locals := make([]uint32, 0, count)
	for len(central) >= entrySize && len(locals) < count {
		if string(central[:4]) != zipDirectoryMagic || le.Uint16(central[34:]) != 0 {
			break
		}
		local := le.Uint32(central[42:])
		width := entrySize + int(le.Uint16(central[28:])) + int(le.Uint16(central[30:])) + int(le.Uint16(central[32:]))
		if width > len(central) {
			break
		}
		locals = append(locals, local)
		central = central[width:]
	}
	if len(central) != 0 || len(locals) != count {
		return nil
	}
	return locals
}

func (inv *inventory) inspectMember(ctx context.Context, member *artifactFile, entry *zip.File, archive []byte, local, directoryOffset uint32, budget *zipBudget) string {
	defer func() {
		if ctx.Err() != nil {
			member.incomplete(partial, "time-limit")
		}
	}()
	switch {
	case !validMemberPath(entry.Name):
		member.name, member.member = "ZIP member", ""
		member.incomplete(unsupported, "invalid-member-path")
	case entry.Flags&(1|1<<6|1<<13) != 0:
		member.incomplete(encrypted, zipEncryptedMember)
	case !entry.Mode().IsRegular():
		member.incomplete(unsupported, "unsupported-member-type")
	case entry.Method != zip.Store && entry.Method != zip.Deflate:
		member.incomplete(unsupported, "unsupported-compression")
	case entry.UncompressedSize64 > maxMemberBytes || entry.UncompressedSize64 > budget.expanded ||
		entry.CompressedSize64 > budget.compressed:
		member.incomplete(partial, "expansion-limit")
	default:
		if reason := checkZIPLocal(entry, archive, local, directoryOffset); reason != "" {
			result := partial
			if reason == zipEncryptedMember {
				result = encrypted
			}
			member.incomplete(result, reason)
			return ""
		}
		budget.expanded -= entry.UncompressedSize64
		budget.compressed -= entry.CompressedSize64
		return inv.inspectZIPContents(ctx, member, entry)
	}
	return ""
}

func (inv *inventory) inspectZIPContents(ctx context.Context, member *artifactFile, entry *zip.File) string {
	content, err := readZIPMember(ctx, entry)
	if err != nil {
		if !errors.Is(err, ctx.Err()) {
			member.incomplete(partial, "unreadable-member")
		}
		return ""
	}
	switch {
	case isELF(content):
		inv.inspectELF(ctx, member, content)
	case isZIP(content):
		member.format = "zip"
		member.incomplete(unsupported, "nested-zip")
	default:
		inv.inspectCertificateMember(ctx, member, content)
	}
	return fingerprint(content)
}

func validMemberPath(name string) bool {
	return len(name) <= 1024 && name != "." && fs.ValidPath(name) &&
		!strings.ContainsRune(name, '\\') && strings.IndexFunc(name, unicode.IsControl) == -1
}

func checkZIPLocal(entry *zip.File, archive []byte, local, directoryOffset uint32) string {
	const localSize = 30
	if local > directoryOffset || directoryOffset-local < localSize {
		return zipInvalidMemberHeader
	}
	header := archive[local:directoryOffset]
	le := binary.LittleEndian
	if string(header[:4]) != zipLocalMagic || le.Uint16(header[8:]) != entry.Method {
		return zipInvalidMemberHeader
	}
	if le.Uint16(header[6:])&(1|1<<6|1<<13) != 0 {
		return zipEncryptedMember
	}
	nameSize, extraSize := int(le.Uint16(header[26:])), int(le.Uint16(header[28:]))
	headerSize := localSize + nameSize + extraSize
	if headerSize > len(header) || entry.CompressedSize64 > uint64(len(header)-headerSize) ||
		string(header[localSize:localSize+nameSize]) != entry.Name {
		return zipInvalidMemberHeader
	}
	return ""
}

func readZIPMember(ctx context.Context, member *zip.File) ([]byte, error) {
	input, err := member.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = input.Close() }()
	return io.ReadAll(io.LimitReader(contextReader{ctx, input}, int64(member.UncompressedSize64)+1))
}
