package imagesource

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/opencontainers/go-digest"
)

const (
	maxArchiveBytes   = 8 << 30
	maxArchiveEntries = 250_000
	maxPathBytes      = 4096
	maxPathDepth      = 128
	maxPathTotal      = 32 << 20
)

type inputFile struct {
	io.ReadCloser
	size int64
}

type openBlob func(digest.Digest, int64) (inputFile, error)

type input struct {
	open      func(string) (inputFile, error)
	openBlob  openBlob
	close     func() error
	directory bool
}

func openInput(ctx context.Context, path string) (input, error) {
	info, err := os.Stat(path)
	if err != nil {
		return input{}, err
	}
	switch {
	case info.IsDir():
		return openLayout(path)
	case !info.Mode().IsRegular():
		return input{}, errors.New("local image input must be a directory or a regular file")
	case info.Size() > maxArchiveBytes:
		return input{}, errors.New("image archive exceeds size limit")
	default:
		return openArchive(ctx, path)
	}
}

func openLayout(path string) (input, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return input{}, err
	}
	return input{
		directory: true,
		close:     root.Close,
		open: func(name string) (inputFile, error) {
			name = filepath.FromSlash(name)
			info, err := root.Lstat(name)
			if err != nil {
				return inputFile{}, err
			}
			if !info.Mode().IsRegular() {
				return inputFile{}, errors.New("layout entry must be a regular file")
			}
			file, err := root.Open(name)
			if err != nil {
				return inputFile{}, err
			}
			return regularInput(file)
		},
	}, nil
}

func regularInput(file *os.File) (inputFile, error) {
	info, err := file.Stat()
	if err == nil && info.Mode().IsRegular() {
		return inputFile{ReadCloser: file, size: info.Size()}, nil
	}
	_ = file.Close()
	if err == nil {
		err = errors.New("image input must be a regular file")
	}
	return inputFile{}, err
}

type archiveMember struct {
	offset, size int64
	regular      bool
}

func openArchive(ctx context.Context, path string) (input, error) {
	archive, size, closeArchive, err := archiveTar(ctx, path)
	if err != nil {
		return input{}, err
	}
	members, err := indexArchive(ctx, archive, size)
	if err != nil {
		_ = closeArchive()
		return input{}, err
	}
	return input{
		close: closeArchive,
		open: func(name string) (inputFile, error) {
			member, ok := members[name]
			if !ok {
				return inputFile{}, fs.ErrNotExist
			}
			if !member.regular {
				return inputFile{}, errors.New("image archive entry must be a regular file")
			}
			return inputFile{ReadCloser: io.NopCloser(io.NewSectionReader(archive, member.offset, member.size)), size: member.size}, nil
		},
	}, nil
}

func archiveTar(ctx context.Context, path string) (*os.File, int64, func() error, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, nil, err
	}
	archive, err := regularInput(file)
	if err != nil {
		return nil, 0, nil, err
	}
	if archive.size > maxArchiveBytes {
		_ = file.Close()
		return nil, 0, nil, errors.New("image archive exceeds size limit")
	}
	reader := bufio.NewReader(contextReader(ctx, io.NewSectionReader(file, 0, archive.size)))
	magic, _ := reader.Peek(2)
	if len(magic) != 2 || magic[0] != 0x1f || magic[1] != 0x8b {
		return file, archive.size, file.Close, nil
	}
	defer func() { _ = file.Close() }()
	return gunzipArchive(ctx, reader)
}

func gunzipArchive(ctx context.Context, input io.Reader) (*os.File, int64, func() error, error) {
	reader, err := gzip.NewReader(input)
	if err != nil {
		return nil, 0, nil, err
	}
	defer func() { _ = reader.Close() }()
	file, err := os.CreateTemp("", "cbom-lens-image-archive-*")
	if err != nil {
		return nil, 0, nil, err
	}
	closeArchive := func() error { return closeTemp(file) }
	size, err := io.Copy(file, io.LimitReader(contextReader(ctx, reader), maxArchiveBytes+1))
	if size > maxArchiveBytes {
		err = errors.New("expanded image archive exceeds size limit")
	}
	if err != nil {
		_ = closeArchive()
		return nil, 0, nil, err
	}
	return file, size, closeArchive, nil
}

func indexArchive(ctx context.Context, file io.ReaderAt, size int64) (map[string]archiveMember, error) {
	input := io.NewSectionReader(file, 0, size)
	reader := tar.NewReader(input)
	members := make(map[string]archiveMember)
	var pathBytes int
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := reader.Next()
		if err == io.EOF {
			return members, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read image archive: %w", err)
		}
		pathBytes += len(header.Name)
		if count >= maxArchiveEntries || pathBytes > maxPathTotal {
			return nil, errors.New("image archive exceeds entry or path limit")
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if err := addArchiveMember(members, input, header); err != nil {
			return nil, err
		}
	}
}

func addArchiveMember(members map[string]archiveMember, input *io.SectionReader, header *tar.Header) error {
	name, err := tarPath(header.Name, header.Typeflag == tar.TypeDir)
	if err != nil {
		return err
	}
	if _, exists := members[name]; exists {
		return fmt.Errorf("duplicate image archive entry %q", name)
	}
	if isSparse(header) {
		return errors.New("sparse image archive entries are unsupported")
	}
	if header.Typeflag != tar.TypeReg {
		// A referenced entry must fail even when a missing entry would allow format fallback.
		members[name] = archiveMember{}
		return nil
	}
	offset, err := input.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if header.Size > input.Size()-offset {
		return io.ErrUnexpectedEOF
	}
	members[name] = archiveMember{offset: offset, size: header.Size, regular: true}
	return nil
}

func isSparse(header *tar.Header) bool {
	if header.Typeflag == tar.TypeGNUSparse {
		return true
	}
	for key := range header.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return true
		}
	}
	return false
}

// tarPath accepts the conventional ./ prefix and leaves image paths in slash form.
func tarPath(name string, directory bool) (string, error) {
	if directory && (name == "." || name == "./") {
		return ".", nil
	}
	name = strings.TrimPrefix(name, "./")
	if directory {
		name = strings.TrimSuffix(name, "/")
	}
	windowsDrive := len(name) >= 3 && name[1] == ':' && name[2] == '/'
	if len(name) > maxPathBytes || strings.Count(name, "/") >= maxPathDepth || name == "." ||
		windowsDrive || strings.ContainsAny(name, "\\\x00") || !fs.ValidPath(name) {
		return "", errors.New("unsafe or oversized image path")
	}
	return name, nil
}

func closeTemp(file *os.File) error {
	return errors.Join(file.Close(), os.Remove(file.Name()))
}

type readerFunc func([]byte) (int, error)

func (r readerFunc) Read(data []byte) (int, error) {
	return r(data)
}

func contextReader(ctx context.Context, reader io.Reader) io.Reader {
	return readerFunc(func(data []byte) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return reader.Read(data)
	})
}
