package walk

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
	"github.com/stretchr/testify/require"
)

func TestFS_ZIPMembers(t *testing.T) {
	t.Setenv("GODEBUG", "zipinsecurepath=0")
	archive := zipFixture(t,
		zipFixtureMember{name: "META-INF/CERT.RSA", data: "rsa"},
		zipFixtureMember{name: "signatures/Sub.dsa", data: "dsa"},
		zipFixtureMember{name: "identity.EC", data: "ec"},
		zipFixtureMember{name: "META-INF/CERT.PK7", data: "pk7"},
		zipFixtureMember{name: "META-INF/MANIFEST.MF", data: "text"},
		zipFixtureMember{name: "../outside.RSA", data: "outside"},
		zipFixtureMember{name: `META-INF\bad.RSA`, data: "bad path"},
		zipFixtureMember{name: "link.DSA", data: "identity.EC", mode: fs.ModeSymlink | 0o777},
		zipFixtureMember{name: "directory.RSA/"},
		zipFixtureMember{name: "large.EC", data: string(make([]byte, model.MaxScanFileSize+1))},
	)
	root := fstest.MapFS{
		"archive": &fstest.MapFile{Data: archive},
		"broken":  &fstest.MapFile{Data: []byte("PK\x03\x04broken")},
		"empty":   &fstest.MapFile{Data: zipFixture(t)},
		"plain":   &fstest.MapFile{Data: []byte("plain")},
	}
	source := "test-root"
	location := func(name string) string { return "filesystem://" + filepath.Join(source, name) }
	counter := stats.New(t.Name())
	actual := make(map[string]string)
	for entry, err := range FS(t.Context(), counter, root, source) {
		require.NoError(t, err)
		actual[entry.Location()] = entryText(t, entry)
	}
	require.Equal(t, map[string]string{
		location("archive") + "!/META-INF/CERT.RSA":  "rsa",
		location("archive") + "!/signatures/Sub.dsa": "dsa",
		location("archive") + "!/identity.EC":        "ec",
		location("archive") + "!/META-INF/CERT.PK7":  "pk7",
		location("broken"):                           "PK\x03\x04broken",
		location("plain"):                            "plain",
	}, actual)
	counts := maps.Collect(counter.Stats())
	require.Equal(t, "13", counts[t.Name()+"_files_total"])
	require.Equal(t, "5", counts[t.Name()+"_files_excluded"])
}

func TestFS_ZIPStops(t *testing.T) {
	t.Parallel()
	archive := zipFixture(t,
		zipFixtureMember{name: "first.RSA", data: "first"},
		zipFixtureMember{name: "second.RSA", data: "second"},
	)
	root := fstest.MapFS{"archive": &fstest.MapFile{Data: archive}}
	want := "filesystem://" + filepath.Join("test-root", "archive") + "!/first.RSA"
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var locations []string
		for entry, err := range FS(ctx, stats.New(t.Name()), root, "test-root") {
			require.NoError(t, err)
			locations = append(locations, entry.Location())
			cancel()
		}
		require.Equal(t, []string{want}, locations)
	})
	t.Run("break", func(t *testing.T) {
		var location string
		for entry, err := range FS(t.Context(), stats.New(t.Name()), root, "test-root") {
			require.NoError(t, err)
			location = entry.Location()
			break
		}
		require.Equal(t, want, location)
	})
}

func TestFS_ZIPSelectedEntryLimit(t *testing.T) {
	t.Parallel()
	const limit = 256
	members := []zipFixtureMember{{name: "META-INF/MANIFEST.MF", data: "skip"}}
	for i := range limit + 1 {
		members = append(members, zipFixtureMember{name: fmt.Sprintf("cert-%03d.RSA", i), data: "cert"})
	}
	root := fstest.MapFS{
		"first.zip":  &fstest.MapFile{Data: zipFixture(t, members...)},
		"second.zip": &fstest.MapFile{Data: zipFixture(t, zipFixtureMember{name: "next.RSA", data: "cert"})},
	}
	counter := stats.New(t.Name())
	var locations []string
	for entry, err := range FS(t.Context(), counter, root, "") {
		require.NoError(t, err)
		locations = append(locations, entry.Location())
	}
	require.Len(t, locations, limit+1)
	require.Equal(t, "filesystem://first.zip!/cert-255.RSA", locations[limit-1])
	require.Equal(t, "filesystem://second.zip!/next.RSA", locations[limit])
	counts := maps.Collect(counter.Stats())
	require.Equal(t, "261", counts[t.Name()+"_files_total"])
	require.Equal(t, "2", counts[t.Name()+"_files_excluded"])
}

func TestZIPScanBudget_ByteLimit(t *testing.T) {
	t.Parallel()
	var budget zipScanBudget
	require.False(t, budget.reserve(model.MaxScanFileSize+1))
	require.True(t, budget.reserve(model.MaxScanFileSize-1))
	require.False(t, budget.reserve(2))
	require.True(t, budget.reserve(1))
	require.False(t, budget.reserve(1))
	require.True(t, budget.reserve(0))
}

func TestZIPGlobsExcludeIncludedMembers(t *testing.T) {
	t.Parallel()
	archive := zipFixture(t,
		zipFixtureMember{name: "META-INF/signer.pem", data: "keep"},
		zipFixtureMember{name: "META-INF/ignored.PEM", data: "exclude"},
		zipFixtureMember{name: "other/signer.PEM", data: "outside include"},
		zipFixtureMember{name: "META-INF/legacy.RSA", data: "default include"},
	)
	root := fstest.MapFS{"archive": &fstest.MapFile{Data: archive}}
	filter := WithZIPGlobs([]string{"meta-inf/*.PEM"}, []string{"ignored.*"})
	var locations []string
	for entry, err := range FS(t.Context(), stats.New(t.Name()), root, "", filter) {
		require.NoError(t, err)
		locations = append(locations, entry.Location())
	}
	require.Equal(t, []string{"filesystem://archive!/META-INF/signer.pem"}, locations)
}

type zipFixtureMember struct {
	name string
	data string
	mode fs.FileMode
}

func zipFixture(t *testing.T, members ...zipFixtureMember) []byte {
	t.Helper()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, member := range members {
		header := zip.FileHeader{Name: member.name, Method: zip.Deflate}
		if member.mode != 0 {
			header.SetMode(member.mode)
		}
		output, err := writer.CreateHeader(&header)
		require.NoError(t, err)
		_, err = io.WriteString(output, member.data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return archive.Bytes()
}

func entryText(t *testing.T, entry model.Entry) string {
	t.Helper()
	input, err := entry.Open()
	require.NoError(t, err)
	data, err := io.ReadAll(input)
	require.NoError(t, err)
	require.NoError(t, input.Close())
	info, err := entry.Stat()
	require.NoError(t, err)
	require.Equal(t, int64(len(data)), info.Size())
	return string(data)
}
