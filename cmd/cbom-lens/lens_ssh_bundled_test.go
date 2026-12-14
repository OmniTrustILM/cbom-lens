//go:build bundledopenssl && !sensor_minimal

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	sshserver "github.com/gliderlabs/ssh"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/OmniTrustILM/cbom-lens/internal/cdxprops/ilm"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
	"github.com/OmniTrustILM/cbom-lens/internal/stats"
)

func TestLensBundledSSHWithoutPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(privateKey)
	require.NoError(t, err)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	server := sshserver.Server{HostSigners: []sshserver.Signer{signer}, MaxTimeout: 5 * time.Second}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	t.Cleanup(func() {
		require.NoError(t, server.Close())
		require.ErrorIs(t, <-finished, sshserver.ErrServerClosed)
	})
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()

	config := model.Scan{
		Ports: model.Ports{Enabled: true, IPv4: true, Ports: strconv.Itoa(int(endpoint.Port()))},
		CBOM:  model.CBOM{Version: "1.7", Extensions: []string{"ilm"}},
	}
	lens, err := NewLens(t.Context(), stats.New(t.Name()), config)
	require.NoError(t, err)
	var output bytes.Buffer
	require.NoError(t, lens.Do(t.Context(), &output))

	var document cdx.BOM
	require.NoError(t, json.Unmarshal(output.Bytes(), &document))
	require.NotNil(t, document.Components)
	require.Len(t, *document.Components, 1)
	component := (*document.Components)[0]
	require.Equal(t, ssh.KeyAlgoED25519, component.Name)
	require.NotNil(t, component.Properties)
	require.ElementsMatch(t, []cdx.Property{
		{Name: ilm.SSHHostKeyContent, Value: base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())},
		{Name: ilm.SSHHostKeyFingerprintContent, Value: strings.ReplaceAll(ssh.FingerprintLegacyMD5(signer.PublicKey()), ":", "")},
	}, *component.Properties)
	require.NotNil(t, component.Evidence)
	require.NotNil(t, component.Evidence.Occurrences)
	requireTargetLocations(t, component, "tcp://"+endpoint.String())
	var details model.ObservationContext
	require.NoError(t, json.Unmarshal([]byte((*component.Evidence.Occurrences)[0].AdditionalContext), &details))
	require.Equal(t, "native-ssh", details.Detector)
	require.Equal(t, "ssh-key-probe", details.Method)
	require.Equal(t, "ssh", details.Target.Service)
	require.Equal(t, model.EvidenceSuccessfulProbe, details.Role)
	require.False(t, details.ObservedAt.IsZero())
}
