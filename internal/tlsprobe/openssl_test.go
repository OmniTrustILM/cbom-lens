package tlsprobe

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const opensslRunnerTestChild = "cbom-lens-openssl-runner-test-child"

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[2] == opensslRunnerTestChild {
		time.Sleep(2200 * time.Millisecond)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestOpenSSLCommandBudgets(t *testing.T) {
	for _, test := range []struct {
		platform  string
		operation string
		want      time.Duration
	}{
		{"windows", "s_client", 8 * time.Second},
		{"windows", "list", 30 * time.Second},
		{"windows", "ciphers", 30 * time.Second},
		{"linux", "s_client", 2 * time.Second},
		{"linux", "list", 2 * time.Second},
		{"darwin", "ciphers", 2 * time.Second},
	} {
		t.Run(test.platform+"/"+test.operation, func(t *testing.T) {
			require.Equal(t, test.want, opensslCommandBudget(test.platform, test.operation))
		})
	}
}

func TestWindowsOpenSSLCatalogContext(t *testing.T) {
	start := time.Now()
	catalog, cancel := opensslCatalogContext(t.Context(), "windows")
	defer cancel()
	deadline, ok := catalog.Deadline()
	require.True(t, ok)
	require.GreaterOrEqual(t, deadline.Sub(start), 30*time.Second)
	require.Less(t, time.Until(deadline), 31*time.Second)

	parent, cancelParent := context.WithTimeout(t.Context(), time.Second)
	defer cancelParent()
	catalog, cancel = opensslCatalogContext(parent, "windows")
	defer cancel()
	want, _ := parent.Deadline()
	got, _ := catalog.Deadline()
	require.Equal(t, want, got)
	cancelParent()
	require.ErrorIs(t, catalog.Err(), context.Canceled)
}

func TestWindowsOpenSSLRunnerAllowsDelayedHandshakeAndHonorsCaller(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	run := opensslRunner(executable, "windows")
	_, status, err := run(t.Context(), "s_client", opensslRunnerTestChild)
	require.NoError(t, err)
	require.Zero(t, status)

	caller, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, _, err = run(caller, "s_client", opensslRunnerTestChild)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
