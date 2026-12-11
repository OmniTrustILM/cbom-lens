package starttls

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type dialogue struct {
	command string
	reply   string
}

func TestDialUpgradesAndPreservesBufferedData(t *testing.T) {
	const data = "\x16\x03\x03\x00\x02\x01\x00"
	for _, test := range []struct {
		protocol Protocol
		greeting string
		dialogue []dialogue
	}{
		{
			SMTP, "220-test.example\r\n220 ready\r\n", []dialogue{
				{"EHLO localhost\r\n", "250-test.example\r\n250-starttls\r\n250 SIZE 1000\r\n"},
				{"STARTTLS\r\n", "220 Ready for TLS\r\n" + data},
			},
		},
		{
			IMAP, "* OK [CAPABILITY IMAP4rev1] ready\r\n", []dialogue{
				{"a001 CAPABILITY\r\n", "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n* OK ready\r\na001 OK capability done\r\n"},
				{"a002 STARTTLS\r\n", "* OK still ready\r\na002 OK Begin TLS\r\n" + data},
			},
		},
		{
			POP3, "+OK ready\r\n", []dialogue{
				{"CAPA\r\n", "+OK capabilities\r\nTOP\r\nSTLS\r\n.\r\n"},
				{"STLS\r\n", "+OK Begin TLS\r\n" + data},
			},
		},
	} {
		t.Run(string(test.protocol), func(t *testing.T) {
			address, done := testServer(t, test.greeting, test.dialogue)
			protocol, conn, err := Dial(t.Context(), address, "")
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			require.Equal(t, test.protocol, protocol)
			got := make([]byte, len(data))
			_, err = io.ReadFull(conn, got)
			require.NoError(t, err)
			require.Equal(t, data, string(got))
			require.NoError(t, conn.Close())
			require.NoError(t, <-done)
		})
	}
}

func TestDialRefusesUnconfirmedUpgrade(t *testing.T) {
	for _, test := range []struct {
		name     string
		greeting string
		expected Protocol
		dialogue []dialogue
	}{
		{"unrelated", "HTTP/1.1 200 OK\r\n", "", nil},
		{"bad greeting terminator", "220 host\n", "", nil},
		{"wrong expected protocol", "+OK host\r\n", IMAP, nil},
		{"SMTP not advertised", "220 host\r\n", SMTP, []dialogue{{"EHLO localhost\r\n", "250-host\r\n250 XSTARTTLS\r\n"}}},
		{"SMTP rejects upgrade", "220 host\r\n", SMTP, []dialogue{{"EHLO localhost\r\n", "250-host\r\n250 STARTTLS\r\n"}, {"STARTTLS\r\n", "454 temporarily unavailable\r\n"}}},
		{"SMTP mismatched multiline code", "220 host\r\n", SMTP, []dialogue{{"EHLO localhost\r\n", "250-STARTTLS\r\n500 failure\r\n"}}},
		{"IMAP incorrect tag", "* OK host\r\n", IMAP, []dialogue{{"a001 CAPABILITY\r\n", "* CAPABILITY IMAP4rev1 STARTTLS\r\na003 OK capability done\r\n"}}},
		{"IMAP rejects upgrade", "* OK host\r\n", IMAP, []dialogue{{"a001 CAPABILITY\r\n", "* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK done\r\n"}, {"a002 STARTTLS\r\n", "a002 NO TLS disabled\r\n"}}},
		{"IMAP refuses PREAUTH", "* PREAUTH host\r\n", "", nil},
		{"POP3 closes instead of STLS response", "+OK host\r\n", POP3, []dialogue{{"CAPA\r\n", "+OK\r\nSTLS\r\n.\r\n"}, {"STLS\r\n", ""}}},
		{"POP3 rejects CAPA", "+OK host\r\n", POP3, []dialogue{{"CAPA\r\n", "-ERR not supported\r\n"}}},
		{"overlong greeting", "220 " + strings.Repeat("a", 5000) + "\r\n", "", nil},
		{"overlong capability response", "+OK host\r\n", POP3, []dialogue{{"CAPA\r\n", "+OK\r\n" + strings.Repeat("TOP\r\n", 100) + "STLS\r\n.\r\n"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			address, done := testServer(t, test.greeting, test.dialogue)
			protocol, conn, err := Dial(t.Context(), address, test.expected)
			if conn != nil {
				_ = conn.Close()
			}
			require.ErrorIs(t, err, ErrUnavailable)
			require.Empty(t, protocol)
			require.Nil(t, conn)
			require.NoError(t, <-done)
		})
	}
}

func TestDialCancelsSilentListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	require.NoError(t, listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)))
	address := listener.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, conn, err := Dial(ctx, address, "")
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	conn, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	cancel()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("silent STARTTLS probe did not cancel")
	}
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	var data [1]byte
	_, err = conn.Read(data[:])
	require.ErrorIs(t, err, io.EOF)
}

func TestDialDelayedPOP3Upgrade(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	done := make(chan error, 1)
	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-done; runtime.GOOS == "windows" {
			require.NoError(t, err)
		}
	})
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if err = conn.SetDeadline(time.Now().Add(4 * time.Second)); err == nil {
			_, err = io.WriteString(conn, "+OK ready\r\n")
		}
		if err != nil {
			done <- err
			return
		}
		time.Sleep(1200 * time.Millisecond)
		done <- serveDialogue(conn, "", []dialogue{
			{"CAPA\r\n", "+OK capabilities\r\nSTLS\r\n.\r\n"},
			{"STLS\r\n", "+OK Begin TLS\r\n"},
		})
	}()
	protocol, conn, err := Dial(t.Context(), listener.Addr().(*net.TCPAddr).AddrPort(), "")
	if conn != nil {
		_ = conn.Close()
	}
	if runtime.GOOS == "windows" {
		require.NoError(t, err)
		require.Equal(t, POP3, protocol)
	} else {
		require.ErrorIs(t, err, ErrUnavailable)
		require.Nil(t, conn)
	}
}

func TestDialTimesOutOnSilentGreeting(t *testing.T) {
	address, done := testServer(t, "", nil)
	protocol, conn, err := Dial(t.Context(), address, "")
	require.ErrorIs(t, err, ErrUnavailable)
	require.Empty(t, protocol)
	require.Nil(t, conn)
	require.NoError(t, <-done)
}

func TestDialRequiresConcreteEndpointAndKnownProtocol(t *testing.T) {
	for _, test := range []struct {
		address  string
		expected Protocol
	}{
		{"0.0.0.0:25", SMTP},
		{"[ff02::1]:25", SMTP},
		{"127.0.0.1:0", SMTP},
		{"127.0.0.1:25", "ftp"},
	} {
		protocol, conn, err := Dial(t.Context(), netip.MustParseAddrPort(test.address), test.expected)
		require.Error(t, err)
		require.Empty(t, protocol)
		require.Nil(t, conn)
	}
}

func testServer(t *testing.T, greeting string, exchange []dialogue) (netip.AddrPort, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			done <- err
			return
		}
		done <- serveDialogue(conn, greeting, exchange)
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().(*net.TCPAddr).AddrPort(), done
}

func serveDialogue(conn net.Conn, greeting string, exchange []dialogue) error {
	if _, err := io.WriteString(conn, greeting); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	for _, step := range exchange {
		command, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if command != step.command {
			return fmt.Errorf("command %q does not match expected %q", command, step.command)
		}
		if step.reply == "" {
			return nil
		}
		if _, err := io.WriteString(conn, step.reply); err != nil {
			return err
		}
	}
	if _, err := reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("expected client to close without further commands, got %v", err)
	}
	return nil
}
