// Package starttls opens unauthenticated STARTTLS connections.
package starttls

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/OmniTrustILM/cbom-lens/internal/netendpoint"
)

// Protocol is a supported plaintext protocol that can upgrade to TLS.
type Protocol string

const (
	SMTP Protocol = "smtp"
	IMAP Protocol = "imap"
	POP3 Protocol = "pop3"
)

const (
	greetingTimeout       = 200 * time.Millisecond
	upgradeTimeout        = time.Second
	windowsUpgradeTimeout = 3 * time.Second
	maxLineBytes          = 4096
	maxReplyBytes         = 32 * 1024
	maxReplyLines         = 64
)

// ErrUnavailable indicates that a supported upgrade was not confirmed.
var ErrUnavailable = errors.New("STARTTLS upgrade unavailable")

// Dial opens a TCP connection and confirms the plaintext upgrade. An empty
// expected protocol allows detection from the server greeting. On success the
// caller owns the connection and should begin the TLS handshake immediately.
func Dial(ctx context.Context, endpoint netip.AddrPort, expected Protocol) (Protocol, net.Conn, error) {
	if !netendpoint.Valid(endpoint) || !validProtocol(expected) {
		return "", nil, ErrUnavailable
	}
	address := endpoint.Addr().Unmap()
	timeout := upgradeTimeout
	if runtime.GOOS == "windows" {
		timeout = windowsUpgradeTimeout
	}
	probe, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probe, "tcp", netip.AddrPortFrom(address, endpoint.Port()).String())
	if err != nil {
		return "", nil, unavailable(ctx)
	}
	stop := context.AfterFunc(probe, func() { _ = conn.Close() })
	defer stop()
	keepOpen := false
	defer func() {
		if !keepOpen {
			_ = conn.Close()
		}
	}()

	stream := &exchange{Conn: conn, reader: bufio.NewReaderSize(conn, maxLineBytes)}
	protocol := stream.upgrade(probe, expected)
	if protocol == "" || conn.SetDeadline(time.Time{}) != nil || !stop() {
		return "", nil, unavailable(ctx)
	}
	keepOpen = true
	return protocol, stream, nil
}

func validProtocol(protocol Protocol) bool {
	return protocol == "" || protocol == SMTP || protocol == IMAP || protocol == POP3
}

func unavailable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrUnavailable
}

type exchange struct {
	net.Conn
	reader    *bufio.Reader
	bytesRead int
	linesRead int
}

func (s *exchange) Read(p []byte) (int, error) {
	return s.reader.Read(p)
}

func (s *exchange) upgrade(ctx context.Context, expected Protocol) Protocol {
	deadline, _ := ctx.Deadline()
	if s.SetReadDeadline(time.Now().Add(greetingTimeout)) != nil {
		return ""
	}
	greeting := s.line()
	protocol := greetingProtocol(greeting)
	if protocol == "" || expected != "" && expected != protocol || s.SetDeadline(deadline) != nil {
		return ""
	}
	switch protocol {
	case SMTP:
		if s.smtp(greeting) {
			return protocol
		}
	case IMAP:
		if s.imap() {
			return protocol
		}
	case POP3:
		if s.pop3() {
			return protocol
		}
	}
	return ""
}

func greetingProtocol(line string) Protocol {
	switch {
	case smtpStatus(line, "220"):
		return SMTP
	case hasStatus(line, "* OK"):
		return IMAP
	case hasStatus(line, "+OK"):
		return POP3
	default:
		return ""
	}
}

func (s *exchange) line() string {
	if s.linesRead >= maxReplyLines || s.bytesRead >= maxReplyBytes {
		return ""
	}
	line, err := s.reader.ReadSlice('\n')
	if err != nil || len(line) < 2 || line[len(line)-2] != '\r' {
		return ""
	}
	s.linesRead++
	s.bytesRead += len(line)
	if s.bytesRead > maxReplyBytes {
		return ""
	}
	return string(line[:len(line)-2])
}

func (s *exchange) command(value string) bool {
	_, err := io.WriteString(s.Conn, value+"\r\n")
	return err == nil
}

func (s *exchange) smtp(greeting string) bool {
	if ok, _ := s.smtpReply(greeting, "220"); !ok || !s.command("EHLO localhost") {
		return false
	}
	if ok, offered := s.smtpReply(s.line(), "250"); !ok || !offered || !s.command("STARTTLS") {
		return false
	}
	ok, _ := s.smtpReply(s.line(), "220")
	return ok
}

func (s *exchange) smtpReply(line, status string) (bool, bool) {
	var offered bool
	for smtpStatus(line, status) {
		if len(line) == 3 {
			return true, offered
		}
		offered = offered || hasStatus(line[4:], "STARTTLS")
		if line[3] == ' ' {
			return true, offered
		}
		line = s.line()
	}
	return false, false
}

func smtpStatus(line, status string) bool {
	return strings.HasPrefix(line, status) && (len(line) == 3 || line[3] == ' ' || line[3] == '-')
}

func (s *exchange) imap() bool {
	if !s.command("a001 CAPABILITY") {
		return false
	}
	if ok, offered := s.imapReply("a001"); !ok || !offered || !s.command("a002 STARTTLS") {
		return false
	}
	ok, _ := s.imapReply("a002")
	return ok
}

func (s *exchange) imapReply(tag string) (bool, bool) {
	var offered bool
	for {
		line := s.line()
		prefix, body, _ := strings.Cut(line, " ")
		switch {
		case prefix == tag:
			return hasStatus(body, "OK"), offered
		case prefix != "*" || hasStatus(body, "BYE"):
			return false, false
		case hasStatus(body, "CAPABILITY"):
			for token := range strings.SplitSeq(body, " ") {
				offered = offered || strings.EqualFold(token, "STARTTLS")
			}
		}
	}
}

func (s *exchange) pop3() bool {
	if !s.command("CAPA") || !hasStatus(s.line(), "+OK") {
		return false
	}
	var offered bool
	for line := s.line(); line != ""; line = s.line() {
		if line == "." {
			return offered && s.command("STLS") && hasStatus(s.line(), "+OK")
		}
		offered = offered || strings.EqualFold(line, "STLS")
	}
	return false
}

func hasStatus(line, status string) bool {
	if len(line) < len(status) || !strings.EqualFold(line[:len(status)], status) {
		return false
	}
	return len(line) == len(status) || line[len(status)] == ' '
}
