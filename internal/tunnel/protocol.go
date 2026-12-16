package tunnel

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const (
	// UpgradeProtocol is the HTTP Upgrade protocol identifier used to hijack a connection into yamux.
	UpgradeProtocol = "freetunnel"

	// HeaderDomains carries the comma-separated list of requested domains on tunnel connect.
	HeaderDomains = "X-FreeTunnel-Domains"

	maxDomainHeaderLen = 512
)

// WriteStreamHeader writes a length-prefixed domain name at the start of a yamux stream.
func WriteStreamHeader(w io.Writer, domain string) error {
	d := strings.TrimSpace(strings.ToLower(domain))
	if d == "" || len(d) > maxDomainHeaderLen {
		return fmt.Errorf("invalid tunnel stream domain %q", domain)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(d)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := io.WriteString(w, d)
	return err
}

// ReadStreamHeader reads the length-prefixed domain name from the start of a yamux stream.
// It returns the domain and an io.Reader (preserving any buffered bytes if a bufio.Reader was used,
// though we read exact bytes directly from r without over-reading).
func ReadStreamHeader(r io.Reader) (string, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > maxDomainHeaderLen {
		return "", fmt.Errorf("invalid tunnel stream domain length: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

// BufferedConn wraps a net.Conn with a bufio.Reader so any bytes buffered during HTTP upgrade
// are drained cleanly before passing raw stream bytes to yamux.
type BufferedConn struct {
	io.ReadWriteCloser
	r *bufio.Reader
}

// NewBufferedConn wraps rwc with br.
func NewBufferedConn(rwc io.ReadWriteCloser, br *bufio.Reader) *BufferedConn {
	return &BufferedConn{ReadWriteCloser: rwc, r: br}
}

// Read reads from the buffered reader first, then seamlessly from the underlying connection.
func (b *BufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
