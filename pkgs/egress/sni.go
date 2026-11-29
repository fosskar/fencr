package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

// a connection whose first bytes have already been read, so the client
// hello can be replayed to whoever ends up serving it
type prefixed struct {
	net.Conn
	reader io.Reader
}

func (p prefixed) Read(b []byte) (int, error) { return p.reader.Read(b) }

func (p prefixed) CloseWrite() error {
	closer, ok := p.Conn.(halfCloser)
	if !ok {
		return nil
	}
	return closer.CloseWrite()
}

// crypto/tls takes at most 64 KiB of handshake and a few empty or warning
// records; this bounds what it may read in case that changes
const maxHello = 1 << 17

var errHelloRead = errors.New("client hello read")

// the server name a connection is judged by, read by crypto/tls, the parser
// that ends a credential's tls, so one parser judges the hello on both
// paths. everything it read from the guest is returned for the replay
func readClientHello(conn io.Reader) ([]byte, string, error) {
	recorded := &helloReader{reader: io.LimitReader(conn, maxHello)}
	var name string
	err := tls.Server(recorded, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = hello.ServerName
			return nil, errHelloRead
		},
	}).Handshake()
	switch {
	case !errors.Is(err, errHelloRead):
		return recorded.raw, "", err
	case name == "":
		return recorded.raw, "", errors.New("no server_name")
	}
	name, err = hostName([]byte(name))
	return recorded.raw, name, err
}

// what crypto/tls sees of the guest: every read is kept, and the alert it
// sends on a refusal is dropped, since the hello is judged here, not answered
type helloReader struct {
	reader io.Reader
	raw    []byte
}

func (h *helloReader) Read(b []byte) (int, error) {
	n, err := h.reader.Read(b)
	h.raw = append(h.raw, b[:n]...)
	return n, err
}

func (h *helloReader) Write(b []byte) (int, error)      { return len(b), nil }
func (h *helloReader) Close() error                     { return nil }
func (h *helloReader) LocalAddr() net.Addr              { return nil }
func (h *helloReader) RemoteAddr() net.Addr             { return nil }
func (h *helloReader) SetDeadline(time.Time) error      { return nil }
func (h *helloReader) SetReadDeadline(time.Time) error  { return nil }
func (h *helloReader) SetWriteDeadline(time.Time) error { return nil }

// the name is echoed into the journal, where a newline would forge a line
func hostName(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("server_name is not a host name")
	}
	for _, b := range raw {
		letter := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
		digit := b >= '0' && b <= '9'
		if !letter && !digit && b != '-' && b != '.' {
			return "", errors.New("server_name is not a host name")
		}
	}
	return string(raw), nil
}
