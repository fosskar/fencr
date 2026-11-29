package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// handshake bytes cut into tls records of at most size bytes each
func records(handshake []byte, size int) []byte {
	var out []byte
	for len(handshake) > 0 {
		n := min(size, len(handshake))
		out = append(out, 0x16, 3, 1)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, handshake[:n]...)
		handshake = handshake[n:]
	}
	return out
}

// what the guest sends, in tcp writes of at most chunk bytes, read the way
// route reads it; rest is whatever the replay hands on after the hello
func readHello(t *testing.T, input []byte, chunk int) (raw []byte, name string, rest []byte, err error) {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	if err := server.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		for sent := input; len(sent) > 0; {
			n := min(chunk, len(sent))
			if _, err := client.Write(sent[:n]); err != nil {
				return
			}
			sent = sent[n:]
		}
		client.Close()
	}()
	raw, name, err = readClientHello(server)
	if err != nil {
		return raw, name, nil, err
	}
	rest, readErr := io.ReadAll(io.MultiReader(bytes.NewReader(raw), server))
	if readErr != nil {
		t.Fatal(readErr)
	}
	return raw, name, rest, nil
}

// a conn that keeps what a tls client writes and ends its handshake there
type capture struct {
	net.Conn
	written []byte
}

func (c *capture) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	return len(b), nil
}
func (c *capture) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *capture) Close() error                     { return nil }
func (c *capture) SetDeadline(time.Time) error      { return nil }
func (c *capture) SetReadDeadline(time.Time) error  { return nil }
func (c *capture) SetWriteDeadline(time.Time) error { return nil }

// the records a real go client sends first: x25519mlkem768 by default, so
// the key share alone is over a kilobyte
func clientHello(t testing.TB, config *tls.Config) []byte {
	t.Helper()
	conn := &capture{}
	if err := tls.Client(conn, config).Handshake(); err == nil {
		t.Fatal("a handshake with no server completed")
	}
	if len(conn.written) == 0 {
		t.Fatal("the client sent nothing")
	}
	return conn.written
}

// an ECHConfigList with one x25519 config whose outer name is publicName
func echConfigList(t testing.TB, publicName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contents := []byte{7, 0x00, 0x20}
	contents = binary.BigEndian.AppendUint16(contents, 32)
	contents = append(contents, key.PublicKey().Bytes()...)
	contents = append(contents, 0, 4, 0, 1, 0, 1) // hkdf-sha256, aes-128-gcm
	contents = append(contents, 0, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = append(contents, 0, 0)
	config := []byte{0xfe, 0x0d}
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

func TestARealClientHelloIsRead(t *testing.T) {
	long := make([]string, 100)
	for at := range long {
		long[at] = strings.Repeat("h", 200)
	}
	for _, test := range []struct {
		name   string
		config *tls.Config
		want   string
	}{
		{"post-quantum key share", &tls.Config{ServerName: "api.github.com"}, "api.github.com"},
		// over 16 KiB, so the client itself splits it into two records
		{"larger than one record", &tls.Config{ServerName: "api.github.com", NextProtos: long}, "api.github.com"},
		// the outer hello names the public name; the real one is sealed
		{"encrypted client hello", &tls.Config{
			ServerName:                     "secret.example",
			MinVersion:                     tls.VersionTLS13,
			EncryptedClientHelloConfigList: echConfigList(t, "public.example"),
		}, "public.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := clientHello(t, test.config)
			raw, name, rest, err := readHello(t, input, len(input))
			if err != nil || name != test.want {
				t.Fatalf("got %q, %v", name, err)
			}
			if !bytes.Equal(rest, input) || !bytes.HasPrefix(input, raw) {
				t.Fatal("the bytes handed on are not the bytes the guest sent")
			}
		})
	}
}

func TestAHelloSplitAnywhereIsRead(t *testing.T) {
	handshake := clientHello(t, &tls.Config{ServerName: "api.github.com"})[5:]
	for _, test := range []struct {
		name   string
		record int
		chunk  int
	}{
		{"one record per byte", 1, 1 << 16},
		{"records of 100 bytes", 100, 1 << 16},
		{"tcp reads of one byte", 1 << 14, 1},
		{"tcp reads of 7 bytes across records of 50", 50, 7},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := records(handshake, test.record)
			_, name, rest, err := readHello(t, input, test.chunk)
			if err != nil || name != "api.github.com" {
				t.Fatalf("got %q, %v", name, err)
			}
			if !bytes.Equal(rest, input) {
				t.Fatal("the bytes handed on are not the bytes the guest sent")
			}
		})
	}
}

// what follows the hello on the wire is handed on after it, unchanged
func TestBytesAfterTheHelloAreHandedOn(t *testing.T) {
	input := append(records(hello(serverNameExtension("api.test")), 1<<14), "early data"...)
	_, name, rest, err := readHello(t, input, len(input))
	if err != nil || name != "api.test" || !bytes.Equal(rest, input) {
		t.Fatalf("got %q, %v, %q", name, err, rest)
	}
}

func TestGreaseExtensionsAreIgnored(t *testing.T) {
	extensions := []byte{0x0a, 0x0a, 0, 0}
	extensions = append(extensions, serverNameExtension("api.test")...)
	extensions = append(extensions, 0xfa, 0xfa, 0, 1, 0)
	_, name, _, err := readHello(t, records(hello(extensions), 1<<14), 1<<16)
	if err != nil || name != "api.test" {
		t.Fatalf("got %q, %v", name, err)
	}
}

// each of these was read by the parser crypto/tls replaced, which took the
// first name it found; the terminator would have read something else
func TestAmbiguousNamesAreRefused(t *testing.T) {
	twoNames := []byte{0, 0, 0, 22, 0, 20}
	for _, name := range []string{"api.test", "evil.test"} {
		twoNames = append(twoNames, 0, 0, byte(len(name)))
		twoNames = append(twoNames, name...)
	}
	for _, test := range []struct {
		name       string
		extensions []byte
	}{
		{"two server_name extensions", append(serverNameExtension("api.test"), serverNameExtension("evil.test")...)},
		{"two host names in one extension", twoNames},
		{"a trailing dot", serverNameExtension("api.test.")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, name, _, err := readHello(t, records(hello(test.extensions), 1<<14), 1<<16); err == nil {
				t.Fatalf("read %q", name)
			}
		})
	}
}

func TestWhatIsNoClientHelloIsRefused(t *testing.T) {
	plain := records(hello(serverNameExtension("api.test")), 1<<14)
	padded := append([]byte{0x12, 0x34, 0x40, 0x00}, make([]byte, 0x4000)...)
	padded = append(padded, serverNameExtension("api.test")...)
	huge := append([]byte{1, 0x01, 0x11, 0x70}, make([]byte, 70000)...)
	trailing := append(hello(serverNameExtension("api.test")), 0xde)
	trailing[3]++
	for _, test := range []struct {
		name  string
		input []byte
	}{
		{"nothing", nil},
		{"plain http", []byte("GET / HTTP/1.1\r\nHost: api.test\r\n\r\n")},
		{"garbage", bytes.Repeat([]byte{0xa5}, 600)},
		{"a record header alone", plain[:5]},
		{"cut in the middle", plain[:len(plain)/2]},
		{"cut one byte short", plain[:len(plain)-1]},
		{"a server hello", records(append([]byte{2}, hello(serverNameExtension("api.test"))[1:]...), 1<<14)},
		{"no server_name", records(hello(nil), 1<<14)},
		{"an application data record", append([]byte{0x17}, plain[1:]...)},
		{"a record version that is not tls", append([]byte{0x16, 0x20}, plain[2:]...)},
		{"bytes after the extensions", records(trailing, 1<<14)},
		{"a malformed encrypted client hello", records(hello(append(serverNameExtension("api.test"), 0xfe, 0x0d, 0, 1, 0)), 1<<14)},
		{"a record over the 16 KiB tls allows", records(hello(padded), 1<<15)},
		{"a hello over the 64 KiB tls allows", records(huge, 1<<14)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, name, _, err := readHello(t, test.input, 1<<16); err == nil {
				t.Fatalf("read %q", name)
			}
		})
	}
}

// a hello is judged, not answered: nothing is written to the guest's
// connection, not even an alert for a refused one
func TestReadingAHelloWritesNothing(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := client.Write(records(hello(serverNameExtension("api.test.")), 1<<14))
		if err != nil {
			wrote <- err
			return
		}
		var buffer [1]byte
		_, err = client.Read(buffer[:])
		wrote <- err
	}()
	if _, _, err := readClientHello(server); err == nil {
		t.Fatal("a trailing dot was read")
	}
	server.Close()
	if err := <-wrote; !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("the guest was answered: %v", err)
	}
}
