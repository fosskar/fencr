// the sandbox's road out and its credentials, one process per sandbox. on the bridge
// address it answers every dns name with itself, so every tls connection
// the guest opens lands here and is judged by the server name in its client
// hello: a credential's domain is ended here and the credential put where
// the request needs it, an allowed name is spliced to the real host unread,
// the rest is refused. the sandbox never holds a credential's value.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// what nix writes beside the binary; no value is in it, the credentials
// arrive as systemd credentials
type config struct {
	Bridge  string `json:"bridge"`
	DNSPort int    `json:"dnsPort"`
	TLSPort int    `json:"tlsPort"`
	// where a query goes when there is no name to judge; empty means every
	// name is answered with the bridge address instead
	Resolver string `json:"resolver"`
	// the sandbox's own subnet: IPAddressAllow must carry it for the guest to be
	// reachable, so IPAddressDeny cannot refuse it and this check must
	Blocked []string `json:"blocked"`
	// the special-use ranges: a relayed answer pointing into one, or a reverse
	// lookup of one, would hand the guest the host's private naming
	Private []string `json:"private"`
	// special-use destinations the sandbox is granted, and whether it may
	// reach the host itself: answers naming these stay
	Reachable   []string `json:"reachable"`
	HostGranted bool     `json:"hostGranted"`
	// whether the sandbox holds host:443, which lets a splice reach the host
	HostTLS     bool         `json:"hostTls"`
	Domains     []string     `json:"domains"`
	Denied      []string     `json:"denied"`
	Credentials []credential `json:"credentials"`

	blocked []netip.Prefix
	screen  screen
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: fencr-egress <config.json>")
	}
	cfg, err := load(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if err := run(cfg); err != nil {
		log.Fatal(err)
	}
}

// nix renders this file and the fields are typed out on both sides, so a
// key neither side recognizes means the two have drifted apart. an
// unmarshal that filled in the zero value would leave a unit that starts
// and serves nothing: no resolver, or a listener on port 0
func load(path string) (*config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	cfg := &config{}
	if err := decoder.Decode(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%s: more than one configuration", path)
	}
	// resolver, domains, denied and a credential's placeholder are empty in
	// configurations that are exactly right: a domain grant answers every
	// name itself, and a credential may refuse substitution
	if net.ParseIP(cfg.Bridge) == nil {
		return nil, fmt.Errorf("%s: bridge %q is not an address", path, cfg.Bridge)
	}
	for _, port := range []struct {
		name  string
		value int
	}{{"dnsPort", cfg.DNSPort}, {"tlsPort", cfg.TLSPort}} {
		if port.value < 1 || port.value > 65535 {
			return nil, fmt.Errorf("%s: %s %d is not a port", path, port.name, port.value)
		}
	}
	// an empty list would leave a granted name free to name the bridge
	if len(cfg.Blocked) == 0 {
		return nil, fmt.Errorf("%s: no blocked ranges", path)
	}
	for _, entry := range cfg.Blocked {
		network, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: blocked %q is not a network", path, entry)
		}
		cfg.blocked = append(cfg.blocked, network.Masked())
	}
	// a relay with nothing to screen would pass the host's view through
	if cfg.Resolver != "" && len(cfg.Private) == 0 {
		return nil, fmt.Errorf("%s: a resolver but no private ranges", path)
	}
	for _, entry := range cfg.Private {
		network, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: private %q is not a network", path, entry)
		}
		cfg.screen.private = append(cfg.screen.private, network.Masked())
	}
	for _, entry := range cfg.Reachable {
		network, err := netip.ParsePrefix(entry)
		if err != nil {
			address, addressErr := netip.ParseAddr(entry)
			if addressErr != nil {
				return nil, fmt.Errorf("%s: reachable %q is not an address or network", path, entry)
			}
			network = netip.PrefixFrom(address, address.BitLen())
		}
		cfg.screen.reachable = append(cfg.screen.reachable, network.Masked())
	}
	cfg.screen.host = cfg.HostGranted
	for _, c := range cfg.Credentials {
		for _, field := range []struct {
			name  string
			value string
		}{{"name", c.Name}, {"domain", c.Domain}, {"upstream", c.Upstream}, {"header", c.Header}} {
			if field.value == "" {
				return nil, fmt.Errorf("%s: credential %q has no %s", path, c.Name, field.name)
			}
		}
		for _, entry := range c.PathHeaders {
			if entry.Path == "" || entry.Header == "" {
				return nil, fmt.Errorf("%s: credential %q has a path header without a path or a header", path, c.Name)
			}
		}
	}
	return cfg, nil
}

func run(cfg *config) error {
	bridge := net.ParseIP(cfg.Bridge)
	if nonlocalBindEnabled() {
		log.Print("warning: net.ipv4.ip_nonlocal_bind appears enabled; host-owned address detection will fail closed")
		cfg.screen.nonlocalBind = true
	}

	intercept := map[string][]*credential{}
	for i := range cfg.Credentials {
		if err := prepare(&cfg.Credentials[i]); err != nil {
			return err
		}
		domain := strings.ToLower(cfg.Credentials[i].Domain)
		intercept[domain] = append(intercept[domain], &cfg.Credentials[i])
	}
	var terminator *http.Server
	if len(intercept) > 0 {
		domains := map[string]bool{}
		for domain := range intercept {
			domains[domain] = true
		}
		authority, err := loadAuthority(domains)
		if err != nil {
			return err
		}
		terminator = &http.Server{
			Handler:           handler(intercept, newTransport(cfg.blocked, cfg.HostTLS)),
			TLSConfig:         &tls.Config{GetCertificate: authority.certificate, MinVersion: tls.VersionTLS12},
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       120 * time.Second,
			// each stream is an upstream request held open; go's default is 250
			HTTP2:    &http.HTTP2Config{MaxConcurrentStreams: 32},
			ErrorLog: log.New(io.Discard, "", 0),
		}
	}

	// the guest's resolver is this unit whenever it may resolve at all: with
	// domain grants every name is answered with the bridge address, with an
	// open grant the query is relayed to the host's stub
	sockets, err := activated()
	if err != nil {
		return err
	}
	if len(cfg.Domains) > 0 || cfg.Resolver != "" {
		conn, err := sockets.packet(cfg.DNSPort)
		if err != nil {
			return err
		}
		if cfg.Resolver == "" {
			go answerDNS(conn, bridge)
		} else {
			stream, err := sockets.stream(cfg.DNSPort)
			if err != nil {
				return err
			}
			limit := newBucket()
			go forwardDNS(conn, cfg.Resolver, &cfg.screen, limit)
			go forwardDNSStream(stream.(*net.TCPListener), cfg.Resolver, &cfg.screen, limit)
		}
	}

	// an open grant needs no tls door: there is no name to judge and the
	// firewall lets the guest reach the internet itself
	if len(cfg.Domains) == 0 && len(intercept) == 0 {
		if err := sockets.unused(); err != nil {
			return err
		}
		select {}
	}
	listener, err := sockets.stream(cfg.TLSPort)
	if err != nil {
		return err
	}
	if err := sockets.unused(); err != nil {
		return err
	}
	// terminated connections are handed over one at a time, so the http
	// server gets a listener it can accept from
	handover := make(chan net.Conn)
	if terminator != nil {
		go func() {
			log.Print(terminator.ServeTLS(channelListener{conns: handover, addr: listener.Addr()}, "", ""))
		}()
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go route(cfg, intercept, handover, conn)
	}
}

// the socket unit binds the doors and holds them while this process
// restarts, so no other host user can take a port the guest is redirected
// to. which fd is which is read off the socket itself
type listeners struct {
	packets map[int]net.PacketConn
	streams map[int]net.Listener
}

func activated() (*listeners, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, fmt.Errorf("no sockets from systemd: run from the egress socket unit")
	}
	count, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil {
		return nil, fmt.Errorf("LISTEN_FDS: %w", err)
	}
	found := &listeners{packets: map[int]net.PacketConn{}, streams: map[int]net.Listener{}}
	for fd := 3; fd < 3+count; fd++ {
		syscall.CloseOnExec(fd)
		file := os.NewFile(uintptr(fd), "listen")
		if conn, err := net.FilePacketConn(file); err == nil {
			found.packets[conn.LocalAddr().(*net.UDPAddr).Port] = conn
		} else if listener, err := net.FileListener(file); err == nil {
			found.streams[listener.Addr().(*net.TCPAddr).Port] = listener
		} else {
			return nil, fmt.Errorf("fd %d is neither a udp nor a tcp socket", fd)
		}
		file.Close()
	}
	return found, nil
}

func (l *listeners) packet(port int) (net.PacketConn, error) {
	conn, ok := l.packets[port]
	if !ok {
		return nil, fmt.Errorf("the socket unit passed no udp socket on port %d", port)
	}
	delete(l.packets, port)
	return conn, nil
}

func (l *listeners) stream(port int) (net.Listener, error) {
	listener, ok := l.streams[port]
	if !ok {
		return nil, fmt.Errorf("the socket unit passed no tcp socket on port %d", port)
	}
	delete(l.streams, port)
	return listener, nil
}

// a door the unit holds but does not serve is one the firewall and the
// socket unit disagree about
func (l *listeners) unused() error {
	if len(l.packets) > 0 || len(l.streams) > 0 {
		return fmt.Errorf("the socket unit passed sockets this configuration does not serve")
	}
	return nil
}

// cap concurrent TLS splices so a guest cannot exhaust LimitNOFILE and push
// host-address probing or DNS handling into EMFILE
const maxSplices = 256

var spliceSlots = make(chan struct{}, maxSplices)

func route(cfg *config, intercept map[string][]*credential, handover chan net.Conn, conn net.Conn) {
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		conn.Close()
		return
	}
	hello, name, err := readClientHello(conn)
	if err != nil {
		log.Printf("deny: %v", err)
		conn.Close()
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		conn.Close()
		return
	}
	replayed := prefixed{Conn: conn, reader: io.MultiReader(bytes.NewReader(hello), conn)}

	if _, ok := intercept[strings.ToLower(name)]; ok {
		log.Printf("intercept %s", name)
		handover <- replayed
		return
	}
	if !allowedName(cfg.Domains, cfg.Denied, name) {
		log.Printf("deny %s", name)
		conn.Close()
		return
	}
	select {
	case spliceSlots <- struct{}{}:
		defer func() { <-spliceSlots }()
	default:
		log.Printf("relay: %s: too many concurrent splices", name)
		conn.Close()
		return
	}
	log.Printf("allow %s", name)
	splice(replayed, name, cfg.blocked, cfg.HostTLS)
}

// the unit's IPAddressDeny is what keeps an allowed name out of the lan, so
// a refused destination shows up as a dial that never completes. only that
// is worth a line; a copy ends when one side hangs up, which is not news
func splice(client net.Conn, name string, blocked []netip.Prefix, hostTLS bool) {
	defer client.Close()
	upstream, err := dialPublic(name, "443", blocked, hostTLS)
	if err != nil {
		log.Printf("relay: %v", err)
		return
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		copyStream(client, upstream)
		close(done)
	}()
	copyStream(upstream, client)
	<-done
}

// the address that passed the check is the one connected to. IPAddressDeny
// stops the special-use ranges, but IPAddressAllow has to carry the sandbox's own
// subnet so the guest stays reachable, and that /26 outranks the /8; a
// granted name resolving onto the bridge or the guest is refused here
func dialPublic(name, port string, blocked []netip.Prefix, hostTLS bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return dialPublicContext(ctx, name, port, blocked, hostTLS)
}

func dialPublicContext(ctx context.Context, name, port string, blocked []netip.Prefix, hostTLS bool) (net.Conn, error) {
	resolved, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
	if err != nil {
		return nil, err
	}
	addresses := publicAddresses(resolved, blocked, hostTLS)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("dial %s: every address is loopback, 0.0.0.0/8, the host's own or on the sandbox's own subnet", name)
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	var failure error
	for _, address := range addresses {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(address.String(), port))
		if err == nil {
			return conn, nil
		}
		failure = err
	}
	return nil, failure
}

// a connect to 0.0.0.0 reaches the host's own loopback, and one to an
// address the host holds reaches its listeners there; IPAddressDeny judges
// neither as loopback. the host is reached through a splice only when the
// sandbox holds host:443, the port every splice dials
func publicAddresses(resolved []net.IP, blocked []netip.Prefix, hostTLS bool) []netip.Addr {
	var addresses []netip.Addr
	for _, raw := range resolved {
		v4 := raw.To4()
		if v4 == nil {
			continue
		}
		address, ok := netip.AddrFromSlice(v4)
		if !ok || address.IsLoopback() || v4[0] == 0 || withinPrefixes(blocked, address) {
			continue
		}
		if !hostTLS && hostOwns(address, true) {
			continue
		}
		addresses = append(addresses, address)
	}
	return addresses
}

type halfCloser interface{ CloseWrite() error }

// a direction that ends must reach the other side, or a peer that says
// nothing holds both connections open
func copyStream(destination, source net.Conn) {
	_, err := io.Copy(destination, source)
	if closer, ok := destination.(halfCloser); ok && err == nil {
		err = closer.CloseWrite()
	}
	if err != nil {
		source.Close()
		destination.Close()
	}
}

// `*.example.com` covers the names below example.com, not example.com
// itself; a denied name is refused even inside a granted wildcard
func allowedName(domains, denied []string, host string) bool {
	return !matchesAny(denied, host) && matchesAny(domains, host)
}

func matchesAny(patterns []string, host string) bool {
	for _, pattern := range patterns {
		if covers(pattern, host) {
			return true
		}
	}
	return false
}

// the http server accepts from this instead of a socket of its own
type channelListener struct {
	conns chan net.Conn
	addr  net.Addr
}

func (l channelListener) Accept() (net.Conn, error) {
	conn, ok := <-l.conns
	if !ok {
		return nil, io.EOF
	}
	return conn, nil
}
func (l channelListener) Close() error   { return nil }
func (l channelListener) Addr() net.Addr { return l.addr }
