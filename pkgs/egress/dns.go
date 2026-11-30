package main

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// one sandbox's share of the host resolver, whatever resolver that is: a few
// queries waiting at once, and a steady rate of new ones with room for a
// burst. a query the resolver gives up on late still costs it until then,
// so the rate is what bounds a guest asking names nobody answers. past
// either, the guest loses its own queries, not the host's
const (
	maxQueries = 64
	queryRate  = 10
	queryBurst = 100
)

// tokens refill at queryRate a second up to queryBurst; one query spends one
type bucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newBucket() *bucket {
	return &bucket{tokens: queryBurst, last: time.Now(), now: time.Now}
}

func (b *bucket) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.tokens = min(queryBurst, b.tokens+now.Sub(b.last).Seconds()*queryRate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// a guest that is dropped is also flooding, so the journal gets one line a
// second at most, with the count
type drops struct {
	mu    sync.Mutex
	count int
	last  time.Time
}

func (d *drops) note(query []byte, why string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.count++
	if time.Since(d.last) < time.Second {
		return
	}
	log.Printf("dns: %d queries dropped, %s; the latest for %s", d.count, why, questionName(query))
	d.count, d.last = 0, time.Now()
}

// every A query is answered with the bridge address, so every tls
// connection the guest opens lands here and the client hello names the real
// destination; everything else gets an empty answer
func answerDNS(conn net.PacketConn, answer net.IP) {
	query := make([]byte, 512)
	for {
		n, peer, err := conn.ReadFrom(query)
		if err != nil {
			log.Printf("dns: %v", err)
			return
		}
		reply := answerA(query[:n], answer)
		if reply == nil {
			continue
		}
		// a reply that cannot be sent is that client's loss
		_, _ = conn.WriteTo(reply, peer)
	}
}

// with an open grant there is no name to judge and the guest needs real
// addresses, so the query is relayed to the host's stub. the guest never
// speaks to the resolver itself: this unit is its one client. the stub
// knows the host's names too, /etc/hosts, split dns, mdns, _gateway, so an
// answer is screened before the guest sees it
func forwardDNS(conn net.PacketConn, resolver string, rules *screen, limit *bucket) {
	slots := make(chan struct{}, maxQueries)
	dropped := &drops{}
	buffer := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Printf("dns: %v", err)
			return
		}
		query := append([]byte(nil), buffer[:n]...)
		if !limit.take() {
			dropped.note(query, "over the query rate")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			dropped.note(query, "too many waiting")
			continue
		}
		go func() {
			defer func() { <-slots }()
			relayQuery(conn, peer, query, resolver, rules)
		}()
	}
}

// standard single-question query whose first name walks cleanly without
// compression pointers; malformed, response, compressed, or multi-question
// packets are never relayed to systemd-resolved
func validQuery(query []byte) bool {
	if len(query) < 12 || query[2]&0x80 != 0 || binary.BigEndian.Uint16(query[4:]) != 1 {
		return false
	}
	end := questionEnd(query)
	return end > 12 && end+4 <= len(query)
}

// localAnswer decides whether a query is handled locally (empty, refused, or
// dropped as malformed) before reaching the host's stub resolver
func localAnswer(query []byte, rules *screen) (reply []byte, handled bool) {
	if !validQuery(query) {
		return refusal(query), true
	}
	if answeredEmpty(query) {
		return noAddress(query), true
	}
	if reversesPrivate(query, rules) {
		return refusal(query), true
	}
	return nil, false
}

func relayQuery(conn net.PacketConn, peer net.Addr, query []byte, resolver string, rules *screen) {
	if reply, handled := localAnswer(query, rules); handled {
		if reply != nil {
			_, _ = conn.WriteTo(reply, peer)
		}
		return
	}
	upstream, err := net.DialTimeout("udp", resolver, 2*time.Second)
	if err != nil {
		log.Printf("dns: %v", err)
		return
	}
	defer upstream.Close()
	if err := upstream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	if _, err := upstream.Write(query); err != nil {
		log.Printf("dns: %s: %v", questionName(query), err)
		return
	}
	reply := make([]byte, 4096)
	n, err := upstream.Read(reply)
	if err != nil {
		log.Printf("dns: %s: %v", questionName(query), err)
		return
	}
	if answer := screened(query, reply[:n], rules); answer != nil {
		_, _ = conn.WriteTo(answer, peer)
	}
}

type dnsStream struct{ net.Conn }

func (conn dnsStream) Read(buffer []byte) (int, error) {
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, err
	}
	return conn.Conn.Read(buffer)
}

func (conn dnsStream) Write(buffer []byte) (int, error) {
	if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, err
	}
	return conn.Conn.Write(buffer)
}

// every tcp connection to resolved's stub counts against one limit it
// shares with the host and every other sandbox. a truncated udp answer is
// the one reason to be here, so a sandbox needs few at once
const maxStreams = 16

// a truncated udp answer sends the guest to tcp, so that road has to exist
// too, screened the same way: one message in, one answer out. the resolver
// is dialled for the first query, so a connection that sends nothing holds
// only this unit's slot
func forwardDNSStream(listener *net.TCPListener, resolver string, rules *screen, limit *bucket) {
	slots := make(chan struct{}, maxStreams)
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			log.Printf("dns: %v", err)
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer conn.Close()
			relayStream(dnsStream{conn}, resolver, rules, limit)
		}()
	}
}

func relayStream(guest io.ReadWriter, resolver string, rules *screen, limit *bucket) {
	var upstream io.ReadWriter
	for {
		query, err := readMessage(guest)
		if err != nil {
			return
		}
		// the udp road's rate, shared: tcp is no way around it
		if !limit.take() {
			refused := refusal(query)
			if refused == nil || writeMessage(guest, refused) != nil {
				return
			}
			continue
		}
		if reply, handled := localAnswer(query, rules); handled {
			if reply == nil || writeMessage(guest, reply) != nil {
				return
			}
			continue
		}
		if upstream == nil {
			conn, err := net.DialTimeout("tcp", resolver, 2*time.Second)
			if err != nil {
				log.Printf("dns: %v", err)
				return
			}
			defer conn.Close()
			upstream = dnsStream{conn}
		}
		if writeMessage(upstream, query) != nil {
			return
		}
		reply, err := readMessage(upstream)
		if err != nil {
			return
		}
		answer := screened(query, reply, rules)
		if answer == nil || writeMessage(guest, answer) != nil {
			return
		}
	}
}

func readMessage(conn io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, message); err != nil {
		return nil, err
	}
	return message, nil
}

func writeMessage(conn io.Writer, message []byte) error {
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(message)))
	_, err := conn.Write(append(framed, message...))
	return err
}

// the reply unless it names an address in a special-use range; then, or
// when it cannot be read or holds an address it does not read, a refusal.
// whether the name exists still shows
func screened(query, reply []byte, rules *screen) []byte {
	if addresses, ok := answerAddresses(reply); ok {
		for _, address := range addresses {
			if !rules.allows(address) {
				log.Printf("dns: %s refused: its answer is a special-use address", questionName(query))
				return refusal(query)
			}
		}
		return reply
	}
	log.Printf("dns: %s refused: its answer cannot be screened", questionName(query))
	return refusal(query)
}

// REFUSED with the guest's own id and question, nothing else
func refusal(query []byte) []byte { return bare(query, 5) }

// the guest has no ipv6: the bridge drops it. an AAAA answer could only
// tell it the host's overlay names, so every one is answered empty, which
// sends a client to its A record. an SVCB or HTTPS answer carries address
// hints, and a client without one uses its A record too
func noAddress(query []byte) []byte { return bare(query, 0) }

func answeredEmpty(query []byte) bool {
	end := questionEnd(query)
	if len(query) < 12 || end < 0 || end+4 > len(query) {
		return false
	}
	switch binary.BigEndian.Uint16(query[end:]) {
	case 28, 64, 65:
		return true
	}
	return false
}

// the guest's own id and question with the given rcode, nothing else
func bare(query []byte, rcode byte) []byte {
	if len(query) < 12 {
		return nil
	}
	end := questionEnd(query)
	if end < 0 || end+4 > len(query) {
		return nil
	}
	reply := append([]byte(nil), query[:end+4]...)
	reply[2] = 0x80 | query[2]&0x79
	reply[3] = 0x80 | rcode
	reply[4], reply[5] = 0, 1
	for at := 6; at < 12; at++ {
		reply[at] = 0
	}
	return reply
}

// what a relayed answer may name: public addresses, and the special-use ones
// the sandbox is granted anyway. a host:<port> grant reaches the host on any
// of its addresses, so a name for the host must still resolve
type screen struct {
	private      []netip.Prefix
	reachable    []netip.Prefix
	host         bool
	nonlocalBind bool
}

func (rules *screen) allows(address netip.Addr) bool {
	unmapped := address.Unmap()
	switch {
	case !withinPrefixes(rules.private, address), withinPrefixes(rules.reachable, address):
		return true
	case rules.host && !rules.nonlocalBind && !unmapped.IsLoopback() && !unmapped.IsUnspecified():
		return hostOwns(address, false)
	}
	return false
}

// the unit has no netlink, and a bind succeeds only on an address the host
// holds (unless ip_nonlocal_bind is enabled). only EADDRNOTAVAIL proves the
// host does not hold the address; any other error (such as EMFILE) fails
// closed in the direction the caller asks for
func hostOwns(address netip.Addr, failClosed bool) bool {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address.Unmap(), 0)))
	if err == nil {
		conn.Close()
		return true
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		return false
	}
	return failClosed
}

// RFC 5737 documentation addresses should never all be bound on one host; if
// binding all three succeeds, net.ipv4.ip_nonlocal_bind is active
func nonlocalBindEnabled() bool {
	for _, sample := range []string{"192.0.2.1", "198.51.100.1", "203.0.113.1"} {
		if !hostOwns(netip.MustParseAddr(sample), false) {
			return false
		}
	}
	return true
}

// netip, not net: a net.IPNet for ::ffff:0:0/96 contains every IPv4 address
func withinPrefixes(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// every A and AAAA in every section; false when the message does not parse
// or holds an A or AAAA of the wrong length, or a record whose data carries
// an address or prefix: WKS, A6, APL, IPSECKEY, SVCB, HTTPS, L32, L64,
// AMTRELAY
func answerAddresses(message []byte) ([]netip.Addr, bool) {
	if len(message) < 12 {
		return nil, false
	}
	count := func(at int) int { return int(binary.BigEndian.Uint16(message[at:])) }
	at := 12
	for range count(4) {
		end, ok := skipName(message, at)
		if !ok || end+4 > len(message) {
			return nil, false
		}
		at = end + 4
	}
	var addresses []netip.Addr
	for range count(6) + count(8) + count(10) {
		end, ok := skipName(message, at)
		if !ok || end+10 > len(message) {
			return nil, false
		}
		kind := binary.BigEndian.Uint16(message[end:])
		length := int(binary.BigEndian.Uint16(message[end+8:]))
		data := end + 10
		if data+length > len(message) {
			return nil, false
		}
		switch {
		case kind == 1 && length == net.IPv4len, kind == 28 && length == net.IPv6len:
			address, _ := netip.AddrFromSlice(message[data : data+length])
			addresses = append(addresses, address)
		case kind == 1, kind == 28, kind == 11, kind == 38, kind == 42, kind == 45,
			kind == 64, kind == 65, kind == 105, kind == 106, kind == 260:
			return nil, false
		}
		at = data + length
	}
	return addresses, true
}

// past a name, which may end in a pointer
func skipName(message []byte, at int) (int, bool) {
	for at < len(message) {
		label := int(message[at])
		switch {
		case label == 0:
			return at + 1, true
		case label&0xc0 == 0xc0:
			return at + 2, at+2 <= len(message)
		case label&0xc0 != 0:
			return 0, false
		}
		at += 1 + label
	}
	return 0, false
}

// a PTR lookup of a special-use address answers with the host's name for it
func reversesPrivate(query []byte, rules *screen) bool {
	end := questionEnd(query)
	if len(query) < 12 || end < 0 {
		return false
	}
	var labels []string
	for at := 12; at < end-1; at += 1 + int(query[at]) {
		if at+1+int(query[at]) > len(query) {
			return false
		}
		labels = append(labels, strings.ToLower(string(query[at+1:at+1+int(query[at])])))
	}
	network, reverse, readable := reverseNetwork(labels)
	if !reverse {
		return false
	}
	if !readable {
		return true
	}
	for _, blocked := range rules.private {
		if blocked.Overlaps(network) {
			return true
		}
	}
	return false
}

// the network a reverse name covers; a name under a reverse zone that does
// not read as an address is refused
func reverseNetwork(labels []string) (network netip.Prefix, reverse, readable bool) {
	n := len(labels)
	switch {
	case n >= 2 && labels[n-2] == "in-addr" && labels[n-1] == "arpa":
		octets := labels[:n-2]
		if len(octets) > 4 {
			return network, true, false
		}
		var address [4]byte
		for at, label := range octets {
			value, err := strconv.Atoi(label)
			if err != nil || value < 0 || value > 255 || strconv.Itoa(value) != label {
				return network, true, false
			}
			address[len(octets)-1-at] = byte(value)
		}
		return netip.PrefixFrom(netip.AddrFrom4(address), 8*len(octets)), true, true
	case n >= 2 && labels[n-2] == "ip6" && labels[n-1] == "arpa":
		nibbles := labels[:n-2]
		if len(nibbles) > 32 {
			return network, true, false
		}
		var address [16]byte
		for at, label := range nibbles {
			value, err := strconv.ParseUint(label, 16, 8)
			if err != nil || len(label) != 1 {
				return network, true, false
			}
			position := len(nibbles) - 1 - at
			address[position/2] |= byte(value) << (4 * (1 - position%2))
		}
		return netip.PrefixFrom(netip.AddrFrom16(address), 4*len(nibbles)), true, true
	}
	return network, false, false
}

func answerA(query []byte, answer net.IP) []byte {
	if len(query) < 12 || query[2]&0x80 != 0 {
		return nil
	}
	at := questionEnd(query)
	if at < 0 || at+4 > len(query) {
		return nil
	}
	question := query[12 : at+4]
	wantsA := question[len(question)-4] == 0 && question[len(question)-3] == 1

	reply := make([]byte, 0, len(query)+16)
	reply = append(reply, query[0], query[1])
	reply = append(reply, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
	reply = append(reply, question...)
	if wantsA {
		reply[7] = 1
		reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
		reply = append(reply, answer.To4()...)
	}
	return reply
}

func questionEnd(query []byte) int {
	at := 12
	for at < len(query) {
		label := int(query[at])
		if label == 0 {
			return at + 1
		}
		at += 1 + label
	}
	return -1
}

// only for the journal, where a dropped query is worth a name; a label the
// guest chose must not be able to forge a line
func questionName(query []byte) string {
	end := questionEnd(query)
	if len(query) < 12 || end < 0 {
		return "?"
	}
	name := make([]byte, 0, end-12)
	for at := 12; at < end-1; {
		label := int(query[at])
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, query[at+1:at+1+label]...)
		at += 1 + label
	}
	clean, err := hostName(name)
	if err != nil {
		return "?"
	}
	return clean
}
