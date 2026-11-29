package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

var bridge = net.IPv4(10, 11, 0, 1)

// every function that reads a query the guest chose
func FuzzQuery(f *testing.F) {
	for _, seed := range [][]byte{
		dnsQuery("public.test", 1),
		dnsQuery("overlay.test", 28),
		dnsQuery("hints.test", 65),
		dnsQuery("1.20.168.192.in-addr.arpa", 12),
		dnsQuery("1.0.0.0.0.0.0.0.0.0.0.0.e.d.d.f.ip6.arpa", 12),
		dnsQuery("x\nallow evil.test", 1),
		{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', 'p', 'i', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1},
		{0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1},
		{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, query []byte) {
		end := questionEnd(query)
		if end > len(query) || end >= 0 && end <= 12 {
			t.Fatalf("question end %d of %d bytes", end, len(query))
		}
		if name := questionName(query); name != "?" {
			if _, err := hostName([]byte(name)); err != nil {
				t.Fatalf("the journal would get %q", name)
			}
		}
		answeredEmpty(query)
		reversesPrivate(query, rules)
		for _, rcode := range []byte{0, 5} {
			reply := bare(query, rcode)
			if reply == nil {
				continue
			}
			if len(reply) != end+4 || !bytes.Equal(reply[:2], query[:2]) || reply[2]&0x80 == 0 ||
				reply[3] != 0x80|rcode || !bytes.Equal(reply[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0}) {
				t.Fatalf("rcode %d: %x", rcode, reply)
			}
			if addresses, _ := answerAddresses(reply); len(addresses) > 0 {
				t.Fatalf("an empty answer names %v", addresses)
			}
		}
		reply := answerA(query, bridge)
		if reply == nil {
			return
		}
		if !bytes.Equal(reply[:2], query[:2]) || reply[2]&0x80 == 0 || reply[7] > 1 {
			t.Fatalf("answer %x", reply)
		}
		addresses, _ := answerAddresses(reply)
		for _, address := range addresses {
			if address != netip.AddrFrom4([4]byte(bridge.To4())) {
				t.Fatalf("a domain grant answered %v", address)
			}
		}
	})
}

// what the relay hands back of an answer the resolver chose: the answer
// itself, or a refusal, and the answer only if every address in it passed
func FuzzScreenedAnswer(f *testing.F) {
	public := dnsQuery("public.test", 1)
	for _, seed := range [][]byte{
		dnsAnswer(public, 1, net.IPv4(93, 184, 216, 34).To4()),
		dnsAnswer(public, 1, net.IPv4(192, 168, 20, 1).To4()),
		dnsAnswer(public, 28, net.ParseIP("fdde::1")),
		dnsAnswer(public, 16, []byte("\x05hello")),
		dnsAnswer(public, 65, hinted(net.IPv4(192, 168, 20, 1))),
		dnsAnswer(public, 1, net.IPv4(1, 1, 1, 1).To4())[:len(public)+5],
		// pointers to themselves and to each other
		append(append([]byte(nil), public[:6]...), 0, 1, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1),
		{0, 0, 0x81, 0x80, 0, 0, 0, 2, 0, 0, 0, 0, 0xc0, 14, 0xc0, 12},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, reply []byte) {
		got := screened(public, reply, rules)
		if bytes.Equal(got, reply) && !bytes.Equal(got, refusal(public)) {
			addresses, ok := answerAddresses(reply)
			if !ok {
				t.Fatal("an answer the screen cannot read passed")
			}
			for _, address := range addresses {
				if !rules.allows(address) {
					t.Fatalf("%v passed", address)
				}
			}
			return
		}
		if !bytes.Equal(got, refusal(public)) {
			t.Fatalf("got %x", got)
		}
	})
}

// the types whose data holds an address or a prefix; the screen reads A
// and AAAA and refuses the rest
var addressTypes = map[uint16]bool{1: true, 28: true, 11: true, 38: true, 42: true, 45: true, 64: true, 65: true, 105: true, 106: true, 260: true}

// a well-formed answer built from the plan, with records of any type and
// any name in any section; the screen must refuse it exactly when one of
// them holds an address it may not pass
func FuzzScreenSeesEveryRecord(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 4, 93, 184, 216, 34})
	f.Add([]byte{2, 1, 0, 1, 4, 192, 168, 20, 1})
	f.Add([]byte{1, 2, 0, 65, 7, 0, 1, 0, 0, 4, 0, 4, 2, 3, 'a', 'b', 'c', 192, 168, 20, 1})
	f.Add([]byte{0, 0, 0, 16, 6, 5, 'h', 'e', 'l', 'l', 'o', 2, 0, 0, 28, 16, 0xfd, 0xde})
	f.Fuzz(func(t *testing.T, plan []byte) {
		// n bytes of the plan, padded with zeros once it runs out
		take := func(n int) []byte {
			taken := append([]byte(nil), plan[:min(n, len(plan))]...)
			plan = plan[len(taken):]
			return append(taken, make([]byte, n-len(taken))...)
		}
		query := dnsQuery("fuzz.test", 1)
		var sections [3][]byte
		var counts [3]uint16
		refuse := false
		for records := 0; len(plan) >= 5 && records < 32; records++ {
			head := take(5)
			section, naming, kind, length := int(head[0])%3, head[1]%3, binary.BigEndian.Uint16(head[2:]), int(head[4])
			var record []byte
			if naming > 0 {
				for labels := 1 + len(plan)%3; labels > 0 && len(plan) > 0; labels-- {
					size := 1 + int(take(1)[0])%63
					record = append(record, byte(size))
					record = append(record, take(size)...)
				}
			}
			if naming == 1 {
				record = append(record, 0)
			} else {
				record = append(record, 0xc0, 0x0c)
			}
			data := take(length)
			record = binary.BigEndian.AppendUint16(record, kind)
			record = append(record, 0, 1, 0, 0, 0, 30)
			record = binary.BigEndian.AppendUint16(record, uint16(len(data)))
			record = append(record, data...)
			sections[section] = append(sections[section], record...)
			counts[section]++
			address, ok := netip.AddrFromSlice(data)
			switch {
			case ok && (kind == 1 && len(data) == 4 || kind == 28 && len(data) == 16):
				refuse = refuse || !rules.allows(address)
			case addressTypes[kind]:
				refuse = true
			}
		}
		message := append([]byte(nil), query...)
		message[2], message[3] = 0x81, 0x80
		for at, count := range counts {
			binary.BigEndian.PutUint16(message[6+2*at:], count)
		}
		for _, section := range sections {
			message = append(message, section...)
		}
		got := screened(query, message, rules)
		if refused(got) != refuse || !refuse && !bytes.Equal(got, message) {
			t.Fatalf("refused %v, want %v: %x", refused(got), refuse, message)
		}
	})
}

// a reverse name for any prefix of any address, in either case: refused
// exactly when the prefix reaches a special-use range
func FuzzReverseLookups(f *testing.F) {
	f.Add([]byte{192, 168, 20, 1}, uint8(4), false)
	f.Add([]byte{93, 184, 216, 34}, uint8(4), true)
	f.Add([]byte(net.ParseIP("fdde::1").To16()), uint8(32), false)
	f.Add([]byte(net.ParseIP("2001:db8::1").To16()), uint8(8), true)
	f.Fuzz(func(t *testing.T, raw []byte, depth uint8, upper bool) {
		address, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		var labels []string
		zone := "in-addr.arpa"
		if address.Is4() {
			for _, octet := range raw {
				labels = append([]string{strconv.Itoa(int(octet))}, labels...)
			}
		} else {
			zone = "ip6.arpa"
			for _, octet := range raw {
				labels = append([]string{strconv.FormatUint(uint64(octet&0xf), 16), strconv.FormatUint(uint64(octet>>4), 16)}, labels...)
			}
		}
		kept := int(depth) % (len(labels) + 1)
		name := strings.Join(append(labels[len(labels)-kept:], zone), ".")
		if upper {
			name = strings.ToUpper(name)
		}
		bits := kept * 8
		if address.Is6() {
			bits = kept * 4
		}
		network := netip.PrefixFrom(address, bits).Masked()
		want := false
		for _, blocked := range rules.private {
			want = want || blocked.Overlaps(network)
		}
		if got := reversesPrivate(dnsQuery(name, 12), rules); got != want {
			t.Fatalf("%s: got %v, want %v", name, got, want)
		}
	})
}

// a reader handing out at most size bytes a call, as tcp may
type chunked struct {
	reader io.Reader
	size   int
}

func (c chunked) Read(b []byte) (int, error) { return c.reader.Read(b[:min(len(b), c.size)]) }

// the hello as the guest sent it: the name crypto/tls reads, the same
// however tcp cut it, and the bytes handed on a prefix of what was sent
func FuzzClientHello(f *testing.F) {
	for _, seed := range [][]byte{
		records(hello(serverNameExtension("api.test")), 1<<14),
		records(hello(serverNameExtension("api.test")), 7),
		records(hello(append(serverNameExtension("api.test"), serverNameExtension("evil.test")...)), 1<<14),
		records(hello(serverNameExtension("api.test.")), 1<<14),
		records(hello(serverNameExtension("x\nallow evil.test")), 1<<14),
		records(hello(nil), 1<<14),
		clientHello(f, &tls.Config{ServerName: "api.github.com"}),
		clientHello(f, &tls.Config{ServerName: "secret.example", MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: echConfigList(f, "public.example")}),
		[]byte("GET / HTTP/1.1\r\nHost: api.test\r\n\r\n"),
	} {
		f.Add(seed, uint8(1))
		f.Add(seed, uint8(200))
	}
	f.Fuzz(func(t *testing.T, input []byte, size uint8) {
		raw, name, err := readClientHello(bytes.NewReader(input))
		if !bytes.HasPrefix(input, raw) {
			t.Fatal("the bytes handed on are not the bytes sent")
		}
		if err == nil {
			if _, check := hostName([]byte(name)); check != nil || strings.HasSuffix(name, ".") {
				t.Fatalf("read %q", name)
			}
		}
		cutRaw, cutName, cutErr := readClientHello(chunked{bytes.NewReader(input), 1 + int(size)})
		if cutName != name || (cutErr == nil) != (err == nil) || !bytes.HasPrefix(input, cutRaw) {
			t.Fatalf("whole: %q, %v; in reads of %d: %q, %v", name, err, 1+int(size), cutName, cutErr)
		}
	})
}
