package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// the addresses a granted name must never reach: the loopback the unit
// allows for a credential's upstream, and the sandbox's own subnet, which
// IPAddressAllow has to carry so the guest stays reachable
func TestLoopbackAndTheVmsOwnSubnetAreNotDialled(t *testing.T) {
	_, subnet, err := net.ParseCIDR("10.11.0.0/26")
	if err != nil {
		t.Fatal(err)
	}
	blocked := []*net.IPNet{subnet}
	for _, test := range []struct {
		resolved []string
		want     []string
	}{
		{[]string{"127.0.0.1"}, nil},
		{[]string{"127.0.0.53", "127.1.2.3"}, nil},
		{[]string{"127.0.0.1", "93.184.215.14"}, []string{"93.184.215.14"}},
		{[]string{"93.184.215.14"}, []string{"93.184.215.14"}},
		// the bridge and the guest, which IPAddressDeny cannot refuse
		{[]string{"10.11.0.1"}, nil},
		{[]string{"10.11.0.2", "93.184.215.14"}, []string{"93.184.215.14"}},
		// another sandbox's subnet is already denied at the socket, and a host
		// that allowed an address on purpose keeps it
		{[]string{"10.11.1.1"}, []string{"10.11.1.1"}},
		{[]string{"192.168.1.2"}, []string{"192.168.1.2"}},
		// a connect to 0.0.0.0 lands on the host's own loopback
		{[]string{"0.0.0.0"}, nil},
		{[]string{"0.1.2.3", "93.184.215.14"}, []string{"93.184.215.14"}},
	} {
		var resolved []net.IP
		for _, address := range test.resolved {
			resolved = append(resolved, net.ParseIP(address))
		}
		// none of these is an address the build sandbox holds, so host:443
		// changes nothing
		for _, hostTLS := range []bool{false, true} {
			var got []string
			for _, address := range publicAddresses(resolved, blocked, hostTLS) {
				got = append(got, address.String())
			}
			if strings.Join(got, ",") != strings.Join(test.want, ",") {
				t.Errorf("%v (host:443 %v): got %v, want %v", test.resolved, hostTLS, got, test.want)
			}
		}
	}
	if _, err := dialPublic("localhost", "443", blocked, true); err == nil {
		t.Fatal("a name on loopback was dialled")
	}
}

func TestSpliceReleasesUpstreamOnDisconnect(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client, proxy := net.Pipe()
	defer client.Close()
	defer proxy.Close()
	upstream, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	// the direction splice runs on the goroutine's side: the guest hangs up
	// and the upstream must hear it
	go copyStream(upstream, prefixed{Conn: proxy, reader: proxy})
	defer server.Close()
	client.Close()
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buffer [1]byte
	if _, err := server.Read(buffer[:]); err != io.EOF {
		t.Fatalf("upstream held open after the guest disconnected: %v", err)
	}
}
