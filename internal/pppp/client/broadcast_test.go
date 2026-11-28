package client

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/django1982/ankerctl/internal/pppp/protocol"
)

func ipNet(cidr string) *net.IPNet {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	n.IP = ip // keep the host address, like Interface.Addrs()
	return n
}

func TestInterfaceBroadcastAddrs(t *testing.T) {
	up := net.FlagUp | net.FlagBroadcast
	mappedMask := net.IPMask(append(make([]byte, 12), 255, 255, 255, 0))

	type iface struct {
		name  string
		flags net.Flags
		addrs []net.Addr
		err   error
	}
	tests := []struct {
		name   string
		ifaces []iface
		want   []string
	}{
		{
			name: "multi-homed k3s node: LAN and VLAN, container interfaces skipped",
			ifaces: []iface{
				{name: "lo", flags: net.FlagUp | net.FlagLoopback, addrs: []net.Addr{ipNet("127.0.0.1/8")}},
				{name: "enp0s31f6", flags: up, addrs: []net.Addr{ipNet("10.0.11.78/23"), ipNet("fe80::1/64")}},
				{name: "flannel.1", flags: up, addrs: []net.Addr{ipNet("10.42.0.0/32")}},
				{name: "cni0", flags: up, addrs: []net.Addr{ipNet("10.42.0.1/24")}},
				{name: "veth1234", flags: up, addrs: []net.Addr{ipNet("169.254.1.1/16")}},
				{name: "vlan50", flags: up, addrs: []net.Addr{ipNet("10.50.0.98/24")}},
				{name: "wpan0", flags: net.FlagUp | net.FlagPointToPoint, addrs: []net.Addr{ipNet("192.168.255.1/24")}},
			},
			want: []string{"10.0.11.255", "10.50.0.255"},
		},
		{
			name:   "down interface skipped",
			ifaces: []iface{{name: "eth0", flags: net.FlagBroadcast, addrs: []net.Addr{ipNet("192.168.1.5/24")}}},
		},
		{
			name:   "/31 and /32 have no broadcast",
			ifaces: []iface{{name: "eth0", flags: up, addrs: []net.Addr{ipNet("192.168.1.5/32"), ipNet("192.168.2.4/31")}}},
		},
		{
			name:   "IPv4-mapped mask is normalised",
			ifaces: []iface{{name: "eth0", flags: up, addrs: []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.69.201"), Mask: mappedMask}}}},
			want:   []string{"192.168.69.255"},
		},
		{
			name: "same subnet on two interfaces listed once",
			ifaces: []iface{
				{name: "eth0", flags: up, addrs: []net.Addr{ipNet("192.168.1.5/24")}},
				{name: "wlan0", flags: up, addrs: []net.Addr{ipNet("192.168.1.6/24")}},
			},
			want: []string{"192.168.1.255"},
		},
		{
			name: "address lookup error skips only that interface",
			ifaces: []iface{
				{name: "eth0", flags: up, err: errors.New("boom")},
				{name: "eth1", flags: up, addrs: []net.Addr{ipNet("172.16.4.9/22")}},
			},
			want: []string{"172.16.7.255"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ifaces []net.Interface
			byName := map[string]iface{}
			for i, f := range tt.ifaces {
				ifaces = append(ifaces, net.Interface{Index: i + 1, Name: f.name, Flags: f.flags})
				byName[f.name] = f
			}
			got := interfaceBroadcastAddrs(ifaces, func(i net.Interface) ([]net.Addr, error) {
				f := byName[i.Name]
				return f.addrs, f.err
			})
			var gotStr []string
			for _, ip := range got {
				gotStr = append(gotStr, ip.String())
			}
			if !reflect.DeepEqual(gotStr, tt.want) {
				t.Fatalf("broadcasts = %v, want %v", gotStr, tt.want)
			}
		})
	}
}

func TestDiscoveryTargets(t *testing.T) {
	tests := []struct {
		name  string
		local []net.IP
		want  []string
	}{
		{"no local subnets", nil, []string{"255.255.255.255:32108"}},
		{"local first, global broadcast last", []net.IP{net.IPv4(10, 0, 11, 255), net.IPv4(10, 50, 0, 255)},
			[]string{"10.0.11.255:32108", "10.50.0.255:32108", "255.255.255.255:32108"}},
		{"duplicates removed", []net.IP{net.IPv4(10, 0, 11, 255), net.IPv4bcast, net.IPv4(10, 0, 11, 255)},
			[]string{"10.0.11.255:32108", "255.255.255.255:32108"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, a := range discoveryTargets(tt.local) {
				got = append(got, a.String())
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("targets = %v, want %v", got, tt.want)
			}
		})
	}
}

// failingConn fails writes to one destination IP.
type failingConn struct {
	*mockUDPConn
	failIP net.IP
}

func (f *failingConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if addr != nil && addr.IP.Equal(f.failIP) {
		return 0, errors.New("sendto: network is unreachable")
	}
	return f.mockUDPConn.WriteToUDP(b, addr)
}

func TestDiscoverLANIPWithConnSendsToEveryTarget(t *testing.T) {
	duid := protocol.Duid{Prefix: "EUPRAKM", Serial: 100001, Check: "ABCDE"}
	punch, err := protocol.EncodePacket(protocol.PunchPkt{DUID: duid})
	if err != nil {
		t.Fatal(err)
	}
	printer := &net.UDPAddr{IP: net.IPv4(10, 0, 11, 50), Port: 19099}
	targets := discoveryTargets([]net.IP{net.IPv4(10, 0, 11, 255), net.IPv4(10, 50, 0, 255)})

	tests := []struct {
		name     string
		failIP   net.IP
		wantSent []string
		wantErr  bool
	}{
		{"all targets reached", nil, []string{"10.0.11.255", "10.50.0.255", "255.255.255.255"}, false},
		{"one unreachable subnet does not abort", net.IPv4(10, 50, 0, 255), []string{"10.0.11.255", "255.255.255.255"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockUDPConn{reads: []queuedRead{{data: punch, addr: printer}}}
			cli := NewClient(&failingConn{mockUDPConn: mock, failIP: tt.failIP}, protocol.Duid{}, targets[len(targets)-1])
			cli.state = StateConnected
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()

			ip, err := discoverLANIPWithConn(ctx, cli, duid.String(), targets)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !ip.Equal(printer.IP) {
				t.Fatalf("ip = %v, want %v", ip, printer.IP)
			}
			var sent []string
			for _, w := range mock.writes {
				sent = append(sent, w.addr.IP.String())
			}
			if !reflect.DeepEqual(sent, tt.wantSent) {
				t.Fatalf("LanSearch sent to %v, want %v", sent, tt.wantSent)
			}
		})
	}
}

func TestSendLanSearchToFailsWhenNothingSent(t *testing.T) {
	only := &net.UDPAddr{IP: net.IPv4(10, 50, 0, 255), Port: PPPPLANPort}
	cli := NewClient(&failingConn{mockUDPConn: &mockUDPConn{}, failIP: only.IP}, protocol.Duid{}, only)
	if err := cli.sendLanSearchTo([]*net.UDPAddr{only}); err == nil {
		t.Fatal("expected error when every LanSearch send fails")
	}
}
