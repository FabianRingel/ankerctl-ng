package client

import (
	"net"
	"strings"
)

// skippedBroadcastIfacePrefixes lists interface-name prefixes of loopback,
// container, overlay and VPN interfaces. A printer is never reachable behind
// them, and Kubernetes/Docker hosts carry many (cni0, flannel.1, veth*).
var skippedBroadcastIfacePrefixes = []string{
	"lo", "docker", "br-", "veth", "cni", "flannel", "cali", "vxlan",
	"kube-", "virbr", "tun", "tap", "wg", "zt", "tailscale",
}

// LocalBroadcastAddrs returns the directed broadcast address of every IPv4
// subnet on the host's broadcast-capable interfaces, in interface order.
//
// On a multi-homed host, 255.255.255.255 only leaves through the interface of
// the preferred default route, so printers on the other attached networks
// never see it. Sending LanSearch to each subnet's broadcast address reaches
// them all.
func LocalBroadcastAddrs() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	return interfaceBroadcastAddrs(ifaces, func(iface net.Interface) ([]net.Addr, error) {
		return iface.Addrs()
	})
}

func interfaceBroadcastAddrs(ifaces []net.Interface, addrsFn func(net.Interface) ([]net.Addr, error)) []net.IP {
	seen := make(map[string]bool)
	var out []net.IP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if skipBroadcastIface(iface.Name) {
			continue
		}
		addrs, err := addrsFn(iface)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			b, ok := subnetBroadcast(addr)
			if !ok || seen[b.String()] {
				continue
			}
			seen[b.String()] = true
			out = append(out, b)
		}
	}
	return out
}

func skipBroadcastIface(name string) bool {
	for _, prefix := range skippedBroadcastIfacePrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// subnetBroadcast returns the broadcast address of an IPv4 interface address.
// /31 and /32 networks have none.
func subnetBroadcast(addr net.Addr) (net.IP, bool) {
	ipnet, ok := addr.(*net.IPNet)
	if !ok || ipnet == nil {
		return nil, false
	}
	ip := ipnet.IP.To4()
	mask := ipnet.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if ip == nil || len(mask) != net.IPv4len {
		return nil, false
	}
	if ones, bits := mask.Size(); bits != 32 || ones > 30 {
		return nil, false
	}
	b := make(net.IP, net.IPv4len)
	for i := range b {
		b[i] = ip[i]&mask[i] | ^mask[i]
	}
	return b, true
}

// discoveryTargets is the LanSearch destination list for LAN discovery: each
// local subnet's broadcast address, then 255.255.255.255.
func discoveryTargets(local []net.IP) []*net.UDPAddr {
	seen := make(map[string]bool)
	var out []*net.UDPAddr
	for _, ip := range append(append([]net.IP(nil), local...), net.IPv4bcast) {
		ip4 := ip.To4()
		if ip4 == nil || seen[ip4.String()] {
			continue
		}
		seen[ip4.String()] = true
		out = append(out, &net.UDPAddr{IP: ip4, Port: PPPPLANPort})
	}
	return out
}
