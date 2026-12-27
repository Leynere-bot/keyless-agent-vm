package sandbox

import (
	"net"
	"net/netip"
	"regexp"
)

// teredo holds the addresses of a tunnel that Windows makes by itself.
var teredo = netip.MustParsePrefix("2001::/23")

var vpnName = regexp.MustCompile(`(?i)vpn|wireguard|wintun|tailscale|zerotier|anyconnect|cisco secure|globalprotect|pangp|fortinet|fortissl|` +
	`check ?point|juniper|pulse secure|sonicwall|tap-windows|^(tun|tap|wg|ppp|utun)[0-9]|^zt[0-9a-z]{8}`)

// VPNs gives the names of my machine's network interfaces that look like a VPN's. The proxy refuses addresses by their type, not
// by the way they take, so what only a VPN reaches would be open to a sandbox. It is a hint: one that filters the traffic of a
// real card shows no interface, and one that looks like a real card is known by its name only.
func VPNs() []string {
	all, err := net.Interfaces()
	if err != nil {
		return nil
	}
	about := described()
	var up []string
	for _, i := range all {
		if addrs, err := i.Addrs(); err == nil && looksVPN(i.Name, about[i.Index], i.Flags, addrs) {
			up = append(up, i.Name)
		}
	}
	return up
}

// looksVPN looks for a tunnel: a real card, and one of a virtual machine, can speak to all its network at once (broadcast).
func looksVPN(name, about string, flags net.Flags, addrs []net.Addr) bool {
	if flags&net.FlagUp == 0 || flags&net.FlagLoopback != 0 {
		return false
	}
	used := false // macOS keeps tunnels up that have no address of use
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		used = used || err == nil && p.Addr().IsGlobalUnicast() && !teredo.Contains(p.Addr())
	}
	return used && (flags&net.FlagBroadcast == 0 || vpnName.MatchString(name) || vpnName.MatchString(about))
}
