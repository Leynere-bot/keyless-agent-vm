package sandbox

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Leynere/keyless-agent-vm/internal/runtime"
)

func TestLooksVPN(t *testing.T) {
	const card = net.FlagUp | net.FlagBroadcast | net.FlagMulticast
	for _, c := range []struct {
		name  string // then what Windows says of it, after a |
		flags net.Flags
		addr  string
		want  bool
	}{
		{"Wi-Fi", card, "192.0.2.5/24", false},
		{"vEthernet (WSL)", card, "192.0.2.5/20", false},
		{"docker0", card, "192.0.2.5/16", false},
		{"Loopback", net.FlagUp | net.FlagLoopback, "127.0.0.1/8", false},
		{"office", net.FlagUp, "192.0.2.5/32", true},
		{"office", 0, "192.0.2.5/32", false},
		{"tun0", net.FlagUp | net.FlagPointToPoint, "2001:db8::5/64", true},
		{"utun3", net.FlagUp | net.FlagPointToPoint, "fe80" + "::1/64", false},
		{"Teredo Tunneling Pseudo-Interface", net.FlagUp | net.FlagPointToPoint, "2001" + ":0:1::5/64", false},
		{"OpenVPN TAP-Windows6", card, "192.0.2.5/24", true},
		{"tap0", card, "192.0.2.5/24", true},
		{"tape", card, "192.0.2.5/24", false},
		{"Ethernet 3|Realtek PCIe GbE Family Controller", card, "192.0.2.5/24", false},
		{"Ethernet 3|PANGP Virtual Ethernet Adapter", card, "192.0.2.5/24", true},
		{"Ethernet 3|Cisco AnyConnect Virtual Miniport Adapter", card, "192.0.2.5/24", true},
		{"Ethernet 3|TAP-Windows Adapter V9", card, "192.0.2.5/24", true},
		{"Ethernet 3|TAP-Windows Adapter V9", card &^ net.FlagUp, "192.0.2.5/24", false},
	} {
		ip, of, err := net.ParseCIDR(c.addr)
		if err != nil {
			t.Fatal(err)
		}
		name, about, _ := strings.Cut(c.name, "|")
		if got := looksVPN(name, about, c.flags, []net.Addr{&net.IPNet{IP: ip, Mask: of.Mask}}); got != c.want {
			t.Errorf("%s (%s, %s): %v", c.name, c.flags, c.addr, got)
		}
	}
	if looksVPN("tun0", "", net.FlagUp|net.FlagPointToPoint, nil) {
		t.Error("a tunnel that has no address is not in use")
	}
	_ = VPNs() // of this machine: whatever it has, it is read
	if about := described(); goruntime.GOOS == "windows" && len(about) == 0 {
		t.Error("Windows says nothing of its network cards")
	}
}

func TestVPNWarned(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	l.VPNs = func() []string {
		if slices.Contains(l.calls, "proxy start") {
			t.Error("the warning comes after the network is open")
		}
		return []string{"office", "tun0"}
	}
	if err := l.Manager.Create(ctx, "dev"); err != nil || len(l.warned) != 1 || !strings.Contains(l.warned[0], "office, tun0") {
		t.Errorf("create: %v, %q", err, l.warned)
	}
	l.warned, l.calls = nil, nil
	if err := l.Manager.Stop(ctx, "dev"); err != nil || len(l.warned) > 0 {
		t.Errorf("stop: %v, %q", err, l.warned)
	}
	l.calls = nil
	if err := l.Manager.Start(ctx, "dev"); err != nil || len(l.warned) != 1 {
		t.Errorf("start: %v, %q", err, l.warned)
	}
	l.VPNs, l.warned = func() []string { return nil }, nil
	if err := l.Manager.Start(ctx, "dev"); err != nil || len(l.warned) > 0 {
		t.Errorf("without a VPN: %v, %q", err, l.warned)
	}
}

// A VM that gets out without its proxy is stopped before anything of its owner's is brought in, also when its proxy is closed.
func TestGetsOut(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	for _, closed := range []bool{false, true} {
		l.closed, l.fail, l.calls = closed, "escape", nil
		if err := l.Manager.Start(ctx, "dev"); err == nil || !strings.Contains(err.Error(), "the VM is stopped") {
			t.Errorf("closed %v: %v", closed, err)
		}
		if slices.Contains(l.calls, "proxy test") || slices.Contains(l.calls, "prepare") {
			t.Errorf("closed %v: it goes on: %v", closed, l.calls)
		}
		if l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
			t.Errorf("closed %v: the VM runs: %v", closed, l.vms)
		}
		if l.Manager.Terminal(ctx, "dev") == nil {
			t.Errorf("closed %v: it is used", closed)
		}
	}
	l.closed, l.fail = false, ""
	if err := l.Manager.Start(ctx, "dev"); err != nil {
		t.Error(err)
	}
}

// Without the internet, nothing begins to work in a sandbox, but destroy still looks at what it holds and collects it.
func TestUntried(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.untried = fmt.Errorf("%w: no site", runtime.ErrUntried)
	if err := l.Manager.Start(ctx, "dev"); !errors.Is(err, runtime.ErrUntried) || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
		t.Errorf("start: %v, %v", err, l.vms)
	}
	l.warned, l.calls = nil, nil
	if err := l.Destroy(ctx, "dev", false); err != nil || len(l.vms) > 0 {
		t.Errorf("destroy: %v, %v", err, l.vms)
	}
	if len(l.warned) == 0 || !strings.Contains(l.warned[0], "no site") || !slices.Contains(l.calls, "run") {
		t.Errorf("destroy does not say it, or does not look: %q, %v", l.warned, l.calls)
	}
}
