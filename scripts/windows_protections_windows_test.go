// Package scripts holds the tests of the scripts of this folder.
package scripts

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func powershell(t *testing.T, args ...string) (string, int) {
	t.Helper()
	out, err := exec.Command("powershell.exe", append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass"}, args...)...).CombinedOutput() //nolint:gosec // the arguments are this test's
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	code := 0
	if exit != nil {
		code = exit.ExitCode()
	}
	return string(out), code
}

func protections(t *testing.T, action string) (string, int) {
	t.Helper()
	out, code := powershell(t, "-File", "windows-protections.ps1", action)
	t.Logf("%s, exit %d:\n%s", action, code, out)
	return out, code
}

// inScript runs a command with all that the script defines, but without its action.
func inScript(t *testing.T, command string) string {
	t.Helper()
	out, code := powershell(t, "-Command", `$ErrorActionPreference = 'Stop'
$path = (Resolve-Path 'windows-protections.ps1').Path
$all = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null).EndBlock.Statements
$end = @($all | Where-Object { $_ -is [Management.Automation.Language.SwitchStatementAst] })
if ($end.Count -ne 1) { throw 'the action of the script is not found' }
$Action = 'check'
. ([scriptblock]::Create((@($all | Where-Object { $_.Extent.StartOffset -lt $end[0].Extent.StartOffset } | ForEach-Object { $_.Extent.Text }) -join "`+"`n"+`")))
`+command)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	return out
}

// It needs no network and no administrator: Get-Rule compares the rule of the firewall with these same ranges.
func TestRangesOfTheRule(t *testing.T) {
	type span struct{ first, last netip.Addr }
	var blocked []span
	for _, line := range strings.Fields(inScript(t, "Get-Internet")) {
		first, last, ok := strings.Cut(line, "-")
		if !ok {
			t.Fatalf("%q is not a range", line)
		}
		blocked = append(blocked, span{netip.MustParseAddr(first), netip.MustParseAddr(last)})
	}
	for prefix, want := range map[string]bool{
		"203.0.113.0/24":      true,
		"2001:db8::/32":       true,
		"64:ff9b::/96":        true, // NAT64
		"64:ff9b" + ":1::/48": true, // NAT64 with a range of the network's own
		"::ffff:0:0/96":       true,
		"4000" + "::/3":       true, // not given to anyone yet
		"fec0" + "::/10":      true,

		"10.0.0.0/8":     false,
		"127.0.0.0/8":    false,
		"192.168.0.0/16": false,
		"::/127":         false, // this machine: ::1
		"fc00::/7":       false,
		"fe80::/10":      false,
		"ff00::/8":       false,
	} {
		a := netip.MustParsePrefix(prefix).Addr().Next()
		got := slices.ContainsFunc(blocked, func(s span) bool {
			return a.BitLen() == s.first.BitLen() && s.first.Compare(a) <= 0 && a.Compare(s.last) <= 0
		})
		if got != want {
			t.Errorf("%s blocked: %t, want %t", a, got, want)
		}
	}
}

// The rule is there in each case: check says on only when Windows applies it, and when a try showed it.
func TestCheckOfARuleThatIsThere(t *testing.T) {
	for name, c := range map[string]struct{ enabled, local, ipv4, others, want, says string }{
		"refused":           {"True", "True", "refused", "refused", "on ", "over IPv4 was refused"},
		"refused in IPv4":   {"True", "NotConfigured", "refused", "no network", "on ", "not tried over IPv6: no network"},
		"no network":        {"True", "True", "no network", "no network", "?  ", "not tried over IPv4: no network"},
		"not refused":       {"True", "True", "refused", "open", "OFF", "a try over IPv6 was not refused"},
		"firewall off":      {"False", "True", "no network", "no network", "OFF", "on these networks: Public"},
		"rules not applied": {"True", "False", "no network", "no network", "OFF", "on these networks: Public"},
	} {
		t.Run(name, func(t *testing.T) {
			out := inScript(t, `$protections = @($protections[0])
function Get-Rule { 'on' }
function Get-Ntlm { 'missing' }
function Get-NetFirewallProfile($PolicyStore) {
    [pscustomobject]@{ Name = 'Private'; Enabled = 'True'; AllowLocalFirewallRules = 'True' }
    [pscustomobject]@{ Name = 'Public'; Enabled = '`+c.enabled+`'; AllowLocalFirewallRules = '`+c.local+`' }
}
function Test-Port($address, $port) { if ($address -eq '203.0.113.1') { '`+c.ipv4+`' } else { '`+c.others+`' } }
Show-Protections`)
			missing := "1"
			if c.want == "on " {
				missing = "0"
			}
			if f := strings.Fields(out); !strings.HasPrefix(out, c.want) || !strings.Contains(out, c.says) || f[len(f)-1] != missing {
				t.Errorf("want %q, %q and %s that is not on:\n%s", c.want, c.says, missing, out)
			}
		})
	}
}

// settings reads what the script changes without the script.
func settings(t *testing.T) string {
	t.Helper()
	out, _ := powershell(t, "-Command", `$ErrorActionPreference = 'SilentlyContinue'
"rules: " + @(Get-NetFirewallRule -Name 'keyless-agent-vm*').Count
"quic: " + (Get-SmbClientConfiguration).EnableSMBQUIC
"webclient: " + (Get-Service WebClient).StartType
"ntlm: " + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0').RestrictSendingNTLMTraffic
"kept: " + (Test-Path 'HKLM:\SOFTWARE\keyless-agent-vm\windows-protections')`)
	return out
}

func TestCheckChangesNothing(t *testing.T) {
	before := settings(t)
	out, code := protections(t, "check")
	if code != 0 && code != 1 {
		t.Errorf("check ended with %d", code)
	}
	if n := strings.Count("\n"+out, "\non ") + strings.Count("\n"+out, "\nOFF ") + strings.Count("\n"+out, "\n?  "); n != 4 {
		t.Errorf("check does not say the state of the 4 protections:\n%s", out)
	}
	if after := settings(t); after != before {
		t.Errorf("before:\n%s\nafter:\n%s", before, after)
	}
}

// A 32-bit PowerShell sees another HKLM:\SOFTWARE: undo would not find there what apply kept.
func TestRefuses32Bits(t *testing.T) {
	host := filepath.Join(os.Getenv("SystemRoot"), "SysWOW64", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(host); err != nil {
		t.Skip("no 32-bit PowerShell on this machine")
	}
	out, err := exec.Command(host, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "windows-protections.ps1", "check").CombinedOutput() //nolint:gosec // Windows' own PowerShell
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "64-bit") {
		t.Errorf("check in 32 bits: %v\n%s", err, out)
	}
}

// The rest changes the machine: only on one that GitHub throws away.
func TestApplyThenUndo(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("it changes the settings of Windows: only in CI")
	}
	if out, code := powershell(t, "-Command", "Set-NetFirewallProfile -All -Enabled True"); code != 0 {
		t.Fatal(out)
	}
	before := settings(t)
	t.Cleanup(func() { protections(t, "undo") })

	if !login(t) {
		t.Fatal("a login with NTLM does not go out before apply: this test would show nothing")
	}
	if refused(t, "203.0.113.1:445") {
		t.Error("port 445 to the internet is refused before apply: this test would show nothing")
	}
	for range 2 { // the second one must not replace what the first one kept
		if out, code := protections(t, "apply"); code != 0 || strings.Contains(out, "OFF") {
			t.Fatalf("apply ended with %d:\n%s", code, out)
		}
	}
	if out, code := protections(t, "check"); code != 0 || strings.Contains(out, "OFF") {
		t.Errorf("check after apply ended with %d:\n%s", code, out)
	}
	powershell(t, "-Command", "Set-NetFirewallProfile -Name Domain -Enabled False")
	if out, code := protections(t, "check"); code != 1 || !strings.Contains(out, "on these networks: Domain") {
		t.Errorf("check with the firewall off on a type of network ended with %d:\n%s", code, out)
	}
	powershell(t, "-Command", "Set-NetFirewallProfile -Name Domain -Enabled True")
	for _, address := range []string{"203.0.113.1:445", "203.0.113.1:139"} {
		if !refused(t, address) {
			t.Errorf("%s is not refused", address)
		}
	}
	// This machine, a local network, and the rest of the internet's ports stay open.
	local := netip.MustParsePrefix("10.0.0.0/8").Addr().Next().String()
	for _, address := range []string{"127.0.0.1:445", local + ":445", "203.0.113.1:443"} {
		if refused(t, address) {
			t.Errorf("%s is refused too", address)
		}
	}

	// The log only: the login still goes out. Then its control, the value that refuses it.
	if !login(t) {
		t.Error("a login with NTLM no longer goes out after apply")
	}
	for try := 1; ; try++ { // the log is written a little later
		out, _ := protections(t, "check")
		if strings.Contains(out, "127.0.0.1") {
			break
		}
		if try == 5 {
			t.Errorf("the login is not in the log:\n%s", out)
			break
		}
		time.Sleep(2 * time.Second)
	}
	setNTLM(t, "2")
	if login(t) {
		t.Error("a login with NTLM goes out with the value 2: the values are not what the script says")
	}
	if out, code := protections(t, "check"); code != 0 || !strings.Contains(out, "are blocked") {
		t.Errorf("check with the value 2 ended with %d:\n%s", code, out)
	}

	// undo leaves what was changed since.
	if out, code := protections(t, "undo"); code != 0 || !strings.Contains(out, "Left as it is") {
		t.Errorf("undo ended with %d:\n%s", code, out)
	}
	if after := settings(t); !strings.Contains(after, "ntlm: 2") {
		t.Errorf("undo changed a value that is not its own:\n%s", after)
	}
	removeNTLM(t)
	if after := settings(t); after != before {
		t.Errorf("before:\n%s\nafter apply and undo, but for NTLM:\n%s", before, after)
	}

	// A value that was there before apply is not its own either, and a second undo has nothing to do.
	setNTLM(t, "1")
	before = settings(t)
	for _, action := range []string{"apply", "undo", "undo"} {
		if out, code := protections(t, action); code != 0 {
			t.Errorf("%s ended with %d:\n%s", action, code, out)
		}
	}
	if after := settings(t); after != before {
		t.Errorf("before:\n%s\nafter apply and undo:\n%s", before, after)
	}

	// From nothing to nothing, with the rule changed in between.
	removeNTLM(t)
	before = settings(t)
	protections(t, "apply")
	powershell(t, "-Command", "Disable-NetFirewallRule -Name keyless-agent-vm-no-smb-to-internet")
	if out, code := protections(t, "check"); code != 1 || !strings.Contains(out, "the rule was changed") {
		t.Errorf("check with the rule off ended with %d:\n%s", code, out)
	}
	protections(t, "undo")
	if after := settings(t); after != before {
		t.Errorf("before:\n%s\nafter apply and undo:\n%s", before, after)
	}
}

func setNTLM(t *testing.T, value string) {
	t.Helper()
	if out, code := powershell(t, "-Command", `Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' RestrictSendingNTLMTraffic `+value); code != 0 {
		t.Fatal(out)
	}
}

func removeNTLM(t *testing.T) {
	t.Helper()
	powershell(t, "-Command", `Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' RestrictSendingNTLMTraffic`)
}

// refused says if the firewall of this machine refused the connection, which is not the same as nobody answering.
func refused(t *testing.T, address string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err == nil {
		_ = c.Close()
	}
	return errors.Is(err, syscall.WSAEACCES)
}

func TestLoginSeesNTLM(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Skip("TestApplyThenUndo does it")
	}
	if !login(t) {
		t.Skip("NTLM is refused on this machine")
	}
}

// login has Windows sign in with NTLM, as an invented user, to a server of this test, and says if the answer to the
// server's challenge came: it is what can be cracked.
func login(t *testing.T) bool {
	t.Helper()
	var answered atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Header.Get("Authorization"), "NTLM "))
		if err == nil && len(b) > 12 && string(b[:8]) == "NTLMSSP\x00" {
			switch binary.LittleEndian.Uint32(b[8:]) {
			case 1:
				w.Header().Set("WWW-Authenticate", "NTLM "+base64.StdEncoding.EncodeToString(challenge()))
				w.WriteHeader(http.StatusUnauthorized)
				return
			case 3:
				answered.Store(true)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer s.Close()
	// No module of PowerShell: the one for passwords does not load on GitHub's machine.
	out, _ := powershell(t, "-Command", `$r = [Net.WebRequest]::Create('`+s.URL+`'); $r.Timeout = 20000
$r.Credentials = [Net.NetworkCredential]::new('nobody', 'invented')
try { $r.GetResponse().StatusCode } catch { $_.Exception.Message }`)
	t.Logf("login: answered %t, %s", answered.Load(), strings.TrimSpace(out))
	return answered.Load()
}

// challenge is one that Windows answers (CHALLENGE_MESSAGE in MS-NLMP), from a server named T.
func challenge() []byte {
	name := []byte{'T', 0}
	info := append([]byte{2, 0, 2, 0}, name...) // its domain, then its name, then the end
	info = append(append(info, 1, 0, 2, 0), name...)
	info = append(info, 0, 0, 0, 0)

	b := make([]byte, 56)
	copy(b, "NTLMSSP\x00")
	field := func(at int, content []byte) {
		n := uint16(len(content)) //nolint:gosec // a few bytes
		binary.LittleEndian.PutUint16(b[at:], n)
		binary.LittleEndian.PutUint16(b[at+2:], n)
		binary.LittleEndian.PutUint32(b[at+4:], uint32(len(b))) //nolint:gosec // the same
		b = append(b, content...)
	}
	binary.LittleEndian.PutUint32(b[8:], 2)
	binary.LittleEndian.PutUint32(b[20:], 0xe28a8215) // what a Windows server sends
	copy(b[24:], "testtest")
	copy(b[48:], []byte{10, 0, 0, 0, 0, 0, 0, 15}) // the version
	field(12, name)
	field(40, info)
	return b
}
