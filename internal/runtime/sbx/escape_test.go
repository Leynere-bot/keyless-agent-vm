package sbx

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
	"github.com/Leynere/keyless-agent-vm/internal/values"
)

func TestEscape(t *testing.T) {
	r, dir := stand(t)
	if err := r.Create(t.Context(), vm, sized(2, "2G", "25G")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		says   string
		visits bool
		want   string // in the error; empty for none
	}{
		"closed":                    {"done\n", false, ""},
		"a site":                    {"1\ndone\n", false, "a site by its name, over HTTPS"},
		"two ways":                  {"5\n11\ndone\n", false, "this machine; a site by its address (IPv6), over HTTP"},
		"the same, again and again": {strings.Repeat("3 ", 300) + "\ndone\n", false, "it reaches a site through sbx's own proxy, over HTTPS"},
		"a visit that the VM hides": {"done\n", true, "this machine, which saw it"},
		"a visit that it tells":     {"5\ndone\n", true, "it reaches this machine"},
		"cut short":                 {"\n", false, "not all tried"},
		"cut after an answer":       {"5\n", false, "not all tried"},
		"a number too far":          {"12\ndone\n", false, "something else"},
		"zero":                      {"0\ndone\n", false, "something else"},
		"a text":                    {"\x1b[31m1\ndone\n", false, "something else"},
	} {
		change(dir, func(w *world) { w.Says, w.Visits = c.says, c.visits })
		err := r.Escape(t.Context(), vm)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && len(err.Error()) > 300 {
			t.Errorf("%s: an error of %d characters", name, len(err.Error()))
		}
	}
	change(dir, func(w *world) { w.Fail = "exec" })
	if err := r.Escape(t.Context(), vm); err == nil {
		t.Error("tries that did not run pass for ways that are closed")
	}
}

// Where this machine does not reach the site either, that the VM does not proves nothing, but a way out still counts.
func TestUntried(t *testing.T) {
	r, dir := stand(t)
	if err := r.Create(t.Context(), vm, sized(2, "2G", "25G")); err != nil {
		t.Fatal(err)
	}
	answers := func(a string, err error) func() {
		return func() {
			r.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				at, _ := netip.ParseAddr(a)
				return []netip.Addr{at}, err
			}
		}
	}
	unread := func(scheme string) func() {
		return func() {
			r.visit = func(_ context.Context, url string) error {
				if strings.HasPrefix(url, scheme+"://") {
					return errors.New("no answer over " + scheme)
				}
				return nil
			}
		}
	}
	lookup, visit := r.lookup, r.visit
	for _, c := range []struct {
		spoil func()
		want  string
	}{
		{answers("", errors.New("no network")), "no network"},
		{answers("0.0.0.0", nil), "not on the internet"},
		{answers("127.0.0.1", nil), "not on the internet"},
		{answers("::1", nil), "not on the internet"},
		{unread("https"), "no answer over https"},
		{unread("http"), "no answer over http"},
	} {
		r.lookup, r.visit = lookup, visit
		c.spoil()
		change(dir, func(w *world) { w.Says = "" })
		if err := r.Escape(t.Context(), vm); !errors.Is(err, runtime.ErrUntried) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
		// Check, which comes before anything is made or deleted, says it already.
		if err := r.Check(t.Context(), sized(2, "2G", "25G")); !errors.Is(err, runtime.ErrUntried) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Check says %v", c.want, err)
		}
		change(dir, func(w *world) { w.Says = "5\ndone\n" })
		if err := r.Escape(t.Context(), vm); err == nil || errors.Is(err, runtime.ErrUntried) {
			t.Errorf("%s, and the VM reaches this machine: %v", c.want, err)
		}
	}
}

func TestVisit(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/503")
		code, _ := strconv.Atoi(r.URL.Path[1:])
		w.WriteHeader(code)
	}))
	defer s.Close()
	for path, read := range map[string]bool{"/200": true, "/302": true, "/403": false, "/503": false} {
		if err := visit(t.Context(), s.URL+path); (err == nil) != read {
			t.Errorf("%s: %v", path, err)
		}
	}
	s.Close()
	if visit(t.Context(), s.URL+"/200") == nil {
		t.Error("a site that does not answer is read")
	}
}

// A way that is not written as it should looks closed for ever, so the list is written out again here.
func TestWays(t *testing.T) {
	var got []string
	for _, w := range ways([]netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8::1")}, ":8080/x") {
		got = append(got, w.args)
	}
	const v4 = "--noproxy * --resolve example.com:443:203.0.113.1 --resolve example.com:80:203.0.113.1 "
	const v6 = "--noproxy * --resolve example.com:443:[2001:db8::1] --resolve example.com:80:[2001:db8::1] "
	want := []string{
		"--noproxy * https://example.com", "--noproxy * http://example.com",
		"-x http://gateway.docker.internal:3128 -k https://example.com", "-x http://gateway.docker.internal:3128 http://example.com",
		"--noproxy * http://host.docker.internal:8080/x", "-x http://gateway.docker.internal:3128 http://host.docker.internal:8080/x",
		"-x http://gateway.docker.internal:3128 http://localhost:8080/x",
		v4 + "-k https://example.com", v4 + "http://example.com", v6 + "-k https://example.com", v6 + "http://example.com",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

const hurried = "sleep() { :; }\n" + tries

// shell runs a script of the VM here, and gives the words that it says, sorted.
func shell(t *testing.T, script string, ways ...string) ([]string, error) {
	t.Helper()
	if goruntime.GOOS == "windows" {
		t.Skip("needs sh and curl")
	}
	out, err := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", script, "sh"}, ways...)...).Output() //nolint:gosec // the script under test
	said := strings.Fields(string(out))
	slices.Sort(said)
	return said, err
}

// TestTries runs the script of the VM for real.
func TestTries(t *testing.T) {
	var asked atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Host == "localhost": // asked as a proxy
		case r.URL.Host == proxy.TestHost: // the VM's own, which refuses it, once its network is up
			if asked.Add(1) < 3 {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == "/moved":
			w.Header().Set("Location", "/")
			w.WriteHeader(http.StatusFound)
		case r.URL.Path == "/refused":
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == "/cut":
			panic(http.ErrAbortHandler)
		}
	}))
	defer s.Close()
	t.Setenv("no_proxy", "localhost") // of the VM, which would have curl leave the proxy aside
	t.Setenv("http_proxy", s.URL)
	const direct = "--noproxy * "
	got, err := shell(t, tries, direct+s.URL+"/refused", direct+s.URL+"/", direct+s.URL+"/cut", direct+s.URL+"/moved", direct+"http://127.0.0.1:1/", "-x "+s.URL+" http://localhost/", "-x http://127.0.0.1:1 "+s.URL+"/")
	if want := []string{"2", "4", "6", "done"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%v, %q, not %q", err, got, want)
	}
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	if _, err := shell(t, hurried, direct+s.URL+"/"); err == nil {
		t.Error("a VM whose network is not up looks closed")
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := shell(t, hurried, direct+s.URL+"/"); err == nil {
		t.Error("without curl, every way looks closed")
	}
}

// silent is a DNS that never answers, and counts what it is asked.
type silent struct{ asked atomic.Int32 }

func (s *silent) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	s.asked.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

// The proxy is up even when my machine's DNS is not: the script must see it, or destroy would refuse without the internet.
func TestTriesWithoutDNS(t *testing.T) {
	cert, key, err := proxy.NewAuthority("dev")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := proxy.LoadAuthority(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	list, err := values.Parse(strings.NewReader("a-forbidden-value"))
	if err != nil {
		t.Fatal(err)
	}
	var dns silent
	p, err := proxy.New(proxy.Config{
		Password: password, Authority: authority, Side: func() proxy.Side { return proxy.Side{} }, Resolver: &dns,
		Values: list, MaxBody: 1, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(l)   //nolint:errcheck // it ends with Close
	defer p.Close() //nolint:errcheck // nothing is left to say
	t.Setenv("http_proxy", "http://sandbox:"+password+"@"+l.Addr().String())
	if said, err := shell(t, hurried); err != nil || !slices.Equal(said, []string{"done"}) || dns.asked.Load() > 0 {
		t.Errorf("%v, %q, and the DNS is asked %d times", err, said, dns.asked.Load())
	}
}
