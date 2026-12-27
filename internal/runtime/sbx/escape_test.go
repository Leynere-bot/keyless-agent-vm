package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	goruntime "runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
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
	r.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("no network") }
	if err := r.Escape(t.Context(), vm); err == nil || !strings.Contains(err.Error(), "no network") {
		t.Errorf("without the address of a site: %v", err)
	}
}

func TestFilteredName(t *testing.T) {
	r, _ := stand(t)
	for _, a := range []string{"0.0.0.0", "127.0.0.1", "::1"} {
		r.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		if err := r.Escape(t.Context(), vm); err == nil || !strings.Contains(err.Error(), "not on the internet") {
			t.Errorf("%s: %v", a, err)
		}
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

// TestTries runs the script of the VM for real.
func TestTries(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("needs sh and curl")
	}
	var asked atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Host == "localhost": // asked as a proxy
		case r.URL.Host == "up.keyless-agent-vm.invalid": // the VM's own, which refuses it, once its network is up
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
	run := func(ways ...string) []string {
		out, err := exec.CommandContext(t.Context(), "sh", append([]string{"-c", tries, "sh"}, ways...)...).Output() //nolint:gosec // the script under test
		if err != nil {
			t.Fatal(err)
		}
		said := strings.Fields(string(out))
		slices.Sort(said)
		return said
	}
	const direct = "--noproxy * "
	got := run(direct+s.URL+"/refused", direct+s.URL+"/", direct+s.URL+"/cut", direct+s.URL+"/moved", direct+"http://127.0.0.1:1/", "-x "+s.URL+" http://localhost/", "-x http://127.0.0.1:1 "+s.URL+"/")
	if want := []string{"2", "4", "6", "done"}; !slices.Equal(got, want) {
		t.Errorf("%q, not %q", got, want)
	}
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	if err := exec.CommandContext(t.Context(), "sh", "-c", "sleep() { :; }\n"+tries, "sh", direct+s.URL+"/").Run(); err == nil { //nolint:gosec // the same
		t.Error("a VM whose network is not up looks closed")
	}
	t.Setenv("PATH", t.TempDir())
	if err := exec.CommandContext(t.Context(), "/bin/sh", "-c", "sleep() { :; }\n"+tries, "sh", direct+s.URL+"/").Run(); err == nil { //nolint:gosec // the same
		t.Error("without curl, every way looks closed")
	}
}
