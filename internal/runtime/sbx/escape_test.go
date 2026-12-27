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

// TestTries runs the script of the VM for real.
func TestTries(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("needs sh and curl")
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Host == "localhost": // asked as a proxy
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
	t.Setenv("http_proxy", "http://127.0.0.1:1")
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
	got := run(direct+s.URL+"/refused", direct+s.URL+"/", direct+s.URL+"/cut", direct+s.URL+"/moved", direct+"http://127.0.0.1:1/", "-x "+s.URL+" http://localhost/", s.URL+"/")
	if want := []string{"2", "4", "6", "done"}; !slices.Equal(got, want) {
		t.Errorf("%q, not %q", got, want)
	}
	t.Setenv("PATH", t.TempDir())
	if err := exec.CommandContext(t.Context(), "/bin/sh", "-c", tries, "sh", direct+s.URL+"/").Run(); err == nil { //nolint:gosec // the same
		t.Error("without curl, every way looks closed")
	}
}
