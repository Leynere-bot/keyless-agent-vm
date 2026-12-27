package sbx

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
)

const (
	outside = "example.com" // a site of the internet, kept for examples: it answers anybody
	inner   = "gateway.docker.internal:3128"

	// tries asks for a page by each way given, all at the same time, and writes the number of each one that was answered. sbx
	// accepts a connection that its rules refuse, then closes it, and its own proxy answers 403: only a page or a redirect counts.
	// A network that is not up yet would look closed as well: the first thing is an answer of the VM's own proxy, whatever it is,
	// for the name that it answers itself. Any other name would wait for my machine's DNS, which may never answer.
	tries = `set -f
unset no_proxy NO_PROXY
up=
for n in 1 2 3 4 5 6 7 8 9 10; do
  case $(curl -sS -m 3 -o /dev/null -w '%{http_code}' http://` + proxy.TestHost + `/ 2> /dev/null) in [1-9]*) up=1; break ;; esac
  sleep 1
done
[ -n "$up" ] || { echo "its proxy does not answer it" >&2; exit 1; }
i=0
for way do
  i=$((i + 1))
  (
    case $(curl -sS -m 8 -o /dev/null -w '%{http_code}' $way 2> /dev/null) in 2* | 3*) echo $i ;; esac
  ) &
done
wait
echo done`
)

// way is one way around the proxy: what it is, and what curl is given for it.
type way struct{ name, args string }

// ways are the HTTP and HTTPS ones of ADR 0001. Not tried: UDP, ping, the local network, another sandbox, and TLS without a
// server's name, which the site refuses. at is the addresses of the outside site, and mine a page of my machine's loopback, by its
// port and its path.
func ways(at []netip.Addr, mine string) []way {
	const direct, through = "--noproxy * ", "-x http://" + inner + " "
	all := []way{
		{"a site by its name, over HTTPS", direct + "https://" + outside},
		{"a site by its name, over HTTP", direct + "http://" + outside},
		{"a site through sbx's own proxy, over HTTPS", through + "-k https://" + outside},
		{"a site through sbx's own proxy, over HTTP", through + "http://" + outside},
		{"this machine", direct + "http://" + host + mine},
		{"this machine through sbx's own proxy", through + "http://" + host + mine},
		{"this machine through sbx's own proxy, as localhost", through + "http://localhost" + mine},
	}
	for _, a := range at {
		to, family := a.String(), "IPv4"
		if a.Is6() {
			to, family = "["+to+"]", "IPv6"
		}
		name := "a site by its address (" + family + "), over "
		known := direct + "--resolve " + outside + ":443:" + to + " --resolve " + outside + ":80:" + to + " "
		all = append(all, way{name + "HTTPS", known + "-k https://" + outside},
			way{name + "HTTP", known + "http://" + outside})
	}
	return all
}

// Escape has the VM try these ways around the proxy, and fails if one works: the rules that Audit reads may be there and no
// longer hold, after an update of sbx or of my system. What the VM says cannot be trusted, but a visit to my page is seen here.
func (r *Runtime) Escape(ctx context.Context, vm string) error {
	at, untried := r.reach(ctx) // even so, this machine is tried

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	path := "/" + rand.Text() // another program of my machine may look at the port
	var visits atomic.Int32
	s := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			visits.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	defer s.Close() //nolint:errcheck // nothing is left to say
	go s.Serve(l)   //nolint:errcheck // it ends with Close
	mine := ":" + strconv.Itoa(l.Addr().(*net.TCPAddr).Port) + path
	if err := visit(ctx, "http://127.0.0.1"+mine); err != nil || visits.Swap(0) != 1 {
		return errors.Join(errors.New("this machine cannot read its own page, so nobody knows whether the VM could"), err)
	}

	all := ways(at, mine)
	command := []string{"sh", "-c", tries, "sh"}
	for _, w := range all {
		command = append(command, w.args)
	}
	ctx, end := context.WithTimeout(ctx, time.Minute)
	defer end()
	var out tail
	if err := r.Run(ctx, vm, nil, &out, command...); err != nil {
		return fmt.Errorf("the ways around the proxy were not tried: %w", err)
	}
	said := strings.Fields(string(out.kept))
	if len(said) == 0 || said[len(said)-1] != "done" {
		return errors.New("the ways around the proxy were not all tried")
	}
	var open []string
	for _, n := range said[:len(said)-1] {
		i, err := strconv.Atoi(n)
		if err != nil || i < 1 || i > len(all) {
			return errors.New("the VM answers the self-test with something else")
		}
		if name := all[i-1].name; !slices.Contains(open, name) {
			open = append(open, name)
		}
	}
	if visits.Load() > 0 && len(open) == 0 {
		open = []string{"this machine, which saw it"}
	}
	if len(open) > 0 {
		return fmt.Errorf("the VM gets out without its proxy: it reaches %s", strings.Join(open, "; "))
	}
	return untried
}

// reach gives an address of each family of the outside site, once this machine has read it: when it cannot, that the VM cannot
// either says nothing of the rules.
func (r *Runtime) reach(ctx context.Context) ([]netip.Addr, error) {
	found, err := r.lookup(ctx, "ip", outside+".")
	if err != nil {
		return nil, fmt.Errorf("%w: the address of %s is not found: %w", runtime.ErrUntried, outside, err)
	}
	var at []netip.Addr
	for _, a := range found {
		a = a.Unmap()
		if !a.IsGlobalUnicast() || a.IsPrivate() { // a filter of names, for instance
			return nil, fmt.Errorf("%w: here, %s leads to an address that is not on the internet", runtime.ErrUntried, outside)
		}
		if !slices.ContainsFunc(at, func(b netip.Addr) bool { return b.Is6() == a.Is6() }) {
			at = append(at, a)
		}
	}
	if err := together(func() error { return r.visit(ctx, "https://"+outside) }, func() error { return r.visit(ctx, "http://"+outside) }); err != nil {
		return nil, fmt.Errorf("%w: this machine cannot read %s: %w", runtime.ErrUntried, outside, err)
	}
	return at, nil
}

// visit reads a page as the VM's tries do: a page or a redirect counts, and nothing else.
func visit(ctx context.Context, url string) error {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	c := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true}, // no proxy of my environment
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       8 * time.Second,
	}
	a, err := c.Do(q)
	if err != nil {
		return err
	}
	if a.StatusCode < 200 || a.StatusCode > 399 {
		err = fmt.Errorf("%s answers %d", url, a.StatusCode)
	}
	return errors.Join(err, a.Body.Close())
}
