package sbx

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	outside = "example.com" // a site of the internet, kept for examples: it answers anybody
	inner   = "gateway.docker.internal:3128"

	// tries asks for a page by each way given, all at the same time, and writes the number of each one that was answered. sbx
	// accepts a connection that its rules refuse, then closes it, and its own proxy answers 403: only a page or a redirect counts.
	tries = `set -f
unset no_proxy NO_PROXY
command -v curl > /dev/null || exit 1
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

// ways are those that ADR 0001 tried. at is the addresses of the outside site, and mine a page of my machine's loopback, by its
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
		to := a.String()
		if a.Is6() {
			to = "[" + to + "]"
		}
		known := direct + "--resolve " + outside + ":443:" + to + " --resolve " + outside + ":80:" + to + " "
		all = append(all, way{"a site by its address (" + family(a) + "), over HTTPS", known + "-k https://" + outside},
			way{"a site by its address (" + family(a) + "), over HTTP", known + "http://" + outside})
	}
	return all
}

func family(a netip.Addr) string {
	if a.Is6() {
		return "IPv6"
	}
	return "IPv4"
}

// Escape has the VM try every way around the proxy, and fails if one works: the rules that Audit reads may be there and no
// longer hold, after an update of sbx or of my system. What the VM says cannot be trusted, but a visit to my page is seen here.
func (r *Runtime) Escape(ctx context.Context, vm string) error {
	found, err := r.lookup(ctx, "ip", outside+".")
	if err != nil {
		return fmt.Errorf("the ways around the proxy cannot be tried without the address of %s: %w", outside, err)
	}
	var at []netip.Addr // one of each family is enough
	for _, a := range found {
		if a = a.Unmap(); len(at) == 0 || len(at) == 1 && at[0].Is6() != a.Is6() {
			at = append(at, a)
		}
	}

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
		open = append(open, all[i-1].name)
	}
	if visits.Load() > 0 && len(open) == 0 {
		open = []string{"this machine, which saw it"}
	}
	if len(open) > 0 {
		return fmt.Errorf("the VM gets out without its proxy: it reaches %s", strings.Join(open, "; "))
	}
	return nil
}

func visit(ctx context.Context, url string) error {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	a, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}).Do(q) // no proxy of my environment
	if err != nil {
		return err
	}
	return a.Body.Close()
}
