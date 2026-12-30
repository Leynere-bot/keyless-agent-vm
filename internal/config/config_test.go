package config

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func example(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// change replaces one text in the example, which must hold it once.
func change(t testing.TB, doc, from, to string) string {
	t.Helper()
	if n := strings.Count(doc, from); n != 1 {
		t.Fatalf("the example holds %q %d times, want 1", from, n)
	}
	return strings.Replace(doc, from, to, 1)
}

// wantRefused checks that a file was refused, with a message that holds says.
func wantRefused(t *testing.T, err error, says string) {
	t.Helper()
	if err == nil {
		t.Fatal("accepted")
	}
	if !strings.Contains(err.Error(), says) {
		t.Errorf("the message does not say %q:\n%v", says, err)
	}
}

func TestExampleSandbox(t *testing.T) {
	s, err := ParseSandbox(strings.NewReader(example(t, "dev.yaml")), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if s.Agents.ClaudeCode == nil || time.Duration(s.Lifetime) != 30*24*time.Hour || s.Resources.CPUs != 2 {
		t.Errorf("read wrong: %+v", s)
	}
	if s.Identities.GitHub == nil || s.Identities.GitHub.Upstreams[0] != "OWNER/REPO" {
		t.Errorf("identities: %+v", s.Identities)
	}
}

// The size of the system's disk is read, and empty if the file does not say it.
func TestSystemDisk(t *testing.T) {
	doc := example(t, "dev.yaml")
	for want, doc := range map[string]string{"": doc, "10G": change(t, doc, "  disk: 30G\n", "  disk: 30G\n  system: 10G\n")} {
		s, err := ParseSandbox(strings.NewReader(doc), "dev")
		if err != nil {
			t.Fatal(err)
		}
		if s.Resources.System != want || s.Resources.Disk != "30G" {
			t.Errorf("read %+v, want the system %q", s.Resources, want)
		}
	}
}

func TestStrictDefaults(t *testing.T) {
	doc, _, _ := strings.Cut(example(t, "dev.yaml"), "network:")
	s, err := ParseSandbox(strings.NewReader(doc), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if s.Network.Mode != "restricted" || s.Network.Unreadable != "refuse" || len(s.Network.Write) != 0 || s.Network.Read != nil || s.Identities.GitHub != nil {
		t.Errorf("without network and identities, got %+v and %+v", s.Network, s.Identities)
	}
}

func TestSandboxRefused(t *testing.T) {
	doc := example(t, "dev.yaml")
	for name, c := range map[string]struct{ from, to, says string }{
		"unknown key at the top":         {"lifetime: 30d", "lifetime: 30d\nmount: /home", "mount"},
		"unknown key under an agent":     {"claude-code: {}", "claude-code: { approval: never }", "approval"},
		"unknown agent":                  {"claude-code: {}", "codex: {}", "codex"},
		"no agent":                       {"  claude-code: {}", "  {}", "agents"},
		"an agent left empty":            {"claude-code: {}", "claude-code:", "agents.claude-code"},
		"unknown identity":               {"  github:", "  gitlab: {}\n  github:", "gitlab"},
		"identity not built yet":         {"  github:", "  ovh: { access: read }\n  github:", "identities.ovh: not supported yet"},
		"identity that writes":           {"  github:", "  ovh: { access: write }\n  github:", "identities.ovh.access"},
		"github without repos":           {"    repos: []\n", "", "repos"},
		"github with nothing to reach":   {"      - OWNER/REPO", "      []", "identities.github"},
		"github as another account":      {"account: bot", "account: me", "identities.github.account"},
		"a repo that is a path trick":    {"OWNER/REPO", "OWNER/..", "identities.github.upstreams.0"},
		"a repo url":                     {"OWNER/REPO", "https://github.com/OWNER/REPO", "identities.github.upstreams.0"},
		"unknown runtime":                {"docker-sandboxes", "container", "runtime"},
		"another version":                {"version: 1", "version: 2", "version"},
		"no lifetime":                    {"lifetime: 30d", "", "lifetime"},
		"no days":                        {"lifetime: 30d", "lifetime: 0d", "lifetime"},
		"a key given twice":              {"lifetime: 30d", "lifetime: 30d\nlifetime: 90d", "lifetime is given twice"},
		"network mode misspelt":          {"mode: restricted", "mode: opened", "network.mode"},
		"reads listed, all open":         {"mode: restricted", "mode: open\n  read: [example.com]", "network.read"},
		"a wildcard write host":          {"write: []", "write: [{ host: '*.example.com' }]", "network.write.0.host"},
		"an address as a write host":     {"write: []", "write: [{ host: 192.0.2.1 }]", "network.write.0.host"},
		"a port in a write host":         {"write: []", "write: [{ host: 'example.com:8443' }]", "network.write.0.host"},
		"a write host with a last dot":   {"write: []", "write: [{ host: example.com. }]", "network.write.0.host"},
		"any that is not a yes or no":    {"write: []", "write: [{ host: example.com, any: post }]", "network.write.0.any"},
		"a second document":              {"      - OWNER/REPO", "      - OWNER/REPO\n---\nname: other", "more than one document"},
		"a name that is not a file name": {"name: dev", "name: ../dev", "name: does not match"},
		"the name of another sandbox":    {"name: dev", "name: prod", "same name"},
		"the name of the settings":       {"name: dev", "name: settings", "settings.yaml is the CLI's own"},
		"a name Windows keeps":           {"name: dev", "name: nul", "device of Windows"},
		"a name of 33 characters":        {"name: dev", "name: " + strings.Repeat("a", 33), "name: maxLength"},
		"processors as text":             {"cpus: 2", "cpus: two", "resources.cpus"},
		"an octal number":                {"cpus: 2", "cpus: 010", "line 8"},
		"no processors":                  {"cpus: 2", "cpus: 0", "resources.cpus"},
		"too many processors":            {"cpus: 2", "cpus: 65", "resources.cpus"},
		"a size without its unit":        {"memory: 6G", "memory: 6", "resources.memory"},
		"a size of nothing":              {"disk: 30G", "disk: 0G", "resources.disk"},
		"a system without its unit":      {"disk: 30G", "disk: 30G\n  system: 10", "resources.system"},
		"no size of the disk":            {"  disk: 30G\n", "", "resources: missing property 'disk'"},
		"unknown key in resources":       {"cpus: 2", "cpus: 2\n  gpus: 1", "gpus"},
		"unknown key in network":         {"mode: restricted", "mode: restricted\n  allow: all", "allow"},
		"unknown key in a write host":    {"write: []", "write: [{ host: example.com, port: 22 }]", "port"},
		"a write entry with no host":     {"write: []", "write: [{ any: true }]", "host"},
		"a write host given twice":       {"write: []", "write: [{ host: example.com }, { host: example.com, any: true }]", "given twice"},
		"unreadable misspelt":            {"mode: restricted", "unreadable: yes", "network.unreadable"},
		"unknown key under github":       {"account: bot", "account: bot\n    admin: true", "admin"},
		"github with no account":         {"    account: bot\n", "", "account"},
		"github, no repo or upstream":    {"    upstreams:\n      - OWNER/REPO\n", "", "identities.github"},
		"a repo given twice":             {"OWNER/REPO", "OWNER/REPO\n      - OWNER/REPO", "identities.github.upstreams"},
		"a repo with .git":               {"OWNER/REPO", "OWNER/REPO.git", "identities.github.upstreams.0"},
		"unknown key under cloudflare":   {"  github:", "  cloudflare: { zones: [z], access: read, x: 1 }\n  github:", "unknown key: x"},
		"cloudflare with no zone":        {"  github:", "  cloudflare: { zones: [], access: read }\n  github:", "identities.cloudflare.zones"},
		"unknown key under kubernetes":   {"  github:", "  kubernetes: { access: read, x: 1 }\n  github:", "unknown key: x"},
		"kubernetes that writes":         {"  github:", "  kubernetes: { access: write }\n  github:", "identities.kubernetes.access"},
		"state with no access":           {"  github:", "  state: {}\n  github:", "access"},
		"an alias":                       {"cpus: 2", "cpus: &a 2", "anchors"},
		"a merge key":                    {"mode: restricted", "<<: { mode: open }", "not a plain name"},
		"a value starting with *":        {"cpus: 2", "cpus: *a", "put it in quotes"},
		"a setup that is not full path":  {"claude-code: {}", "claude-code: { config: ../x }", "agents.claude-code.config: a full path"},
		"rules that are not full path":   {"lifetime: 30d", "lifetime: 30d\ninstructions: 2026-12-24", "instructions: a full path"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSandbox(strings.NewReader(change(t, doc, c.from, c.to)), "dev")
			wantRefused(t, err, c.says)
		})
	}
}

// What would let the code of private repos out is refused, whatever the order it is written in.
func TestPrivateSandbox(t *testing.T) {
	plain := regexp.MustCompile(`(?m)^ *#.*\n`).ReplaceAllString(example(t, "dev.yaml"), "") // its comments show the same keys
	doc := change(t, plain, "    repos: []\n", "    repos: []\n    private: true\n")
	good := change(t, doc, "  write: []\n", "  write: [{ host: gitlab.com }]\n  read: [proxy.golang.org]\n")
	s, err := ParseSandbox(strings.NewReader(good), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Identities.GitHub.Private || len(s.Network.Read) != 1 {
		t.Errorf("%+v %+v", s.Identities.GitHub, s.Network)
	}
	if s, err = ParseSandbox(strings.NewReader(change(t, good, "[proxy.golang.org]", "[]")), "dev"); err != nil || s.Network.Read == nil {
		t.Errorf("with nothing to read: %v", err)
	}
	for name, c := range map[string]struct{ from, to, says string }{
		"no list of reads":           {"  read: [proxy.golang.org]\n", "", "network.read is needed"},
		"an open network":            {"mode: restricted", "mode: open", "network.mode: open"},
		"an open network, no list":   {"mode: restricted\n  write: [{ host: gitlab.com }]\n  read: [proxy.golang.org]", "mode: open", "network.mode: open would"},
		"uploads that are not read":  {"mode: restricted", "unreadable: allow", "network.unreadable: allow"},
		"a host for any write":       {"[{ host: gitlab.com }]", "[{ host: gitlab.com, any: true }]", "any: true"},
		"upstreams of two owners":    {"      - OWNER/REPO", "      - OWNER/REPO\n      - OTHER/REPO", "one organization"},
		"no upstream":                {"    repos: []\n    private: true\n    upstreams:\n      - OWNER/REPO", "    repos: [OWNER/REPO]\n    private: true", "there is none"},
		"private, neither yes or no": {"private: true", "private: maybe", "identities.github.private"},
		"a wildcard to read":         {"proxy.golang.org", "'*.golang.org'", "network.read.0"},
		"an address to read":         {"proxy.golang.org", "192.0.2.1", "network.read.0"},
		"a host to read, twice":      {"proxy.golang.org", "proxy.golang.org, proxy.golang.org", "network.read"},
	} {
		_, err := ParseSandbox(strings.NewReader(change(t, good, c.from, c.to)), "dev")
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// With its owner's own account, a sandbox works on private repos, and all that is true of those holds.
func TestOwnSandbox(t *testing.T) {
	plain := regexp.MustCompile(`(?m)^ *#.*\n`).ReplaceAllString(example(t, "dev.yaml"), "")
	doc := change(t, plain, "account: bot", "account: own")
	if _, err := ParseSandbox(strings.NewReader(doc), "dev"); err == nil || !strings.Contains(err.Error(), "private repos only") {
		t.Errorf("public repos: %v", err)
	}
	doc = change(t, doc, "    repos: []\n", "    repos: []\n    private: true\n")
	if _, err := ParseSandbox(strings.NewReader(doc), "dev"); err == nil || !strings.Contains(err.Error(), "network.read is needed") {
		t.Errorf("an open network: %v", err)
	}
	s, err := ParseSandbox(strings.NewReader(change(t, doc, "  write: []\n", "  write: []\n  read: []\n")), "dev")
	if err != nil || !s.Identities.GitHub.Own() {
		t.Errorf("%v", err)
	}
	doc = change(t, doc, "  write: []\n", "  write: []\n  read: []\n")
	for bases, says := range map[string]string{
		"OWNER/REPO: [main, a/dev]": "", "owner/repo: [dev]": "", "OWNER/ELSE: [main]": "not one of the upstreams", "OWNER/REPO: [main]\n      owner/repo: [dev]": "there twice",
		"OWNER/REPO: [bot/dev-1/x]": "never one of a sandbox", "OWNER/REPO: [heads/Bot/x]": "never one of a sandbox", "OWNER/REPO: [refs/heads/main]": "by its name alone",
		"OWNER/REPO: []": "OWNER", "OWNER/REPO: main": "OWNER", "OWNER/REPO: [main, main]": "OWNER", "OWNER/REPO: [a b]": "OWNER", "{}": "bases",
	} {
		s, err := ParseSandbox(strings.NewReader(change(t, doc, "    private: true\n", "    private: true\n    bases:\n      "+bases+"\n")), "dev")
		if (err == nil) != (says == "") || err != nil && !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", bases, err)
		}
		if err == nil && len(s.Identities.GitHub.Bases) != 1 {
			t.Errorf("%s: %v", bases, s.Identities.GitHub.Bases)
		}
	}
	if _, err := ParseSandbox(strings.NewReader(change(t, plain, "    repos: []\n", "    repos: []\n    bases: { OWNER/REPO: [main] }\n")), "dev"); err == nil || !strings.Contains(err.Error(), "account: own") {
		t.Errorf("the bot: %v", err)
	}
	if _, err := ParseSandbox(strings.NewReader(change(t, plain, "account: bot", "account: me")), "dev"); err == nil {
		t.Error("an account that is not known")
	}
}

func TestSandboxAccepted(t *testing.T) {
	doc := example(t, "dev.yaml")
	for name, c := range map[string]struct{ from, to string }{
		"an agent with a setup": {"claude-code: {}", "claude-code: { config: " + srv() + "setup }\ninstructions: " + srv() + "rules.md"},
		"open network":          {"mode: restricted", "mode: open"},
		"write hosts":           {"write: []", "write: [{ host: gitlab.com }, { host: mcp.example.com, any: true }]"},
		"a list of reads":       {"write: []", "read: [example.com]"},
		"a .github repo":        {"OWNER/REPO", "OWNER/.github"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSandbox(strings.NewReader(change(t, doc, c.from, c.to)), "dev"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNoConfigInTheFile(t *testing.T) {
	for _, doc := range []string{"", "# nothing\n", "just text", strings.Repeat("#", maxSize+1)} {
		if _, err := ParseSandbox(strings.NewReader(doc), "dev"); err == nil {
			t.Errorf("accepted a file of %d bytes that holds no config", len(doc))
		}
	}
}

// srv is a folder written as a full path of the system the test runs on.
func srv() string {
	if runtime.GOOS == "windows" {
		return "C:/srv/"
	}
	return "/srv/"
}

// settings gives the example with the paths of the system the test runs on, and the folder they are in.
func settings(t *testing.T) (doc, root string) {
	return strings.ReplaceAll(example(t, "settings.yaml"), "/srv/", srv()), srv() + "kavm/"
}

// A refused value can be a secret pasted in the wrong place: no message holds it.
func TestNoValueInErrors(t *testing.T) {
	doc, root := settings(t)
	key := "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)
	for _, c := range []struct{ from, to string }{
		{"age1pq1yourpublickey", key},
		{"version: 1", "version: " + key},
		{root + "configs/values.txt", key},
		{root + "inbox", "[" + key + "]"},
		{root + "inbox", "*" + key},
		{root + "inbox", "\"" + key},
		{root + "inbox", "!!int " + key},
		{"version: 1", "version: 1\n" + key + ": x"},
		{"version: 1", "version: 1\n" + key + ": x\n" + key + ": y"},
	} {
		if _, err := ParseSettings(strings.NewReader(change(t, doc, c.from, c.to))); err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v", c.to, err)
		}
	}
	doc = example(t, "dev.yaml")
	// Values that pass the schema, refused later: a key can look like a name or a host.
	hex := strings.Repeat("ab12", 8)
	for from, to := range map[string]string{
		"name: dev": "name: " + hex, "write: []": "write: [{ host: " + hex + ".example }, { host: " + hex + ".example }]",
	} {
		if _, err := ParseSandbox(strings.NewReader(change(t, doc, from, to)), "dev"); err == nil || strings.Contains(err.Error(), hex) {
			t.Errorf("%s: %v", to, err)
		}
	}
	for from, to := range map[string]string{
		"OWNER/REPO": "https://x:" + key + "@example.com/a/b", "account: bot": "account: " + key, "runtime: docker-sandboxes": "runtime: " + key,
		"lifetime: 30d": "lifetime: " + key, "write: []": "write: [{ host: " + key + " }]", "cpus: 2": "cpus: " + key,
		"claude-code: {}": "claude-code: { config: " + key + " }",
	} {
		if _, err := ParseSandbox(strings.NewReader(change(t, doc, from, to)), "dev"); err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v", to, err)
		}
	}
}

func TestExampleSettings(t *testing.T) {
	doc, root := settings(t)
	s, err := ParseSettings(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if s.Folders.Quarantine != root+"quarantine" || s.AgeRecipient == "" {
		t.Errorf("read wrong: %+v", s)
	}
}

func TestWindowsPaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("forms of Windows only")
	}
	doc, root := settings(t)
	for _, path := range []string{`\\?\C:\srv\kavm\configs`, `\\server\share`, `//server/share`, `C:inbox`, `\inbox`, `\??\C:\srv\kavm\configs`, `C:\srv\kavm\configs::$INDEX_ALLOCATION`} {
		if _, err := ParseSettings(strings.NewReader(change(t, doc, root+"inbox", path))); err == nil {
			t.Errorf("accepted: %s", path)
		}
	}
}

func TestSettingsRefused(t *testing.T) {
	doc, root := settings(t)
	for name, c := range map[string]struct{ from, to, says string }{
		"not a public age key":       {"age1pq1", "AGE-1", "ageRecipient"},
		"an older kind of age key":   {"age1pq1", "age1", "ageRecipient"},
		"an unknown key":             {"version: 1", "version: 1\npassword: x", "password"},
		"a missing folder":           {"  inbox: " + root + "inbox\n", "", "inbox"},
		"a relative folder":          {"inbox: " + root + "inbox", "inbox: inbox", "folders.inbox: a full path"},
		"a relative list":            {root + "configs/values.txt", "values.txt", "valuesList: a full path"},
		"the list in the inbox":      {root + "configs/values.txt", root + "inbox/values.txt", "valuesList: it must be a file in folders.configs"},
		"the folder as the list":     {root + "configs/values.txt", root + "configs", "valuesList: it must be a file in folders.configs"},
		"an unknown folder":          {"  inbox: ", "  outbox: " + root + "outbox\n  inbox: ", "outbox"},
		"no list":                    {"valuesList: " + root + "configs/values.txt\n", "", "valuesList"},
		"another version":            {"version: 1", "version: 2", "version"},
		"a folder with a last dot":   {root + "inbox", root + "configs.", "folders.inbox: a folder's name ends"},
		"the same folder twice":      {"inbox: " + root + "inbox", "inbox: " + root + "configs/", "folders.configs and folders.inbox"},
		"a folder inside another":    {"quarantine: " + root + "quarantine", "quarantine: " + root + "inbox/out", "folders.inbox and folders.quarantine"},
		"the same in another case":   {"inbox: " + root + "inbox", "inbox: " + root + "CONFIGS", "folders.configs and folders.inbox"},
		"the parent of another":      {"quarantine: " + root + "quarantine", "quarantine: " + root, "folders.quarantine"},
		"the same by a longer route": {"inbox: " + root + "inbox", "inbox: " + root + "x/../configs", "folders.configs and folders.inbox"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSettings(strings.NewReader(change(t, doc, c.from, c.to)))
			wantRefused(t, err, c.says)
		})
	}
}

// FuzzParseSandbox looks for a panic, and for a config accepted outside what the schema allows.
func FuzzParseSandbox(f *testing.F) {
	f.Add([]byte(example(f, "dev.yaml")))
	f.Add([]byte("a: &a [*a]"))
	f.Add([]byte("{version: 1, 2: x}"))
	f.Add([]byte("version: 2026-12-24"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseSandbox(bytes.NewReader(b), "dev")
		if err != nil {
			return
		}
		if s.Name != "dev" || s.Lifetime <= 0 || (s.Network.Mode != "restricted" && s.Network.Mode != "open") {
			t.Errorf("accepted: %+v", s)
		}
	})
}
