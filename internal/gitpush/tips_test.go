package gitpush

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// commitFiles commits files, or takes those with no content away, and gives the commit.
func commitFiles(t testing.TB, dir string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if content == "" {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "", "-c", "core.autocrlf=false", "add", "-A")
	git(t, dir, "", "commit", "-q", "--allow-empty", "-m", "a commit")
	return strings.TrimSpace(git(t, dir, "", "rev-parse", "HEAD"))
}

// of is what git says a commit has under .github.
func of(t testing.TB, dir, commit string) []string {
	t.Helper()
	fields := strings.Fields(git(t, dir, "", "ls-tree", commit, ".github"))
	if len(fields) == 0 {
		return nil
	}
	return []string{Entry(fields[0], fields[3], fields[2])}
}

func TestTips(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "", "init", "-q", "-b", "main")
	base := commitFiles(t, dir, map[string]string{".github/workflows/ci.yml": "on: push", "code/a.txt": "a"})
	note := commitFiles(t, dir, map[string]string{"code/a.txt": "b"})
	added := commitFiles(t, dir, map[string]string{".github/workflows/more.yml": "on: push"})
	taken := commitFiles(t, dir, map[string]string{".github/workflows/more.yml": ""})
	owners := commitFiles(t, dir, map[string]string{".github/CODEOWNERS": "* @me"})
	gone := commitFiles(t, dir, map[string]string{".github/CODEOWNERS": "", ".github/workflows/ci.yml": ""})
	back := commitFiles(t, dir, map[string]string{".github/workflows/ci.yml": "on: push", "code/a.txt": "c"})
	empty := commitFiles(t, dir, nil)
	push := func(from string, to ...string) *Push {
		t.Helper()
		asked, head := strings.Join(to, "\n")+"\n", ""
		if from != "" {
			asked += "^" + from + "\n"
		}
		for i, one := range to {
			text := None + " " + one + " refs/heads/b" + string(rune('a'+i))
			if i == 0 {
				text += can
			}
			head += line(text)
		}
		p, err := Read([]byte(head + "0000" + git(t, dir, asked, "pack-objects", "--revs", "--stdout", "-q", "--delta-base-offset")))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	same := of(t, dir, base)
	for name, c := range map[string]struct {
		tip  string
		same bool
	}{
		"a note": {note, true}, "a workflow added": {added, false}, "added, then taken away": {taken, true},
		"CODEOWNERS": {owners, false}, "the folder taken away": {gone, false}, "the folder put back": {back, true},
	} {
		tips, err := push(base, c.tip).Tips(1<<20, ".github")
		if err != nil || len(tips) != 1 || tips[0].Commit != c.tip || !tips[0].Read {
			t.Fatalf("%s: %+v %v", name, tips, err)
		}
		if want := of(t, dir, c.tip); !slices.Equal(tips[0].Entries, want) || slices.Equal(want, same) != c.same {
			t.Errorf("%s: %q, and git says %q", name, tips[0].Entries, want)
		}
	}
	// The pack does not hold a folder, or a commit, that the server has.
	tips, err := push(back, empty).Tips(1<<20, ".github")
	if root := strings.TrimSpace(git(t, dir, "", "rev-parse", empty+"^{tree}")); err != nil || len(tips) != 1 || tips[0].Read || tips[0].Tree != root {
		t.Errorf("a commit that changes nothing: %+v %v, and its folder is %s", tips, err, root)
	}
	if tips, err = push(back, back).Tips(1<<20, ".github"); err != nil || len(tips) != 1 || tips[0].Read || tips[0].Tree != "" {
		t.Errorf("a commit that the server has: %+v %v", tips, err)
	}
	// Each branch counts, and one that goes has no last commit.
	p := push("", added, note)
	p.Commands = append(p.Commands, Command{one, None, "refs/heads/old"})
	if tips, err = p.Tips(1<<20, ".github"); err != nil || len(tips) != 2 || !tips[0].Read || !tips[1].Read || slices.Equal(tips[0].Entries, tips[1].Entries) {
		t.Errorf("two branches: %+v %v", tips, err)
	}
	if _, err = p.Tips(100, ".github"); !errors.Is(err, errLarge) {
		t.Errorf("a limit: %v", err)
	}
}

func entryOf(mode, name string, id byte) string {
	return mode + " " + name + "\x00" + strings.Repeat(string([]byte{id}), 20)
}

func TestHostileTips(t *testing.T) {
	folder := entryOf("40000", ".GitHub", 1) + entryOf("120000", ".github", 2) + entryOf("40000", ".github ", 3) + entryOf("040000", ".github", 4)
	root := idOf("tree", []byte(folder))
	text := "tree " + root + "\nauthor a\n\ntree " + one + "\n"
	push := func(tip string, objects ...packed) ([]Tip, error) {
		p, err := Read(append([]byte(line(None+" "+tip+" refs/heads/a"+can)+"0000"), write(len(objects), objects...)...))
		if err != nil {
			t.Fatal(err)
		}
		return p.Tips(1<<20, ".github")
	}
	// The folder comes before its commit, and its name is written in several ways.
	tips, err := push(idOf("commit", []byte(text)), packed{tree, len(folder), nil, folder}, packed{commit, len(text), nil, text})
	id := func(b string) string { return strings.Repeat(b, 20) }
	want := []string{"40000 " + id("01") + " .GitHub", "120000 " + id("02") + " .github", "40000 " + id("04") + " .github"}
	if err != nil || len(tips) != 1 || !slices.Equal(tips[0].Entries, want) {
		t.Errorf("%+v %v", tips, err)
	}
	for name, text := range map[string]string{
		"no folder":            "author a\n\nmessage",
		"a folder further on":  "parent " + one + "\ntree " + root + "\n",
		"a name that is short": "tree 1234\n",
	} {
		if _, err := push(idOf("commit", []byte(text)), packed{commit, len(text), nil, text}); !errors.Is(err, errBroken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := push(one, packed{tree, 5, nil, "40000"}); !errors.Is(err, errBroken) {
		t.Errorf("a folder that is cut: %v", err)
	}
}
