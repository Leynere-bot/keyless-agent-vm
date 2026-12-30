package gitpush

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // git names its objects by it
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Tip is the last commit of a branch that a push makes or moves.
type Tip struct {
	Commit string
	Tree   string // its root folder, or nothing when the pack does not hold the commit: the server has it already
	Read   bool   // the pack holds that folder, and Entries is what it has
	// Entries are what the root folder has under the name that was looked for, in any case. See Entry.
	Entries []string
}

// Entry writes an entry of a folder in one way, whoever gives it: two are the same when they have the same content.
func Entry(mode, name, id string) string {
	return strings.TrimLeft(mode, "0") + " " + strings.ToLower(id) + " " + name
}

var treeLine = regexp.MustCompile(`^tree ([0-9a-f]{40})\n`)

// Tips gives the last commit of each branch that this push makes or moves, with what its root folder has under a name. It
// unpacks no more than limit bytes.
func (p *Push) Tips(limit int64, name string) ([]Tip, error) {
	trees, entries := map[string]string{}, map[string][]string{} // of each commit that a branch ends on, and of each folder of the pack
	for _, c := range p.Commands {
		if c.New != None {
			trees[c.New] = ""
		}
	}
	if len(p.pack) > 0 {
		if err := p.walk(limit, func(kind int, content []byte) error {
			switch kind {
			case commit:
				id := idOf("commit", content)
				if _, ends := trees[id]; !ends {
					return nil
				}
				its := treeLine.FindSubmatch(content)
				if its == nil {
					return errBroken
				}
				trees[id] = string(its[1])
			case tree:
				found, err := under(content, name)
				if err != nil {
					return err
				}
				entries[idOf("tree", content)] = found
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	tips := make([]Tip, 0, len(trees))
	for id, root := range trees {
		found, read := entries[root]
		tips = append(tips, Tip{Commit: id, Tree: root, Read: read, Entries: found})
	}
	slices.SortFunc(tips, func(a, b Tip) int { return strings.Compare(a.Commit, b.Commit) })
	return tips, nil
}

// idOf names an object as git does.
func idOf(kind string, content []byte) string {
	id := sha1.Sum(append([]byte(kind+" "+strconv.Itoa(len(content))+"\x00"), content...)) //nolint:gosec // git's own
	return hex.EncodeToString(id[:])
}

// under gives the entries of a folder that have this name, in any case.
func under(folder []byte, name string) (found []string, err error) {
	for len(folder) > 0 {
		entry, rest, ok := bytes.Cut(folder, []byte{0})
		mode, called, named := bytes.Cut(entry, []byte(" "))
		if !ok || !named || len(rest) < 20 {
			return nil, errBroken
		}
		if strings.EqualFold(string(called), name) {
			found = append(found, Entry(string(mode), string(called), hex.EncodeToString(rest[:20])))
		}
		folder = rest[20:]
	}
	return found, nil
}
