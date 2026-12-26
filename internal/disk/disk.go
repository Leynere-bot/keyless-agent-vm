// Package disk holds what differs between systems when a file must not be lost.
package disk

import (
	"os"
	"time"
)

// Retry tries again for a while what fails because another program has the file open. Windows then refuses to replace or
// delete it, and an antivirus or another command only holds it for an instant.
func Retry(do func() error) error { return RetryFor(time.Second, do) }

// RetryFor is Retry for a program that holds the file for longer.
func RetryFor(limit time.Duration, do func() error) error {
	last := time.Now().Add(limit)
	err := do()
	for wait := time.Millisecond; busy(err) && time.Now().Before(last); wait = min(2*wait, 250*time.Millisecond) {
		time.Sleep(wait)
		err = do()
	}
	return err
}

// Replace renames a file over another, and returns once it is on the disk.
func Replace(from, to string) error {
	if err := Retry(func() error { return os.Rename(from, to) }); err != nil {
		return err
	}
	return SyncAbove(to)
}
