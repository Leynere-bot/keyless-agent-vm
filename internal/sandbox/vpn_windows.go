package sandbox

import (
	"bytes"
	"errors"
	"syscall"
	"unsafe"
)

// described gives what Windows says of each network card, by its number: a VPN's can look like a real one, and be named
// "Ethernet 3". What cannot be read is left out.
func described() map[int]string {
	size := uint32(32 << 10)
	for range 3 { // a card can appear between two calls
		b := make([]uint64, size/8+1)                            // aligned for the structure
		first := (*syscall.IpAdapterInfo)(unsafe.Pointer(&b[0])) //nolint:gosec // how Windows fills it
		err := syscall.GetAdaptersInfo(first, &size)
		if errors.Is(err, syscall.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil
		}
		all := map[int]string{}
		for a := first; a != nil; a = a.Next {
			text, _, _ := bytes.Cut(a.Description[:], []byte{0})
			all[int(a.Index)] = string(text)
		}
		return all
	}
	return nil
}
