package fsutil

import "syscall"

// blockUnit is what st counts blocks in: the fragment size (Frsize; Bsize is only the
// preferred I/O size when it is set).
func blockUnit(st *syscall.Statfs_t) uint64 {
	if st.Frsize != 0 {
		return uint64(st.Frsize)
	}
	return uint64(st.Bsize)
}
