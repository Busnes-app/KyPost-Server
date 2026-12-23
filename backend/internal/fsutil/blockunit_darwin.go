package fsutil

import "syscall"

// blockUnit is what st counts blocks in. macOS has no fragment size. KyPost runs on Linux;
// this lets developers and reviewers build and test it on a Mac.
func blockUnit(st *syscall.Statfs_t) uint64 { return uint64(st.Bsize) }
