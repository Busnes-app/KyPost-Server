package app

import "golang.org/x/sys/unix"

// peerUID is the user at the other end of a unix socket, as the kernel recorded it.
func peerUID(fd int) (uint32, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
