package api

import (
	"os"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

type fileIdentity struct {
	size     int64
	revision int64
	mod      time.Time
	ino      uint64
	table    bool
	ok       bool
}

func fileIdentityOf(path string) fileIdentity {
	if rev, table, err := vol.OpenDocument(path).Version(); table {
		return fileIdentity{revision: rev, table: true, ok: err == nil}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fileIdentity{}
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if st == nil {
		return fileIdentity{}
	}
	return fileIdentity{size: fi.Size(), mod: fi.ModTime(), ino: st.Ino, ok: true}
}
