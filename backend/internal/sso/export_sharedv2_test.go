package sso

import (
	"context"
	"database/sql"
)

// AdmitOpenMailboxSharedForTest lets the external shared_v2 test reach the
// unexported admission: sharedv2test imports this package for its fixed
// store, so an in-package test could not import sharedv2test.
var AdmitOpenMailboxSharedForTest = (*LifecycleStore).admitOpenMailboxShared

// SetAfterValidationForTest runs fn whenever an admission has checked everything it read.
func SetAfterValidationForTest(fn func()) (restore func()) {
	prior := admitAfterValidationHook
	admitAfterValidationHook = fn
	return func() { admitAfterValidationHook = prior }
}

// SetLimitsStepForTest puts step between the two writes of a mailbox's new limits.
func SetLimitsStepForTest(step func() error) (restore func()) {
	prior := nativeLimitsStep
	nativeLimitsStep = step
	return func() { nativeLimitsStep = prior }
}

// DirectoryKeyForTest is directoryKey, the authority tables' key for one subject.
var DirectoryKeyForTest = directoryKey

// ReleaseFloorsForTest reads one floor by the point read and by the whole-lifecycle read,
// in one transaction of db: this build's stores do not open the shared layout themselves.
func ReleaseFloorsForTest(ctx context.Context, db *sql.DB, issuer, subject string) (point, whole NativeReleaseFloor, pointOK, wholeOK bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	t := &sqliteTx{ctx: ctx, c: tx, postgres: true}
	if err = t.readMeta(); err != nil {
		return
	}
	if point, pointOK, err = t.ReleaseFloor(issuer, subject); err != nil {
		return
	}
	life, err := t.Lifecycle()
	whole, wholeOK = life.ReleaseFloors[directoryKey(issuer, subject)]
	return
}
