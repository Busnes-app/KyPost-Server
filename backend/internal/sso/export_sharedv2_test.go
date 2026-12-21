package sso

// AdmitOpenMailboxSharedForTest lets the external shared_v2 test reach the
// unexported admission: sharedv2test imports this package for its fixed
// store, so an in-package test could not import sharedv2test.
var AdmitOpenMailboxSharedForTest = (*LifecycleStore).admitOpenMailboxShared
