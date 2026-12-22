package mailbox

import (
	"context"
	"testing"
	"time"
)

func TestSortLocalPanicRecoversAndFallsBack(t *testing.T) {
	t.Cleanup(InstallLocalSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		panic("boom")
	}))
	v, ok := SortLocal(t.Context(), Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}, []byte("From: a@b.test\r\n\r\nhi\r\n"))
	if ok || v.Label != "" || len(v.Labels) != 0 {
		t.Fatalf("panicking local sorter returned verdict=%+v ok=%v; want zero, false", v, ok)
	}
}

func TestSortLocalTimeoutBoundsSlowSorter(t *testing.T) {
	orig := LocalSortTimeout
	LocalSortTimeout = 40 * time.Millisecond
	t.Cleanup(func() { LocalSortTimeout = orig })

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	t.Cleanup(InstallLocalSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		<-release // deliberately ignores ctx to prove the caller deadline still bounds delivery
		return Verdict{Label: "Primary", Labels: []string{"Primary"}}, true
	}))

	start := time.Now()
	v, ok := SortLocal(t.Context(), Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}, []byte("From: a@b.test\r\n\r\nhi\r\n"))
	elapsed := time.Since(start)
	if ok || v.Label != "" {
		t.Fatalf("slow sorter returned verdict=%+v ok=%v; want zero, false", v, ok)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("SortLocal took %s; want bounded near %s", elapsed, LocalSortTimeout)
	}
}

func TestSortLocalPrefersLocalAndFallsBackToGeneralSorter(t *testing.T) {
	owner := Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}
	raw := []byte("From: a@b.test\r\n\r\nhi\r\n")

	removeGeneral := InstallSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		return Verdict{Label: "General", Labels: []string{"General"}}, true
	})
	defer removeGeneral()

	v, ok := SortLocal(t.Context(), owner, raw)
	if !ok || v.Label != "General" {
		t.Fatalf("fallback to general sorter: verdict=%+v ok=%v; want General", v, ok)
	}

	removeLocal := InstallLocalSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		return Verdict{Label: "Local", Labels: []string{"Local"}}, true
	})
	defer removeLocal()

	v, ok = SortLocal(t.Context(), owner, raw)
	if !ok || v.Label != "Local" {
		t.Fatalf("local sorter precedence: verdict=%+v ok=%v; want Local", v, ok)
	}
}
