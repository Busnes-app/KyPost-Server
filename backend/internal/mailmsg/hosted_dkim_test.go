package mailmsg

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHostedDKIM(t *testing.T) {
	wrap := bytes.Repeat([]byte{7}, 32)
	o := HostedDKIMOwner{Issuer: "https://id.example", Cell: "eu", Org: "o1", Binding: "b1", Domain: "acme.example", Label: "l1", Suffix: "dkim.example", Selector: "k1", Generation: 1, State: DKIMActive}
	k, sealed, err := NewHostedDKIM(o, wrap, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	record, err := k.PublicRecord()
	if err != nil || !k.Verifies(record) {
		t.Fatalf("record %q does not verify, %v", record, err)
	}
	if !IsHostedDKIMRecord(record) {
		t.Error("its own record is taken for another's")
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"", "v=spf1 -all", dkimRecordStart, dkimRecordStart + "AAAA", record + " ", record + "\n", strings.Replace(record, "k=rsa", "t=y", 1),
		strings.TrimPrefix(record, dkimRecordStart), record[:len(record)-8], dkimRecordStart + base64.StdEncoding.EncodeToString(spki)} {
		if IsHostedDKIMRecord(other) {
			t.Errorf("%.60q is taken for ours", other)
		}
	}
	for _, leak := range []string{o.Issuer, o.Domain, o.Suffix} { // dots: never in base64
		if strings.Contains(sealed, leak) {
			t.Errorf("the sealed form shows %q", leak)
		}
	}
	got, err := OpenHostedDKIM(sealed, o, wrap)
	if err != nil || !bytes.Equal(got.Private, k.Private) {
		t.Fatal("the owner cannot open its key", err)
	}
	// Any other row, slot or lifecycle, another wrapping key and a damaged one are refused.
	for name, change := range map[string]func(*HostedDKIMOwner){
		"issuer": func(o *HostedDKIMOwner) { o.Issuer += "x" }, "cell": func(o *HostedDKIMOwner) { o.Cell = "ca" },
		"org": func(o *HostedDKIMOwner) { o.Org = "o2" }, "binding": func(o *HostedDKIMOwner) { o.Binding = "b2" },
		"domain": func(o *HostedDKIMOwner) { o.Domain = "other.example" }, "label": func(o *HostedDKIMOwner) { o.Label = "l2" },
		"suffix": func(o *HostedDKIMOwner) { o.Suffix = "dkim.test" }, "selector": func(o *HostedDKIMOwner) { o.Selector = "k2" },
		"generation": func(o *HostedDKIMOwner) { o.Generation = 2 }, "state": func(o *HostedDKIMOwner) { o.State = DKIMRetiring },
	} {
		other := o
		change(&other)
		if _, err := OpenHostedDKIM(sealed, other, wrap); !errors.Is(err, ErrHostedDKIM) {
			t.Errorf("another %s opened it: %v", name, err)
		}
	}
	if _, err := OpenHostedDKIM(sealed, o, bytes.Repeat([]byte{8}, 32)); !errors.Is(err, ErrHostedDKIM) {
		t.Error("another wrapping key:", err)
	}
	for _, bad := range []string{"", "{}", sealed[:len(sealed)/2]} {
		if _, err := OpenHostedDKIM(bad, o, wrap); !errors.Is(err, ErrHostedDKIM) {
			t.Errorf("%.10q: %v", bad, err)
		}
	}
	other, _, err := NewHostedDKIM(o, wrap, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if other.Verifies(record) {
		t.Error("another key verifies against the record")
	}
}
