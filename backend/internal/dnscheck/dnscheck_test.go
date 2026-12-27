package dnscheck

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// serve answers every query with build's message, over UDP and TCP on one port. With tcpOnly
// the UDP answer is only the truncated header.
func serve(t *testing.T, tcpOnly bool, build func(q dnsmessage.Message) dnsmessage.Message) Resolver {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close(); _ = udp.Close() })
	answer := func(raw []byte, cut bool) []byte {
		var q dnsmessage.Message
		if err := q.Unpack(raw); err != nil {
			t.Error(err)
			return nil
		}
		m := build(q)
		if cut {
			m = dnsmessage.Message{Header: m.Header, Questions: m.Questions}
			m.Truncated = true
		}
		out, err := m.Pack()
		if err != nil {
			t.Error(err)
		}
		return out
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(answer(buf[:n], tcpOnly), from)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			_, _ = io.ReadFull(c, size[:])
			raw := make([]byte, binary.BigEndian.Uint16(size[:]))
			_, _ = io.ReadFull(c, raw)
			out := answer(raw, false)
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			_ = c.Close()
		}
	}()
	return Resolver{Addr: tcp.Addr().String(), Timeout: 2 * time.Second}
}

func header(name string, typ dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: ttl}
}

func txt(name string, ttl uint32, parts ...string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: header(name, dnsmessage.TypeTXT, ttl), Body: &dnsmessage.TXTResource{TXT: parts}}
}

func cname(name, target string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: header(name, dnsmessage.TypeCNAME, ttl), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)}}
}

func soa(ttl, minimum uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: header("example.", dnsmessage.TypeSOA, ttl), Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("m.example."), MinTTL: minimum}}
}

func ede(code byte) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232},
		Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: []byte{0, code}}}}}
}

func TestTXT(t *testing.T) {
	const q = "k1.example."
	type reply struct {
		code       dnsmessage.RCode
		answers    []dnsmessage.Resource
		authority  []dnsmessage.Resource
		additional []dnsmessage.Resource
	}
	long := strings.Repeat("a", 255)
	for name, c := range map[string]struct {
		reply   reply
		tcpOnly bool
		want    Answer
	}{
		"found, strings joined": {reply: reply{answers: []dnsmessage.Resource{txt(q, 60, long, "b")}}, want: Answer{Result: Found, TXT: []string{long + "b"}, TTL: time.Minute}},
		"over TCP":              {tcpOnly: true, reply: reply{answers: []dnsmessage.Resource{txt(q, 60, "v")}}, want: Answer{Result: Found, TXT: []string{"v"}, TTL: time.Minute}},
		"two records":           {reply: reply{answers: []dnsmessage.Resource{txt(q, 60, "a"), txt(q, 60, "b")}}, want: Answer{Result: Found, TXT: []string{"a", "b"}, TTL: time.Minute}},
		"alias, longest TTL": {reply: reply{answers: []dnsmessage.Resource{cname("K1.example.", "K1.Zone.example.", 3600), txt("k1.zone.example.", 300, "v")}},
			want: Answer{Result: Found, TXT: []string{"v"}, Aliases: []string{"k1.zone.example"}, TTL: time.Hour}},
		"alias to nothing": {reply: reply{code: dnsmessage.RCodeNameError, answers: []dnsmessage.Resource{cname(q, "gone.example.", 60)}, authority: []dnsmessage.Resource{soa(5, 900)}},
			want: Answer{Result: Absent, Aliases: []string{"gone.example"}, TTL: 15 * time.Minute}},
		"two hops": {reply: reply{answers: []dnsmessage.Resource{cname(q, "a.example.", 1), cname("a.example.", "b.example.", 1), txt("b.example.", 1, "v")}},
			want: Answer{Result: Found, TXT: []string{"v"}, Aliases: []string{"a.example", "b.example"}, TTL: time.Second}},
		"absent":                   {reply: reply{code: dnsmessage.RCodeNameError}, want: Answer{Result: Absent}},
		"another name's record":    {reply: reply{answers: []dnsmessage.Resource{txt("other.example.", 60, "v")}}, want: Answer{Result: Absent}},
		"alias loop":               {reply: reply{answers: []dnsmessage.Resource{cname(q, "a.example.", 1), cname("a.example.", q, 1)}}},
		"two aliases of one name":  {reply: reply{answers: []dnsmessage.Resource{cname(q, "a.example.", 1), cname(q, "b.example.", 1)}}},
		"NXDOMAIN with the record": {reply: reply{code: dnsmessage.RCodeNameError, answers: []dnsmessage.Resource{txt(q, 60, "v")}}},
		"SERVFAIL":                 {reply: reply{code: dnsmessage.RCodeServerFailure}},
		"SERVFAIL, other reason":   {reply: reply{code: dnsmessage.RCodeServerFailure, additional: []dnsmessage.Resource{ede(22)}}},
		"bogus":                    {reply: reply{code: dnsmessage.RCodeServerFailure, additional: []dnsmessage.Resource{ede(6)}}, want: Answer{Result: Bogus}},
		"refused":                  {reply: reply{code: dnsmessage.RCodeRefused}},
	} {
		t.Run(name, func(t *testing.T) {
			r := serve(t, c.tcpOnly, func(m dnsmessage.Message) dnsmessage.Message {
				return dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RCode: c.reply.code}, Questions: m.Questions,
					Answers: c.reply.answers, Authorities: c.reply.authority, Additionals: c.reply.additional}
			})
			got := r.TXT(context.Background(), strings.TrimSuffix(q, "."))
			if c.want.Result == Temporary {
				if got.Result != Temporary {
					t.Errorf("got %+v, want a temporary failure", got)
				}
			} else if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
	t.Run("an answer to another question", func(t *testing.T) {
		for _, change := range []func(*dnsmessage.Message){
			func(m *dnsmessage.Message) { m.ID++ },
			func(m *dnsmessage.Message) { m.Response = false },
			func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("other.example.") },
			func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeA },
		} {
			r := serve(t, false, func(m dnsmessage.Message) dnsmessage.Message {
				out := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions, Answers: []dnsmessage.Resource{txt(q, 60, "v")}}
				change(&out)
				return out
			})
			if got := r.TXT(context.Background(), q); got.Result != Temporary {
				t.Errorf("accepted %+v", got)
			}
		}
	})
	t.Run("no resolver or a bad name", func(t *testing.T) {
		if got := (Resolver{}).TXT(context.Background(), q); got.Result != Temporary {
			t.Error(got)
		}
		if got := (Resolver{Addr: "127.0.0.1:1"}).TXT(context.Background(), strings.Repeat("a", 300)); got.Result != Temporary {
			t.Error(got)
		}
	})
}
