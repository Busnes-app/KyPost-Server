package sharedv2test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
)

// PurgeAuthority signs erasure orders in the tests, as KyIdentity does for a server.
type PurgeAuthority struct {
	Ed25519 ed25519.PrivateKey
	SLHDSA  slhdsa.PrivateKey
	public  []byte
}

// NewPurgeAuthority makes a new pair of keys.
func NewPurgeAuthority() *PurgeAuthority {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, slh, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_192s)
	if err != nil {
		panic(err)
	}
	public, err := pub.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return &PurgeAuthority{Ed25519: ed, SLHDSA: slh, public: public}
}

// Authority is the one that every test database pins, as key 1 for the cell "testcell".
var Authority = sync.OnceValue(NewPurgeAuthority)

// Key is the authority's public half under this key ID.
func (a *PurgeAuthority) Key(id int16) sharedv2.PurgeKey {
	return sharedv2.PurgeKey{ID: id, Cell: "testcell", Ed25519: a.Ed25519.Public().(ed25519.PublicKey), SLHDSA: a.public}
}

// PurgeKeys is what a test database is provisioned with.
func PurgeKeys() []sharedv2.PurgeKey { return []sharedv2.PurgeKey{Authority().Key(1)} }

// Sign returns both signatures of an order's bytes. The second takes over a second.
func (a *PurgeAuthority) Sign(order []byte) (ed, slh []byte) {
	slh, err := slhdsa.SignDeterministic(&a.SLHDSA, slhdsa.NewMessage(order), nil)
	if err != nil {
		panic(err)
	}
	return ed25519.Sign(a.Ed25519, order), slh
}

// PurgeOrder holds the fields of an erasure order (sys_authorize_purge).
type PurgeOrder struct {
	Kind       string `json:"kind"`
	OrgID      string `json:"org_id"`
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	Database   string `json:"database"`
	Cell       string `json:"cell"`
	ListSHA256 string `json:"list_sha256"`
	ListCount  int    `json:"list_count"`
	Nonce      string `json:"nonce"`
	IssuedAt   int64  `json:"issued_at"`
}

// NewPurgeOrder is the correct order to erase the org, or the member issuer and subject name,
// from the database that conn (a superuser) is connected to.
func NewPurgeOrder(t testing.TB, conn *pgx.Conn, org, issuer, subject string) PurgeOrder {
	t.Helper()
	o := PurgeOrder{Kind: "member", OrgID: org, Issuer: issuer, Subject: subject, Cell: "testcell", Nonce: rand.Text(), IssuedAt: time.Now().Unix()}
	if subject == "" {
		o.Kind = "org"
	}
	var list []byte
	if err := conn.QueryRow(context.Background(), `SELECT id, kypost_tenancy.sys_purge_list($1, $2, $3) FROM kypost_rls.database_id`, org, issuer, subject).Scan(&o.Database, &list); err != nil {
		t.Fatal(err)
	}
	return o.Covering(string(list))
}

// Covering is the order for another list.
func (o PurgeOrder) Covering(list string) PurgeOrder {
	sum := sha256.Sum256([]byte(list))
	o.ListSHA256, o.ListCount = hex.EncodeToString(sum[:]), strings.Count(list, "\n")
	return o
}

// Bytes is what the authority signs.
func (o PurgeOrder) Bytes() []byte {
	b, _ := json.Marshal(o)
	return append([]byte("kypost-purge-order/2\n"), b...)
}
