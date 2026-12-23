package sso_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// In the shared layout the runtime role reads one release floor as the whole read does.
func TestReleaseFloorShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	const iss = "https://identity.example.test"
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO kypost_native_authority.meta (key, value) VALUES ('format', '3'), ('initialized', '1'), ('change', '0')
 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, nil},
		{`INSERT INTO kypost_native_authority.release_floors (key, value) VALUES ($1, $2)`, []any{[]byte(sso.DirectoryKeyForTest(iss, "floored")), `{"revision":5,"active":false}`}},
	} {
		if _, err := e.Super.Exec(ctx, stmt.q, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	pool, err := pgxpool.New(ctx, e.RoleURL("kypost"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := sql.OpenDB(pgdialect.NewConnector(pool, true, "kypost_native_authority"))
	defer db.Close()
	for subject, want := range map[string]bool{"floored": true, "absent": false} {
		point, whole, pointOK, wholeOK, err := sso.ReleaseFloorsForTest(ctx, db, iss, subject)
		if err != nil || pointOK != want || pointOK != wholeOK || point != whole || want && point.Revision != 5 {
			t.Errorf("%s: point read %+v %v, whole read %+v %v, %v", subject, point, pointOK, whole, wholeOK, err)
		}
	}
	// This build's stores do not serve the layout: the check refuses, never "no floor".
	life := sso.NewLifecycleStore(os.Getenv("CONFIG_DIR"))
	if err := life.CheckNativeReleaseFloor(iss, "floored", sso.DirectoryState{Revision: 5, Active: true}); err == nil || errors.Is(err, sso.ErrNativeReleaseFloor) {
		t.Fatal("the store served the shared layout:", err)
	}
}
