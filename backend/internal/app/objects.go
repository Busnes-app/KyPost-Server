package app

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// probeObjectStorage refuses a multi start whose bucket refuses the credentials or is not
// versioned (MH11, vol.Object.Probe), before any store opens.
func probeObjectStorage(cells []string) error {
	o, err := openObjects(cells)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return o.Probe(ctx)
}

var errBodyOrg = errors.New("a mailbox's bodies open only under its own org's key")

// useObjectBodies places every mailbox this multi process opens in object storage (MH11):
// under its org's cell, which must be served, and sealed with its org's doc_keys data key,
// created only under the owner guard (vol.OrgKey). Each store gets an Object of its one cell
// whose key opens only its own org. It returns the deployment's Object (every served cell, no
// key: the purge's lists and deletes) and its release. The hook is per process: the first
// caller installs it and the last release removes it, so a daemon's short-lived receiving
// runtime never uninstalls the api's. The hook opens its own tenancy.db handle, closed with
// the last release, so no caller's handle outlives its owner inside it.
func useObjectBodies(client *s3.Client, staffOrg string, cells []string, stateDir string) (*vol.Object, func(), error) {
	placing.Lock()
	defer placing.Unlock()
	if placing.n > 0 {
		placing.n++
		return placing.all, releaseObjectBodies, nil
	}
	app, err := config.ObjectPrefix()
	if err != nil {
		return nil, nil, err
	}
	threshold, err := config.ObjectThreshold()
	if err != nil {
		return nil, nil, err
	}
	all, err := vol.NewObject(client, app, cells, nil)
	if err != nil {
		return nil, nil, err
	}
	days, err := config.ObjectVersionDays()
	if err != nil {
		return nil, nil, err
	}
	db, err := tenancy.Open(stateDir, false)
	if err != nil {
		return nil, nil, err
	}
	noteObjectThreshold(threshold)
	slog.Info("erasure dates count with the days the bucket keeps a hidden file",
		"actor", "startup", "task_id", "object-storage", "action", "object_version_days", "target", "KYPOST_S3_VERSION_DAYS", "result", "in-force", "limit", strconv.Itoa(days),
		"remedy", "if the bucket's rule for noncurrent versions has another number, set KYPOST_S3_VERSION_DAYS to it")
	mailbox.SetObjectThreshold(threshold)
	mailbox.SetObjectBodies(placeBodies(client, app, db, staffOrg, cells, stateDir))
	// The edge's keyless copies open under the same org data key, in memory, at import.
	placing.unopen = ingress.InstallOrgOpener(func(ctx context.Context, owner mailbox.Owner, aad, raw []byte) ([]byte, error) {
		org, err := tenancy.SubjectOrg(ctx, db, owner.Issuer, owner.Subject)
		if err != nil {
			return nil, err
		}
		return openOrg(ctx, stateDir, owner.Issuer, owner.Subject, org, aad, raw)
	})
	placing.n, placing.all, placing.db = 1, all, db
	return all, releaseObjectBodies, nil
}

// placeBodies is the mailbox placement useObjectBodies installs.
func placeBodies(client *s3.Client, app string, db *sql.DB, staffOrg string, cells []string, stateDir string) func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
	return func(owner mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		org, err := tenancy.SubjectOrg(ctx, db, owner.Issuer, owner.Subject)
		if err != nil {
			return nil, mailbox.BodyScope{}, err
		}
		cell, err := tenancy.OrgCell(ctx, db, org, staffOrg, cells)
		if err != nil {
			return nil, mailbox.BodyScope{}, err
		}
		o, err := vol.NewObject(client, app, []string{cell}, func(ctx context.Context, keyOrg string) ([]byte, error) {
			if keyOrg != org {
				return nil, errBodyOrg
			}
			return vol.OrgKey(ctx, stateDir, owner.Issuer, owner.Subject, org)
		})
		return o, mailbox.BodyScope{Cell: cell, Org: org}, err
	}
}

// noteObjectThreshold logs, once per installed hook, a threshold below the object billing
// floor: each smaller body bills as the floor and costs a request against the bucket's cap.
// It is information, not a warning: a hosted install chooses it to keep mail off the
// database disk and out of its WAL and backups.
func noteObjectThreshold(threshold int) {
	if threshold < config.ObjectBillingFloor {
		// Declared vocabulary only (logging/logger.go): limit is the threshold, minimum the
		// billing floor and hard_cap the bucket's requests per second.
		slog.Info("KYPOST_BODY_OBJECT_THRESHOLD is below the 64 KiB object storage billing floor; the bucket allows 750 requests per second",
			"actor", "startup", "task_id", "object-storage", "action", "object_threshold", "target", "KYPOST_BODY_OBJECT_THRESHOLD", "result", "below-billing-floor", "limit", strconv.Itoa(threshold),
			"minimum", strconv.Itoa(config.ObjectBillingFloor), "hard_cap", strconv.Itoa(config.ObjectRequestCap),
			"remedy", "each body under 64 KiB bills as 64 KiB, and every body stored or read is one request against the bucket's 750 requests per second; body-size-histogram shows what a higher threshold would change")
	}
}

var placing struct {
	sync.Mutex
	n      int
	all    *vol.Object
	db     *sql.DB
	unopen func()
}

func releaseObjectBodies() {
	placing.Lock()
	defer placing.Unlock()
	if placing.n--; placing.n == 0 {
		mailbox.SetObjectBodies(nil)
		mailbox.SetObjectThreshold(0)
		placing.unopen()
		_ = placing.db.Close()
		placing.all, placing.db = nil, nil
	}
}
