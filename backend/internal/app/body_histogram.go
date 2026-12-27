package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/jackc/pgx/v5/pgconn"
)

// body-size-histogram measures the stored body sizes of today's hosted layout and models each
// candidate object threshold against them: aggregates only, never an org, mailbox or message
// identifier (a database error is replaced by measureFailed, as its text can name a schema).
// It validates its flags before connecting, then runs the database startup check
// (dbbackend.Check, which creates citext and the catalog if absent) and measures in read-only
// transactions. The launch threshold is the owner's decision; this only informs it.

const histogramUsage = "usage: kypost-server body-size-histogram -corpus synthetic|real -mail-rate MESSAGES_PER_SECOND -read-rate READS_PER_SECOND [-max-schemas N] [-statement-timeout D (at least 1ms)]; rates are above 0 (reads may be 0) and at most 100000 per second. It runs the database startup check (dbbackend.Check, which creates citext and the catalog if absent), then measures in read-only transactions; run it as the runtime role from the servers' image version"

// maxHistogramRate bounds both modeled rates (per second), far above any cell and the 750
// req/s cap, so the model's products stay finite.
const maxHistogramRate = 100_000

// histogramListed runs between listing the catalog and reading the schemas (tests: the
// catalog changing under the measurement). nil outside tests.
var histogramListed func()

// histogramBounds are the candidate thresholds and the histogram's bucket edges: bucket 0 is
// under 8 KiB, bucket i holds [histogramBounds[i-1], histogramBounds[i]), the last 256 KiB up.
var histogramBounds = [...]int64{8 << 10, 16 << 10, 32 << 10, 64 << 10, 128 << 10, 256 << 10}

// histogramChunk is how many mailbox schemas one read-only transaction reads, so its relation
// locks stay well under max_locks_per_transaction (dbbackend.ReadOnlySchemas).
const histogramChunk = 32

const defaultHistogramTimeout = 30 * time.Second

// diskSizes are the database volumes the fill estimate is for, in bytes (decimal GB).
var diskSizes = [...]struct {
	name  string
	bytes float64
}{{"75GB", 75e9}, {"160GB", 160e9}}

type sizeBucket struct {
	FromBytes int64 `json:"from_bytes"`
	Messages  int64 `json:"messages"`
	Bytes     int64 `json:"bytes"`
}

type bodyHistogram [len(histogramBounds) + 1]sizeBucket

type thresholdModel struct {
	ThresholdBytes     int64               `json:"threshold_bytes"`
	ObjectMessageShare float64             `json:"object_message_share"`
	ObjectByteShare    float64             `json:"object_byte_share"`
	ObjectBytes        int64               `json:"object_bytes"`
	BillableBytes      int64               `json:"billable_bytes"`
	DatabaseBytes      int64               `json:"database_bytes"`
	PutsPerSecond      float64             `json:"puts_per_second"`
	GetsPerSecond      float64             `json:"gets_per_second"`
	RequestCapShare    float64             `json:"request_cap_share"`
	DaysUntilFull      map[string]*float64 `json:"days_until_full"`
}

type histogramReport struct {
	Corpus            string           `json:"corpus"`
	Schemas           int              `json:"schemas"`
	Messages          int64            `json:"messages"`
	Bytes             int64            `json:"bytes"`
	MailRate          float64          `json:"mail_rate_per_second"`
	ReadRate          float64          `json:"read_rate_per_second"`
	DefaultThreshold  int64            `json:"default_threshold_bytes"`
	BillingFloorBytes int64            `json:"billing_floor_bytes"`
	RequestCapPerSec  int              `json:"request_cap_per_second"`
	Histogram         bodyHistogram    `json:"histogram"`
	Candidates        []thresholdModel `json:"candidates"`
	Note              string           `json:"note"`
}

func runBodySizeHistogram(args []string, out io.Writer) (result error) {
	fs := flag.NewFlagSet("body-size-histogram", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	corpus := fs.String("corpus", "", "synthetic or real: what the stored mail is")
	mailRate := fs.Float64("mail-rate", 0, "messages stored per second to model")
	readRate := fs.Float64("read-rate", 0, "message bodies read per second to model")
	maxSchemas := fs.Int("max-schemas", 5000, "refuse a catalog holding more mailbox schemas")
	timeout := fs.Duration("statement-timeout", defaultHistogramTimeout, "bound on each chunk's query")
	// NaN fails every comparison and infinity the upper bound, so both are refused here.
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*corpus != "synthetic" && *corpus != "real") ||
		!(*mailRate > 0 && *mailRate <= maxHistogramRate) || !(*readRate >= 0 && *readRate <= maxHistogramRate) ||
		*maxSchemas < 1 || *timeout < time.Millisecond {
		return errors.New(histogramUsage)
	}
	if !dbbackend.Postgres() {
		return errors.New("body-size-histogram reads the hosted PostgreSQL layout: set KYPOST_DATABASE_URL or KYPOST_DATABASE_URL_FILE")
	}
	ctx := context.Background()
	if err := dbbackend.Check(ctx); err != nil {
		return err
	}
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return err
	} else if shared {
		return errors.New("body-size-histogram reads today's layout, one schema per mailbox; this database is on shared_v2")
	}
	ctx, ended, err := guardCommand(ctx)
	if err != nil {
		return err
	}
	defer func() { result = ended(result) }()
	h, schemas, err := measureBodySizes(ctx, *maxSchemas, *timeout)
	if err != nil {
		return err
	}
	r := histogramReport{
		Corpus: *corpus, Schemas: schemas, MailRate: *mailRate, ReadRate: *readRate,
		BillingFloorBytes: config.ObjectBillingFloor, RequestCapPerSec: config.ObjectRequestCap,
		DefaultThreshold: config.DefaultObjectThreshold, Histogram: h, Candidates: modelThresholds(h, *mailRate, *readRate),
		Note: "stored (sealed) body sizes only; database bytes exclude row overhead, indexes and WAL; days until full start from an empty disk at the mail rate; requests model one PUT per stored and one GET per read body over the threshold",
	}
	for _, b := range h {
		r.Messages += b.Messages
		r.Bytes += b.Bytes
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// measureBodySizes sums the stored body sizes of every published mailbox schema into the
// histogram: inline sealed bodies (raw, not expunged and not moved out) and object bodies
// (bodies.size). It reads histogramChunk schemas per read-only transaction, one after
// another, each bounded by timeout, and refuses a catalog over maxSchemas.
func measureBodySizes(ctx context.Context, maxSchemas int, timeout time.Duration) (bodyHistogram, int, error) {
	var h bodyHistogram
	for i := range h {
		if i > 0 {
			h[i].FromBytes = histogramBounds[i-1]
		}
	}
	stores, err := dbbackend.Stores(ctx)
	if err != nil {
		return h, 0, measureFailed("listing the catalog", err)
	}
	var paths []string
	for _, s := range stores {
		if s.Kind == mailbox.Kind {
			paths = append(paths, s.LivePath())
		}
	}
	if len(paths) > maxSchemas {
		return h, 0, fmt.Errorf("the catalog holds %d mailbox schemas, over -max-schemas %d; raise it to measure them all", len(paths), maxSchemas)
	}
	if histogramListed != nil {
		histogramListed()
	}
	bounds := make([]string, len(histogramBounds))
	for i, b := range histogramBounds {
		bounds[i] = strconv.FormatInt(b, 10)
	}
	bucketExpr := "width_bucket(s, ARRAY[" + strings.Join(bounds, ",") + "]::bigint[])"
	read := 0
	for len(paths) > 0 {
		chunk := paths[:min(len(paths), histogramChunk)]
		paths = paths[len(chunk):]
		before := read
		err := dbbackend.ReadOnlySchemas(ctx, chunk, mailbox.Kind, func(tx *sql.Tx, schemas map[string]string) error {
			if _, err := tx.ExecContext(ctx, "SELECT set_config('statement_timeout', ?, true)", strconv.FormatInt(timeout.Milliseconds(), 10)); err != nil {
				return err
			}
			names := make([]string, 0, len(schemas))
			for _, s := range schemas {
				names = append(names, s)
			}
			// A schema not opened since object bodies were added has no bodies table.
			withBodies := map[string]bool{}
			rows, err := tx.QueryContext(ctx, "SELECT n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relname='bodies' AND n.nspname=ANY(?)", names)
			if err != nil {
				return err
			}
			for rows.Next() {
				var n string
				if err := rows.Scan(&n); err != nil {
					rows.Close()
					return err
				}
				withBodies[n] = true
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			parts := make([]string, 0, 2*len(names))
			for _, n := range names {
				q := dbbackend.QuoteIdent(n)
				parts = append(parts, "SELECT octet_length(raw)::bigint AS s FROM "+q+".messages WHERE octet_length(raw) > 0")
				if withBodies[n] {
					parts = append(parts, "SELECT size FROM "+q+".bodies")
				}
			}
			rows, err = tx.QueryContext(ctx, "SELECT "+bucketExpr+", count(*), sum(s)::bigint FROM ("+strings.Join(parts, " UNION ALL ")+") t GROUP BY 1")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var b int
				var n, bytes int64
				if err := rows.Scan(&b, &n, &bytes); err != nil {
					return err
				}
				h[b].Messages += n
				h[b].Bytes += bytes
			}
			read += len(names)
			return rows.Err()
		})
		if err != nil {
			return h, read, measureFailed("reading a mailbox", err)
		}
		// A schema moved, purged or being prepared since the listing is not read; a report
		// without it would look complete. Counts only: a path names its user.
		if missed := len(chunk) - (read - before); missed > 0 {
			return h, read, fmt.Errorf("%d of the %d mailbox schemas listed changed before they were read (moved, deleted or being prepared), so the measurement is incomplete; run it again", missed, len(chunk))
		}
	}
	return h, read, nil
}

// measureFailed stands in for a database error, whose text can name a mailbox's schema or
// table: a fixed message, the SQLSTATE when there is one, and the remedy.
func measureFailed(stage string, err error) error {
	msg := "body-size-histogram: the measurement failed while " + stage
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		msg += " (SQLSTATE " + pg.Code + ")"
		if pg.Code == "57014" { // query_canceled: the statement timeout
			msg += "; raise -statement-timeout or"
		}
	}
	return errors.New(msg + "; run it again")
}

// modelThresholds prices each candidate threshold against the histogram: bodies at or over
// it go to object storage (each billing at least the floor, one PUT per stored and one GET
// per read), the rest stay in the database, which fills at mailRate.
func modelThresholds(h bodyHistogram, mailRate, readRate float64) []thresholdModel {
	var total sizeBucket
	for _, b := range h {
		total.Messages += b.Messages
		total.Bytes += b.Bytes
	}
	out := make([]thresholdModel, 0, len(histogramBounds))
	for i, t := range histogramBounds {
		m := thresholdModel{ThresholdBytes: t, DaysUntilFull: map[string]*float64{}}
		var objects int64
		for j, b := range h {
			if j <= i {
				m.DatabaseBytes += b.Bytes
				continue
			}
			objects += b.Messages
			m.ObjectBytes += b.Bytes
			if b.FromBytes >= config.ObjectBillingFloor {
				m.BillableBytes += b.Bytes
			} else { // every body of this bucket is under the floor
				m.BillableBytes += b.Messages * config.ObjectBillingFloor
			}
		}
		if total.Messages > 0 {
			m.ObjectMessageShare = float64(objects) / float64(total.Messages)
			perDay := mailRate * 86400 * float64(m.DatabaseBytes) / float64(total.Messages)
			for _, d := range diskSizes {
				if perDay > 0 {
					days := d.bytes / perDay
					m.DaysUntilFull[d.name] = &days
				} else {
					m.DaysUntilFull[d.name] = nil
				}
			}
		}
		if total.Bytes > 0 {
			m.ObjectByteShare = float64(m.ObjectBytes) / float64(total.Bytes)
		}
		m.PutsPerSecond = mailRate * m.ObjectMessageShare
		m.GetsPerSecond = readRate * m.ObjectMessageShare
		m.RequestCapShare = (m.PutsPerSecond + m.GetsPerSecond) / config.ObjectRequestCap
		out = append(out, m)
	}
	return out
}
