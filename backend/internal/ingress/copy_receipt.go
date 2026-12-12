package ingress

import (
	"context"
	"database/sql"

	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
)

// A local pending delivery stores its shared MIME once and each header
// separately until import seals it. Hosted copies already contain the stamp
// in their ciphertext and persist only the copy ID here.
const copyReceiptSchema = `
CREATE TABLE IF NOT EXISTS copy_receipts (
    gateway TEXT NOT NULL, id TEXT NOT NULL, mailbox TEXT NOT NULL,
    copy_id TEXT NOT NULL, header TEXT NOT NULL,
    PRIMARY KEY(gateway,id,mailbox),
    FOREIGN KEY(gateway,id) REFERENCES deliveries(gateway,id) ON DELETE CASCADE
 );
CREATE TABLE IF NOT EXISTS copy_junk (
 gateway TEXT NOT NULL,id TEXT NOT NULL,mailbox TEXT NOT NULL,
 PRIMARY KEY(gateway,id,mailbox),
 FOREIGN KEY(gateway,id,mailbox) REFERENCES copy_receipts(gateway,id,mailbox) ON DELETE CASCADE);`

func saveCopyReceipts(ctx context.Context, tx *sql.Tx, gateway, id string, headers map[string]string, bound map[string]bool, sealed bool, junk map[string]bool) error {
	if headers == nil {
		return nil
	}
	if len(headers) != len(bound) {
		return ErrConflict
	}
	for m, header := range headers {
		if !bound[m] || len(header) == 0 || len(header) > receipt.MaxHeader {
			return ErrConflict
		}
		if sealed {
			header = ""
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO copy_receipts VALUES(?,?,?,?,?)", gateway, id, m, receipt.CopyID(gateway, id, m), header); err != nil {
			return err
		}
		if junk[m] && !sealed {
			if _, err := tx.ExecContext(ctx, "INSERT INTO copy_junk VALUES(?,?,?)", gateway, id, m); err != nil {
				return err
			}
		}
	}
	return nil
}

type copyReceipt struct {
	id, header string
	junk       bool
}

func readCopyReceipts(ctx context.Context, tx *sql.Tx, gateway, id string) (map[string]copyReceipt, error) {
	rows, err := tx.QueryContext(ctx, "SELECT r.mailbox,r.copy_id,r.header,j.mailbox IS NOT NULL FROM copy_receipts r LEFT JOIN copy_junk j USING(gateway,id,mailbox) WHERE r.gateway=? AND r.id=?", gateway, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stamps := map[string]copyReceipt{}
	for rows.Next() {
		var m string
		var stamp copyReceipt
		if err := rows.Scan(&m, &stamp.id, &stamp.header, &stamp.junk); err != nil {
			return nil, err
		}
		stamps[m] = stamp
	}
	return stamps, rows.Err()
}

func (d Delivery) JunkAtArrival(mailbox string) bool { return d.stamps[mailbox].junk }
