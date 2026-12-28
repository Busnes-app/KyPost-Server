package vol

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"strings"
)

// PlatformSet is a few platform documents of one directory that are judged together. From
// the table they are one statement, so one round trip and one point in time; from files each
// call reads its own file, as OpenDocument does.
type PlatformSet struct {
	dir   string
	table bool
	body  map[string][]byte
}

// ReadPlatformSet reads names in dir. A document that belongs to a user is refused.
func ReadPlatformSet(ctx context.Context, dir string, names ...string) (*PlatformSet, error) {
	set := &PlatformSet{dir: dir, body: make(map[string][]byte, len(names))}
	var table *Table
	byPath := make(map[string]string, len(names))
	args := make([]any, 1, len(names)+1)
	for _, name := range names {
		d := OpenDocument(filepath.Join(dir, name))
		t, ok := d.volume.(*Table)
		if !ok {
			return set, nil
		}
		if err := CheckPath(d.path); err != nil {
			return nil, err
		}
		if own, err := owner(d.path); err != nil || own != "" {
			return nil, errOwner
		}
		table, byPath[d.path] = t, name
		args = append(args, d.path)
	}
	if table == nil {
		return set, nil
	}
	set.table, args[0] = true, table.root
	rows, err := table.db.QueryContext(ctx, `SELECT path, body, owner FROM documents WHERE root = ? AND path IN (?`+strings.Repeat(`, ?`, len(names)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		var body []byte
		var own sql.NullString
		if err := rows.Scan(&path, &body, &own); err != nil {
			return nil, err
		}
		if own.Valid {
			return nil, errOwner
		}
		set.body[byPath[path]] = body
	}
	return set, rows.Err()
}

// Read is Document.Read of one of the set's names.
func (s *PlatformSet) Read(name string) ([]byte, error) {
	if !s.table {
		return OpenDocument(filepath.Join(s.dir, name)).Read()
	}
	body, ok := s.body[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return body, nil
}

// Exists is Exists of one of the set's names.
func (s *PlatformSet) Exists(name string) (bool, error) {
	if !s.table {
		return Exists(filepath.Join(s.dir, name))
	}
	_, ok := s.body[name]
	return ok, nil
}
