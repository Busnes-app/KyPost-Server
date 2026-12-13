package api

import (
	"encoding/json"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"os"
)

// Seed historical credentials to exercise cleanup during recovery and revocation.
type davPasswordFile struct {
	Hash      string `json:"hash"`
	CreatedAt string `json:"createdAt"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

func (s *Server) readDAVPassword(userID string) (davPasswordFile, bool, error) {
	return readDAVDocument(vol.OpenDocument(s.userCardDAVAuthPath(userID)))
}

func readDAVDocument(doc *vol.Document) (davPasswordFile, bool, error) {
	b, err := doc.Read()
	if err != nil {
		if os.IsNotExist(err) {
			return davPasswordFile{}, false, nil
		}
		return davPasswordFile{}, false, err
	}
	var f davPasswordFile
	if err := json.Unmarshal(b, &f); err != nil {
		return davPasswordFile{}, false, err
	}
	return f, true, nil
}

func (s *Server) writeDAVPassword(userID string, f davPasswordFile) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	doc := vol.OpenDocument(s.userCardDAVAuthPath(userID))
	return doc.Update(func() error {
		if _, err := doc.Read(); err != nil && !os.IsNotExist(err) {
			return err
		}
		return doc.Write(b)
	})
}
