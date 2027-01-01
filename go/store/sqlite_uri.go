package store

import (
	"net/url"
	"path/filepath"
)

// sqliteFileURI is path as an SQLite URI. Joining "file:" to the path is not
// enough: '?' and '#' end the path of a URI, and '%' starts an escape.
func sqliteFileURI(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return (&url.URL{Scheme: "file", Path: absolute}).String(), nil
}
