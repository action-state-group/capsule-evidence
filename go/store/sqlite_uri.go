package store

import "strings"

// sqliteFileURI is path as an SQLite URI. Joining "file:" to the path is not
// enough: '?' and '#' end the path of a URI, and '%' starts an escape. Nothing
// else about the path changes, so SQLite resolves it as the caller wrote it.
func sqliteFileURI(path string) string {
	return "file:" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}
