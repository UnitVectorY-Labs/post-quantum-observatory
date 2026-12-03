package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"path"
	"strings"
)

//go:embed static
var staticFS embed.FS

//go:embed templates/*.html
var templatesFS embed.FS

type assetManifest struct {
	hashes map[string]string
}

func newAssetManifest() *assetManifest {
	m := &assetManifest{hashes: make(map[string]string)}
	_ = fs.WalkDir(staticFS, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := staticFS.ReadFile(p)
		if err != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		urlPath := "/" + p
		m.hashes[urlPath] = hex.EncodeToString(sum[:])[:12]
		return nil
	})
	return m
}

func (m *assetManifest) URL(p string) string {
	clean := "/" + strings.TrimPrefix(path.Clean(p), "/")
	if h, ok := m.hashes[clean]; ok {
		return clean + "?v=" + h
	}
	return clean
}
