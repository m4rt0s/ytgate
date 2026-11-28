// Package store persists JSON documents as 0600 files in a directory.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type Store struct{ Dir string }

// Load reads name into v. A missing file is not an error and leaves v untouched.
func (s Store) Load(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(s.Dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Save writes v atomically (name.tmp with mode 0600, then rename).
func (s Store) Save(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(s.Dir, name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
