package store

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestStoreRoundTripAndPerms(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	in := map[string]int{"k": 1}
	if err := s.Save("x", in); err != nil {
		t.Fatal(err)
	}
	var out map[string]int
	if err := s.Load("x", &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("got %v", out)
	}
	fi, err := os.Stat(filepath.Join(s.Dir, "x"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "x.tmp")); !os.IsNotExist(err) {
		t.Fatalf("tmp left behind: %v", err)
	}
}

func TestStoreLoadMissing(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	v := map[string]int{"keep": 7}
	if err := s.Load("nope", &v); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v, map[string]int{"keep": 7}) {
		t.Fatalf("v modified: %v", v)
	}
}
