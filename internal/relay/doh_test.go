package relay

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func answer(t *testing.T, q dnsmessage.Message, ips ...[4]byte) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
	for _, ip := range ips {
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
			Body:   &dnsmessage.AResource{A: ip},
		})
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dohServer(t *testing.T, ips ...[4]byte) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/profile-id" || r.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("request %s %v", r.URL, r.Header)
		}
		wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			t.Fatal(err)
		}
		var q dnsmessage.Message
		if err := q.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		if q.Questions[0].Name.String() != DiscoverName || q.Questions[0].Type != dnsmessage.TypeA {
			t.Errorf("question %+v", q.Questions[0])
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answer(t, q, ips...))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDiscover(t *testing.T) {
	srv := dohServer(t, [4]byte{203, 0, 113, 11}, [4]byte{10, 0, 0, 1}, [4]byte{203, 0, 113, 12}, [4]byte{203, 0, 113, 11})
	got, err := Discover(context.Background(), srv.Client(), srv.URL+"/profile-id")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "203.0.113.11" || got[1] != "203.0.113.12" {
		t.Fatalf("got %v (private and duplicate addresses dropped)", got)
	}
}

func TestDiscoverEmptyIsError(t *testing.T) {
	srv := dohServer(t)
	if _, err := Discover(context.Background(), srv.Client(), srv.URL+"/profile-id"); err == nil {
		t.Fatal("a resolver that does not rewrite must be an error, not an empty relay list")
	}
}
