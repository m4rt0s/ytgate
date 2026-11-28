// Package geo reports the country of the current exit, both as Cloudflare's
// GeoIP sees it and as YouTube itself assigns it. All traffic goes through the given dialer.
package geo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Exit describes the current exit. "" means unknown.
type Exit struct {
	IP             string
	GeoCountry     string
	YouTubeCountry string
	CheckedAt      time.Time
}

const (
	traceURL    = "https://www.cloudflare.com/cdn-cgi/trace"
	youtubeURL  = "https://www.youtube.com/?hl=en"
	timeout     = 15 * time.Second
	maxBodySize = 8 << 20
)

var (
	reInnertubeGL = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"`)
	reGL          = regexp.MustCompile(`"gl":"([A-Z]{2})"`)
)

// ParseYouTubeGL extracts the country YouTube assigned from its home page.
func ParseYouTubeGL(html []byte) string {
	if m := reInnertubeGL.FindSubmatch(html); m != nil {
		return string(m[1])
	}
	if m := reGL.FindSubmatch(html); m != nil {
		return string(m[1])
	}
	return ""
}

// ParseTrace extracts the IP and country from Cloudflare's /cdn-cgi/trace
// body (key=value lines, e.g. "ip=1.2.3.4" and "loc=AL").
func ParseTrace(body []byte) (ip, country string) {
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = v
		case "loc":
			if len(v) == 2 && v != "XX" && v != "T1" {
				country = strings.ToUpper(v)
			}
		}
	}
	return ip, country
}

type checker struct {
	traceURL, youtubeURL string
	roots                *x509.CertPool // nil = system roots
	serverName           string         // "" = derive from URL
}

// Check queries Cloudflare and YouTube in parallel through dial.
func Check(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error)) Exit {
	c := &checker{traceURL: traceURL, youtubeURL: youtubeURL}
	return c.check(ctx, dial)
}

func (c *checker) client(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         dial,
			TLSClientConfig:     &tls.Config{RootCAs: c.roots, ServerName: c.serverName},
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
		},
	}
}

func (c *checker) check(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error)) Exit {
	cl := c.client(dial)
	var out Exit
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		body, err := get(ctx, cl, c.traceURL, "")
		if err != nil {
			return
		}
		out.IP, out.GeoCountry = ParseTrace(body)
	}()
	go func() {
		defer wg.Done()
		body, err := get(ctx, cl, c.youtubeURL, "SOCS=CAI")
		if err != nil {
			return
		}
		out.YouTubeCountry = ParseYouTubeGL(body)
	}()
	wg.Wait()
	out.CheckedAt = time.Now()
	return out
}

func get(ctx context.Context, cl *http.Client, url, cookie string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
}
