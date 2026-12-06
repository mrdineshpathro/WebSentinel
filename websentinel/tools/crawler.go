// crawler.go — OPTIONAL concurrent same-host link crawler (Go, stdlib only).
//
// Build:  go build -o crawler crawler.go
// Usage:  ./crawler -url https://example.com -depth 2 -workers 8
// Output: JSON array of discovered URLs on stdout.
//
// WebSentinel's Python scanner does not depend on this tool; it is a
// standalone helper for authorised inventories. Errors go to stderr.
// Stdlib only: hrefs are extracted with a regexp, no external modules.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type job struct {
	url   string
	depth int
}

var (
	seen    = map[string]bool{}
	mu      sync.Mutex
	results []string
	wg      sync.WaitGroup
	jobs    chan job
	client  = &http.Client{Timeout: 10 * time.Second}
	host    string
	maxD    int
)

var hrefRe = regexp.MustCompile(`(?i)<a\s[^>]*href\s*=\s*["']([^"']+)["']`)

func visit(j job) {
	defer wg.Done()
	resp, err := client.Get(j.url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skip", j.url, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 ||
		!strings.Contains(resp.Header.Get("Content-Type"), "html") {
		io.Copy(io.Discard, resp.Body)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return
	}
	for _, m := range hrefRe.FindAllSubmatch(body, -1) {
		enqueue(string(m[1]), j.url, j.depth)
	}
}

func enqueue(href, base string, depth int) {
	if depth >= maxD {
		return
	}
	parsed, err := url.Parse(href)
	if err != nil {
		return
	}
	baseURL, _ := url.Parse(base)
	resolved := baseURL.ResolveReference(parsed)
	if resolved.Host != host || (resolved.Scheme != "http" && resolved.Scheme != "https") {
		return
	}
	resolved.Fragment = ""
	key := resolved.String()
	mu.Lock()
	if seen[key] {
		mu.Unlock()
		return
	}
	seen[key] = true
	results = append(results, key)
	mu.Unlock()
	wg.Add(1)
	go func() { jobs <- job{key, depth + 1} }()
}

func main() {
	start := flag.String("url", "", "start URL (authorised targets only)")
	depth := flag.Int("depth", 2, "max crawl depth")
	workers := flag.Int("workers", 8, "concurrent workers")
	flag.Parse()
	if *start == "" {
		fmt.Fprintln(os.Stderr, "usage: crawler -url https://example.com")
		os.Exit(2)
	}
	parsed, err := url.Parse(*start)
	if err != nil || parsed.Host == "" {
		fmt.Fprintln(os.Stderr, "invalid -url:", *start)
		os.Exit(2)
	}
	host = parsed.Host
	maxD = *depth
	jobs = make(chan job, 64)
	seen[*start] = true
	results = append(results, *start)

	for i := 0; i < *workers; i++ {
		go func() {
			for j := range jobs {
				visit(j)
			}
		}()
	}
	wg.Add(1)
	jobs <- job{*start, 0}
	wg.Wait()
	close(jobs)
	out, _ := json.MarshalIndent(results, "", "  ")
	fmt.Println(string(out))
}
