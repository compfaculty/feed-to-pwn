package feed

import (
	"context"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type HTTPClient struct {
	inner *http.Client
}

func NewHTTPClient(timeout time.Duration) *HTTPClient {
	return &HTTPClient{
		inner: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *HTTPClient) Get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "feed-to-pwn-cveintel/0.1")

	resp, err := c.inner.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("bad status %d for %s", resp.StatusCode, url)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return body, nil
}

type AtomFeed struct {
	XMLName  xml.Name    `xml:"feed"`
	Lang     string      `xml:"lang,attr"`
	Title    string      `xml:"title"`
	ID       string      `xml:"id"`
	Updated  string      `xml:"updated"`
	Subtitle string      `xml:"subtitle"`
	Links    []AtomLink  `xml:"link"`
	Entries  []AtomEntry `xml:"entry"`
}

type AtomEntry struct {
	Title     string      `xml:"title"`
	ID        string      `xml:"id"`
	Published string      `xml:"published"`
	Updated   string      `xml:"updated"`
	Summary   AtomSummary `xml:"summary"`
	Links     []AtomLink  `xml:"link"`
}

type AtomSummary struct {
	Type string `xml:"type,attr"`
	Text string `xml:",innerxml"`
}

type AtomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

type ParsedAtomSummary struct {
	CVEID       string
	Published   string
	Description string
	Severity    string
	Score       float64
}

func ParseAtom(content []byte) (*AtomFeed, error) {
	var f AtomFeed
	if err := xml.Unmarshal(content, &f); err != nil {
		return nil, fmt.Errorf("parse atom: %w", err)
	}
	return &f, nil
}

func (e AtomEntry) DetailURL() string {
	for _, l := range e.Links {
		if strings.EqualFold(l.Rel, "alternate") && strings.TrimSpace(l.Href) != "" {
			return strings.TrimSpace(l.Href)
		}
	}
	return strings.TrimSpace(e.ID)
}

var (
	reTag         = regexp.MustCompile(`<[^>]+>`)
	reCVEID       = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
	rePublished   = regexp.MustCompile(`(?i)Published\s*:\s*(.+?)(?:Description\s*:|Severity\s*:|$)`)
	reDescription = regexp.MustCompile(`(?i)Description\s*:\s*(.+?)(?:Severity\s*:|Visit the link|$)`)
	reSeverity    = regexp.MustCompile(`(?i)Severity\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*\|\s*([A-Z]+)`)
)

func (e AtomEntry) ParseSummary() ParsedAtomSummary {
	raw := html.UnescapeString(strings.TrimSpace(e.Summary.Text))
	flat := normalizeSpace(reTag.ReplaceAllString(raw, " "))

	out := ParsedAtomSummary{}

	if m := reCVEID.FindString(flat); m != "" {
		out.CVEID = strings.ToUpper(strings.TrimSpace(m))
	}
	if m := rePublished.FindStringSubmatch(flat); len(m) > 1 {
		out.Published = strings.TrimSpace(m[1])
	}
	if m := reDescription.FindStringSubmatch(flat); len(m) > 1 {
		out.Description = strings.TrimSpace(m[1])
	}
	if m := reSeverity.FindStringSubmatch(flat); len(m) > 2 {
		if score, err := strconv.ParseFloat(strings.TrimSpace(m[1]), 64); err == nil {
			out.Score = score
		}
		out.Severity = strings.ToUpper(strings.TrimSpace(m[2]))
	}

	return out
}

func normalizeSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

