package hearsay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

const wellKnownCalDAV = "/.well-known/caldav"

// DiscoverCalDAV tries a preset, then DNS (RFC 6764), then the domain's
// well-known URL. When none of them leads to a server that answers WebDAV, it
// returns an error that matches ErrNotFound with errors.Is and also joins why
// each source failed, so errors.As can find, say, a *net.DNSError.
func DiscoverCalDAV(ctx context.Context, email string, opts Options) (CalDAV, error) {
	domain, err := emailDomain(email)
	if err != nil {
		return CalDAV{}, err
	}
	if p, ok := presets[domain]; ok {
		return CalDAV{URL: p.caldav, Source: SourcePreset}, nil
	}

	base, dnsErr := opts.caldavFromDNS(ctx, domain)
	if dnsErr == nil {
		return CalDAV{URL: base, Source: SourceDNS}, nil
	}
	base, wellKnownErr := opts.davEndpoint(ctx, "https://"+domain+wellKnownCalDAV)
	if wellKnownErr == nil {
		return CalDAV{URL: base, Source: SourceWellKnown}, nil
	}
	if err := ctx.Err(); err != nil {
		return CalDAV{}, err
	}
	return CalDAV{}, errors.Join(
		fmt.Errorf("CalDAV server for %s %w", domain, ErrNotFound),
		fmt.Errorf("DNS: %w", dnsErr),
		fmt.Errorf("well-known URL: %w", wellKnownErr),
	)
}

func (o Options) caldavFromDNS(ctx context.Context, domain string) (string, error) {
	host, port, err := o.lookupSRV(ctx, "caldavs", domain)
	if err != nil {
		return "", err
	}
	if port != "443" {
		host = net.JoinHostPort(host, port)
	}
	path := wellKnownCalDAV
	// A missing TXT record is normal: the path is then the well-known one.
	records, _ := o.resolver().LookupTXT(ctx, "_caldavs._tcp."+domain)
	for _, record := range records {
		if value, ok := strings.CutPrefix(record, "path="); ok && strings.HasPrefix(value, "/") {
			path = value
		}
	}
	return o.davEndpoint(ctx, "https://"+host+path)
}

// davEndpoint finds where a DAV server answers. A well-known URL gets one GET,
// because some servers only redirect that. Following more would leave the DAV
// path: Radicale's root redirects GET to its web interface. From there on,
// PROPFIND follows redirects and tells a DAV server from a website that answers
// anything with a page. All redirects together count towards maxHops.
func (o Options) davEndpoint(ctx context.Context, start string) (string, error) {
	current := start
	hops := 0
	if strings.HasSuffix(start, wellKnownCalDAV) {
		_, next, err := o.probe(ctx, http.MethodGet, current)
		if err != nil {
			return "", err
		}
		if next != "" {
			current = next
			hops++
		}
	}
	for ; hops <= maxHops; hops++ {
		status, next, err := o.probe(ctx, "PROPFIND", current)
		if err != nil {
			return "", err
		}
		if next != "" {
			current = next
			continue
		}
		if status != http.StatusMultiStatus && status != http.StatusUnauthorized {
			return "", fmt.Errorf("not a DAV server: status %d", status)
		}
		return current, nil
	}
	return "", errors.New("too many redirects")
}

// probe sends one request and reports where a redirect points, if it does. A
// 3xx without a Location header is a final answer, as net/http treats it.
func (o Options) probe(ctx context.Context, method, target string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Depth", "0")
	client := o.client(func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	})
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	header := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode >= 400 || header == "" {
		return resp.StatusCode, "", nil
	}
	location, err := req.URL.Parse(header)
	if err != nil {
		return 0, "", err
	}
	if err := checkURL(location); err != nil {
		return 0, "", err
	}
	return resp.StatusCode, location.String(), nil
}
