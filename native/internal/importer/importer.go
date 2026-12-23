// Package importer turns share links and subscription bodies into sing-box
// outbounds a Dialer accepts.
//
// It works offline: it resolves no name, opens no connection and reads no
// file. The input is untrusted. Only known outbound fields survive, and a node
// whose parameters this build cannot honor is skipped with a reason instead of
// being imported with weaker settings.
package importer

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/engine"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/protocols"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

// MaxProxies bounds the candidates taken from one input.
const MaxProxies = 4096

// Reasons a node was left out.
const (
	ReasonUnsupported = "unsupported"
	ReasonMalformed   = "malformed"
	ReasonDuplicate   = "duplicate"
)

// Result is one import batch.
type Result struct {
	Proxies []Proxy   `json:"proxies"`
	Skipped []Skipped `json:"skipped"`
}

// Proxy is a validated node. Outbound holds credentials; every other field is
// safe to display.
type Proxy struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Server     string   `json:"server"`
	ServerPort uint16   `json:"server_port"`
	Network    []string `json:"network"`
	// RemoteDNS is false when the source asked for local name resolution,
	// which only the socks5 and socks4 link schemes express.
	RemoteDNS bool               `json:"remote_dns"`
	Outbound  stdjson.RawMessage `json:"outbound"`
}

// Skipped names an entry that was not imported. Detail comes from a fixed
// vocabulary and never quotes parameter values.
type Skipped struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// object is an outbound under construction, in sing-box's JSON shape.
type object = map[string]any

type candidate struct {
	name     string
	localDNS bool
	outbound object
}

// skipError explains why a node cannot be imported.
type skipError struct {
	reason string
	detail string
}

func (e *skipError) Error() string { return e.reason + ": " + e.detail }

func unsupported(detail string) error { return &skipError{ReasonUnsupported, detail} }
func malformed(detail string) error   { return &skipError{ReasonMalformed, detail} }

// batch collects candidates in input order.
type batch struct {
	candidates []candidate
	skipped    []Skipped
}

func (b *batch) add(name string, c candidate, err error) {
	if err != nil {
		skip := Skipped{Name: displayName(name), Reason: ReasonMalformed}
		var typed *skipError
		if errors.As(err, &typed) {
			skip.Reason, skip.Detail = typed.reason, typed.detail
		}
		b.skipped = append(b.skipped, skip)
		return
	}
	c.name = name
	b.candidates = append(b.candidates, c)
}

// Parse recognizes share links (one per line), Clash/Mihomo YAML, sing-box
// JSON, and the Base64 form of any of them.
func Parse(content []byte) (*Result, error) {
	text, err := decodeText(content)
	if err != nil {
		return nil, err
	}
	collected, err := collect(text, true)
	if err != nil {
		return nil, err
	}
	if len(collected.candidates) > MaxProxies {
		return nil, status.New(status.InvalidConfig, "too many proxies")
	}
	return validate(collected), nil
}

func decodeText(content []byte) (string, error) {
	content = bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(content) {
		return "", status.New(status.InvalidConfig, "content is not UTF-8")
	}
	text := strings.TrimSpace(string(content))
	if text == "" {
		return "", status.New(status.InvalidConfig, "content is empty")
	}
	return text, nil
}

func collect(text string, mayBeEncoded bool) (*batch, error) {
	switch {
	case text[0] == '{' || text[0] == '[':
		return parseSingBox(text)
	case looksLikeClash(text):
		return parseClash(text)
	case strings.Contains(text, "://"):
		return parseLinks(text), nil
	}
	if mayBeEncoded {
		if decoded, ok := decodeBase64(text); ok {
			if inner, err := decodeText(decoded); err == nil {
				return collect(inner, false)
			}
		}
	}
	return nil, status.New(status.InvalidConfig, "unrecognized proxy or subscription format")
}

// validate normalizes the candidates, drops equal ones and keeps those that
// sing-box can actually create.
func validate(collected *batch) *Result {
	ctx := protocols.DialerContext(context.Background())
	result := &Result{Proxies: []Proxy{}, Skipped: collected.skipped}
	skip := func(name, reason, detail string) {
		result.Skipped = append(result.Skipped, Skipped{displayName(name), reason, detail})
	}

	var outbounds []option.Outbound
	seen := make(map[string]struct{})
	for _, c := range collected.candidates {
		server, port, err := endpoint(c.outbound)
		if err != nil {
			skip(c.name, ReasonMalformed, "server or port")
			continue
		}
		outbound, normalized, err := normalize(ctx, c.outbound)
		if err != nil {
			// The cause may quote credentials.
			skip(c.name, ReasonMalformed, "outbound options")
			continue
		}
		key := strconv.FormatBool(c.localDNS) + string(normalized)
		if _, duplicate := seen[key]; duplicate {
			skip(c.name, ReasonDuplicate, "")
			continue
		}
		seen[key] = struct{}{}
		name := displayName(c.name)
		if name == "" {
			name = joinHostPort(server, port)
		}
		outbound.Tag = strconv.Itoa(len(outbounds))
		outbounds = append(outbounds, outbound)
		result.Proxies = append(result.Proxies, Proxy{
			Name:       name,
			Type:       outbound.Type,
			Server:     server,
			ServerPort: port,
			RemoteDNS:  !c.localDNS,
			Outbound:   normalized,
		})
	}

	accepted := result.Proxies[:0]
	for i, info := range engine.Inspect(ctx, outbounds) {
		proxy := result.Proxies[i]
		if info == nil {
			skip(proxy.Name, ReasonMalformed, "outbound options")
			continue
		}
		proxy.Network = info.Network
		accepted = append(accepted, proxy)
	}
	result.Proxies = accepted
	if result.Skipped == nil {
		result.Skipped = []Skipped{}
	}
	return result
}

// normalize parses the object strictly and returns sing-box's own encoding of
// it, without a tag.
func normalize(ctx context.Context, raw object) (option.Outbound, []byte, error) {
	delete(raw, "tag")
	encoded, err := stdjson.Marshal(raw)
	if err != nil {
		return option.Outbound{}, nil, err
	}
	var outbound option.Outbound
	if err := json.UnmarshalContextDisallowUnknownFields(ctx, encoded, &outbound); err != nil {
		return option.Outbound{}, nil, err
	}
	normalized, err := json.MarshalContext(ctx, &outbound)
	return outbound, normalized, err
}

func endpoint(outbound object) (string, uint16, error) {
	server, _ := outbound["server"].(string)
	port, err := toPort(outbound["server_port"])
	if err != nil || !validHost(server) {
		return "", 0, malformed("server or port")
	}
	return server, port, nil
}

func validHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	return !strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
	})
}

func joinHostPort(host string, port uint16) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(int(port))
}

// displayName removes control and formatting characters that could hide or
// reorder text in a list.
func displayName(name string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, name))
}

// decodeFragment reads a link's name; a badly escaped name is kept as is.
func decodeFragment(fragment string) string {
	if decoded, err := url.PathUnescape(fragment); err == nil && utf8.ValidString(decoded) {
		return decoded
	}
	return fragment
}
