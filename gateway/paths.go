package main

import (
	"net/url"
	"path"
	"strings"
)

// pathBlocker keeps path prefixes such as /internal/ off the public side.
//
// Proxies and app servers disagree about paths like /x/..;/internal or /%2e%2e%2finternal. This does not try to copy one
// server's rules. A plain path is matched as a prefix. A path that uses any of those tricks is refused as soon as a
// blocked prefix appears anywhere in it. That can refuse an odd but honest URL, and never lets one through.
type pathBlocker []string // lower case, without the slash at the end

func newPathBlocker(prefixes []string) pathBlocker {
	b := make(pathBlocker, 0, len(prefixes))
	for _, p := range prefixes {
		b = append(b, strings.ToLower(strings.TrimRight(p, "/")))
	}
	return b
}

func (b pathBlocker) blocks(u *url.URL) bool {
	if len(b) == 0 {
		return false
	}
	p, tricky, ok := normalise(u.EscapedPath())
	if !ok {
		return true
	}
	for _, prefix := range b {
		if hasPathPrefix(path.Clean(p), prefix) || tricky && strings.Contains(p+"/", prefix+"/") {
			return true
		}
	}
	return false
}

func hasPathPrefix(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// normalise undoes every layer of percent encoding, drops ";parameters", folds case and merges slashes. It leaves dot
// segments in place. tricky is true when servers could read the path in different ways; ok is false when it makes no
// sense at all.
func normalise(raw string) (p string, tricky, ok bool) {
	p = raw
	for depth := 0; ; depth++ {
		lower := strings.ToLower(p)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			tricky = true
		}
		next, err := url.PathUnescape(p)
		if err != nil {
			// After the first layer a lone % is an ordinary character: /sale-50%25 is "/sale-50%".
			if depth == 0 {
				return "", true, false
			}
			break
		}
		if next == p {
			break
		}
		if depth > 0 {
			tricky = true
		}
		if depth == 4 {
			return "", true, false
		}
		p = next
	}

	p = strings.ToLower(p)
	if strings.ContainsAny(p, "\\;") || strings.Contains(p, "//") {
		tricky = true
	}
	var b strings.Builder
	for segment := range strings.SplitSeq(strings.ReplaceAll(p, `\`, "/"), "/") {
		segment, _, _ = strings.Cut(segment, ";")
		if segment == "" {
			continue
		}
		if segment == "." || segment == ".." {
			tricky = true
		}
		b.WriteString("/" + segment)
	}
	return b.String() + "/", tricky, true
}
