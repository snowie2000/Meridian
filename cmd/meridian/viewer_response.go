package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

func scrubViewerHeaders(h http.Header, v *viewerSession) {
	for _, name := range []string{"Set-Cookie", "Authorization", "X-Emby-Authorization", "X-Emby-Token", "X-MediaBrowser-Token", "X-Api-Key", "Content-Location", "Link", "Refresh", "Trailer"} {
		h.Del(name)
	}
	for k, values := range h {
		for _, value := range values {
			if strings.Contains(value, v.upstream) {
				h.Del(k)
				break
			}
		}
	}
	h.Set("Cache-Control", "private, no-store")
	h.Set("Referrer-Policy", "no-referrer")
}

func (g viewerGateway) localURL(u *url.URL) string {
	p := addIngressPathPrefix(stripUpstreamBasePath(u.Path, g.target.Path), g.site.PathPrefix)
	return (&url.URL{Path: p, RawQuery: u.RawQuery}).String()
}

// PlaybackInfo can carry absolute URLs even on a site without dynamic discovery.
// Only return same-ingress paths or routes already issued by the dynamic proxy.
func (g viewerGateway) playbackPaths(value any, depth int) error {
	if depth > 64 {
		return errViewerAuth
	}
	switch v := value.(type) {
	case []any:
		for _, child := range v {
			if err := g.playbackPaths(child, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, child := range v {
			if raw, ok := child.(string); ok && raw != "" && (strings.EqualFold(k, "DirectStreamUrl") || strings.EqualFold(k, "TranscodingUrl")) {
				u, err := url.Parse(raw)
				if err != nil || u.User != nil || strings.Contains(u.Path, "\\") || strings.HasPrefix(u.Path, "//") {
					return errViewerAuth
				}
				if u.IsAbs() || u.Host != "" {
					if !sameRedirectAuthority(g.target, u) {
						return errors.New("unproxied external media URL")
					}
					v[k] = g.localURL(u)
				} else if strings.HasPrefix(raw, "/") {
					v[k] = addIngressPathPrefix(raw, g.site.PathPrefix)
				}
			} else if err := g.playbackPaths(child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g viewerGateway) sanitize(resp *http.Response, v *viewerSession) error {
	if resp.StatusCode == 401 {
		_, _ = g.db.db.Exec("DELETE FROM mapped_sessions WHERE id=?", v.id)
	}
	loc := resp.Header.Get("Location")
	scrubViewerHeaders(resp.Header, v)
	resp.Trailer = nil
	if loc != "" {
		u, err := resp.Request.URL.Parse(loc)
		if err != nil || !sameRedirectAuthority(g.target, u) || !safeIngressRedirectPath(u.Path) {
			return errors.New("mapped redirect requires a proxy route")
		}
		resp.Header.Set("Location", strings.ReplaceAll(g.localURL(u), v.upstream, v.public))
	}
	if resp.Body == nil || resp.Request.Method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304 {
		return nil
	}
	p := viewerPath(strings.TrimPrefix(resp.Request.URL.Path, strings.TrimRight(g.target.Path, "/")))
	current := p == "/users/me" || p == "/users/"+strings.ToLower(v.userID)
	typ := strings.ToLower(resp.Header.Get("Content-Type"))
	structured := current || strings.Contains(typ, "json") || strings.Contains(typ, "xml") || strings.HasPrefix(typ, "text/") ||
		strings.Contains(typ, "mpegurl") || strings.HasSuffix(p, ".m3u8") || strings.HasSuffix(p, ".mpd") || strings.HasSuffix(p, "/playbackinfo")
	if !structured && resp.StatusCode < 400 {
		return nil
	}
	data, err := readDynamicStructuredBody(resp, 32<<20)
	if err != nil {
		return err
	}
	if current && resp.StatusCode == 200 {
		var user map[string]json.RawMessage
		if json.Unmarshal(data, &user) != nil || user == nil {
			return errViewerAuth
		}
		var policy struct{ IsAdministrator bool }
		if raw := user["Policy"]; raw != nil && json.Unmarshal(raw, &policy) == nil && policy.IsAdministrator {
			_, _ = g.db.db.Exec("DELETE FROM mapped_sessions WHERE id=?", v.id)
			return errViewerAuth
		}
		user["Name"], _ = json.Marshal(v.name)
		data, _ = json.Marshal(user)
	}
	if strings.HasSuffix(p, "/playbackinfo") && resp.StatusCode == 200 {
		var payload any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if decoder.Decode(&payload) != nil {
			return errViewerAuth
		}
		if err := g.playbackPaths(payload, 0); err != nil {
			return err
		}
		data, err = json.Marshal(payload)
		if err != nil {
			return err
		}
	}
	// Keep absolute Emby media links on the same ingress, including path-based sites.
	base := strings.TrimRight(g.target.String(), "/") + "/"
	prefix := strings.TrimRight(g.site.PathPrefix, "/") + "/"
	data = bytes.ReplaceAll(data, []byte(base), []byte(prefix))
	data = bytes.ReplaceAll(data, []byte(v.upstream), []byte(v.public))
	installDynamicStructuredBody(resp, data)
	return nil
}
