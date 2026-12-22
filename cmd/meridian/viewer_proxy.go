package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
)

type viewerAuth struct {
	token, client, device, deviceID, version string
	query                                    url.Values
}

var errViewerAuth = errors.New("invalid viewer authorization")

func (a *viewerAuth) addToken(value string) error {
	if value != "" && a.token != "" && a.token != value {
		return errViewerAuth
	}
	if value != "" {
		a.token = value
	}
	return nil
}

func (a viewerAuth) identity(id string) string {
	return fmt.Sprintf(`MediaBrowser Client="%s", Device="%s", DeviceId="%s", Version="%s"`, a.client, a.device, id, a.version)
}

func readViewerAuth(r *http.Request) (viewerAuth, error) {
	a := viewerAuth{client: "Meridian", device: "Unknown", version: "1"}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return a, errViewerAuth
	}
	a.query = q
	for k, vs := range q {
		switch strings.ToLower(k) {
		case "api_key", "apikey", "access_token", "token", "x-emby-token", "x-mediabrowser-token":
			for _, v := range vs {
				if a.addToken(v) != nil {
					return a, errViewerAuth
				}
			}
			delete(q, k)
		case "deviceid", "device_id":
			a.deviceID = vs[0]
			delete(q, k)
		}
	}
	for _, k := range []string{"X-Emby-Token", "X-MediaBrowser-Token", "X-Api-Key"} {
		for _, v := range r.Header.Values(k) {
			if a.addToken(v) != nil {
				return a, errViewerAuth
			}
		}
	}
	for _, k := range []string{"Authorization", "X-Emby-Authorization"} {
		for _, raw := range r.Header.Values(k) {
			scheme, value, _ := strings.Cut(strings.TrimSpace(raw), " ")
			if strings.EqualFold(scheme, "Bearer") {
				if a.addToken(value) != nil {
					return a, errViewerAuth
				}
				continue
			}
			if !strings.EqualFold(scheme, "Emby") && !strings.EqualFold(scheme, "MediaBrowser") {
				return a, errViewerAuth
			}
			if value == "" {
				continue
			}
			attrs, ok := parseEmbyAuthorizationAttributes(value, 0)
			if !ok {
				return a, errViewerAuth
			}
			for _, attr := range attrs {
				v := value[attr.valueStart:attr.valueEnd]
				switch strings.ToLower(attr.name) {
				case "token":
					if a.addToken(v) != nil {
						return a, errViewerAuth
					}
				case "client":
					a.client = v
				case "device":
					a.device = v
				case "deviceid":
					a.deviceID = v
				case "version":
					a.version = v
				}
			}
		}
	}
	return a, nil
}

type viewerSession struct {
	id                                       int64
	public, upstream, deviceID, userID, name string
}
type viewerContextKey struct{}

func requestViewer(r *http.Request) *viewerSession {
	if r == nil {
		return nil
	}
	v, _ := r.Context().Value(viewerContextKey{}).(*viewerSession)
	return v
}

func (d *DB) resolveViewer(site int64, token string) (*viewerSession, error) {
	s := &viewerSession{public: token}
	var cipher string
	var stale bool
	err := d.db.QueryRow(`SELECT s.id,s.upstream_cipher,s.device_id,s.user_id,v.username,s.last_active<datetime('now','-1 minute')
 FROM mapped_sessions s JOIN meridian_accounts v ON v.id=s.viewer_id
 WHERE s.site_id=? AND s.token_hash=? AND v.enabled=1`, site, viewerDigest(token)).Scan(&s.id, &cipher, &s.deviceID, &s.userID, &s.name, &stale)
	if err != nil {
		return nil, err
	}
	s.upstream, err = decryptSiteAccountSecret(cipher)
	if err != nil || s.upstream == "" {
		return nil, errViewerAuth
	}
	if stale {
		_, _ = d.db.Exec("UPDATE mapped_sessions SET last_active=CURRENT_TIMESTAMP WHERE id=?", s.id)
	}
	return s, nil
}

func viewerPath(p string) string {
	p = strings.ToLower(path.Clean("/" + p))
	for strings.HasPrefix(p, "/emby/") {
		p = p[5:]
	}
	return p
}

func publicViewerPath(p string) bool {
	switch p {
	case "/", "/web", "/system/info/public", "/system/ping", "/branding/configuration", "/branding/css", "/favicon.ico", "/manifest.json":
		return true
	}
	return strings.HasPrefix(p, "/web/")
}

func restrictedViewerPath(p, method string) bool {
	if strings.Contains(p, "authenticate") || strings.Contains(p, "password") || strings.HasPrefix(p, "/auth/") || strings.HasPrefix(p, "/quickconnect") || strings.HasPrefix(p, "/connect/") || strings.HasPrefix(p, "/apikey") || strings.HasPrefix(p, "/security/") {
		return true
	}
	if method == "GET" || method == "HEAD" {
		return false
	}
	if p == "/users" || strings.HasPrefix(p, "/users/") {
		parts := strings.Split(p, "/")
		if len(parts) < 4 {
			return true
		}
		switch parts[3] {
		case "items", "favoriteitems", "playeditems", "configuration", "preferences", "ratings":
			return false
		}
		return true
	}
	return false
}

func (g viewerGateway) authorize(w http.ResponseWriter, r *http.Request, cancel context.CancelFunc) (*http.Request, bool) {
	policy := g.db.viewerPolicy(g.site.ID)
	if !policy.Enabled || isReservedDynamicRoute(r.URL.Path) {
		return r, true
	}
	deny := func() (*http.Request, bool) { http.Error(w, "Authentication required", 401); return nil, false }
	p := viewerPath(r.URL.Path)
	if strings.ContainsAny(r.URL.Path, "\\%;\x00") || strings.Contains("/"+r.URL.Path+"/", "/../") {
		return deny()
	}
	if p == "/users/authenticatebyname" && r.Method == "POST" {
		return g.login(w, r, policy.Direct)
	}
	if r.Method == "OPTIONS" && !policy.Direct {
		w.Header().Set("Allow", "GET, POST, PUT, DELETE, OPTIONS")
		w.WriteHeader(204)
		return nil, false
	}
	auth, err := readViewerAuth(r)
	if err != nil {
		if policy.Direct && g.noViewers(r) {
			return r, true
		}
		return deny()
	}
	if !strings.HasPrefix(auth.token, viewerTokenPrefix) {
		if policy.Direct {
			return r, true
		}
		if auth.token != "" || hasUpgradeIntent(r) || (r.Method != "GET" && r.Method != "HEAD") {
			return deny()
		}
		if p == "/users/public" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
			return nil, false
		}
		if !publicViewerPath(p) {
			return deny()
		}
		r.Header.Del("Cookie")
		return r, true
	}
	s, err := g.db.resolveViewer(g.site.ID, auth.token)
	if err != nil {
		return deny()
	}
	if restrictedViewerPath(p, r.Method) {
		http.Error(w, "Forbidden", 403)
		return nil, false
	}
	if p == "/sessions/logout" && r.Method == "POST" {
		if _, err := g.db.db.Exec("DELETE FROM mapped_sessions WHERE id=?", s.id); err != nil {
			return deny()
		}
	}
	r = r.Clone(context.WithValue(r.Context(), viewerContextKey{}, s))
	for _, key := range []string{"Cookie", "Authorization", "X-Emby-Authorization", "X-Api-Key", "X-MediaBrowser-Token", "X-Emby-Token", "X-HTTP-Method-Override", "X-Method-Override"} {
		r.Header.Del(key)
	}
	r.Header.Set("X-Emby-Authorization", auth.identity(s.deviceID))
	r.Header.Set("X-Emby-Token", s.upstream)
	r.Header.Set("Accept-Encoding", "identity")
	if auth.deviceID != "" {
		auth.query.Set("DeviceId", s.deviceID)
	}
	if hasUpgradeIntent(r) {
		auth.query.Set("api_key", s.upstream)
	}
	r.URL.RawQuery = auth.query.Encode()
	if p != "/sessions/logout" {
		// Short metadata calls need no polling. Long streams and sockets are cancellable.
		g.db.monitorViewer(r.Context(), cancel, s.id)
	}
	return r, true
}
