package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const viewerTokenPrefix = "mrd_"

func viewerDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

type viewerGateway struct {
	db       *DB
	site     Site
	target   *url.URL
	instance *ProxyInstance
	ua       UAHeaderPolicy
	headers  upstreamHeaderPolicy
}

type viewerLogin struct {
	viewerAssignment
	username, hash, upstream, cipher string
}

func (g viewerGateway) lookup(username string) (viewerLogin, error) {
	var v viewerLogin
	v.Site = g.site.ID
	err := g.db.db.QueryRow(`SELECT v.id,v.username,v.password_hash,coalesce(a.id,0),coalesce(a.username,''),coalesce(a.password_ciphertext,'')
 FROM meridian_accounts v LEFT JOIN account_mappings m ON v.enabled=1 AND m.viewer_id=v.id AND m.site_id=?
 LEFT JOIN site_accounts a ON a.id=m.account_id WHERE v.username=?`, v.Site, username).Scan(&v.Viewer, &v.username, &v.hash, &v.Account, &v.upstream, &v.cipher)
	return v, err
}

// Viewer names are reserved globally, including disabled and unassigned accounts.
// Only a successful empty lookup allows bypassing Meridian's login parser.
func (g viewerGateway) noViewers(r *http.Request) bool {
	var empty bool
	err := g.db.db.QueryRowContext(r.Context(), "SELECT NOT EXISTS(SELECT 1 FROM meridian_accounts)").Scan(&empty)
	return err == nil && empty
}

type viewerCredentials struct {
	Username string
	Pw       string
}

// Some clients split credentials between form fields and the URL query.
// Reject conflicting identities before deciding whether to pass through.
func (in *viewerCredentials) merge(raw string) error {
	fields, err := url.ParseQuery(raw)
	if err != nil {
		return errViewerAuth
	}
	for key, values := range fields {
		var field *string
		switch strings.ToLower(key) {
		case "username":
			field = &in.Username
		case "pw":
			field = &in.Pw
		default:
			continue
		}
		if len(values) != 1 || (*field != "" && *field != values[0]) {
			return errViewerAuth
		}
		*field = values[0]
	}
	return nil
}

func (g viewerGateway) login(w http.ResponseWriter, r *http.Request, direct bool) (*http.Request, bool) {
	if direct && g.noViewers(r) {
		return r, true
	}
	fail := func() (*http.Request, bool) { http.Error(w, "Invalid username or password", 401); return nil, false }
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || r.Method != "POST" {
		return fail()
	}
	var in viewerCredentials
	if len(bytes.TrimSpace(body)) != 0 {
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
			if in.merge(string(body)) != nil {
				return fail()
			}
		} else if json.Unmarshal(body, &in) != nil {
			return fail()
		}
	}
	if in.merge(r.URL.RawQuery) != nil {
		return fail()
	}
	v, err := g.lookup(strings.TrimSpace(in.Username))
	if errors.Is(err, sql.ErrNoRows) && direct {
		r.Body = io.NopCloser(bytes.NewReader(body))
		return r, true
	}
	// Emby enforces its own lockout policy for direct logins.
	client := requestClientKey(r, g.instance.trustedProxies)
	limiter := g.db.viewers.limiter
	if ok, _ := limiter.allow(client, time.Now()); !ok {
		http.Error(w, "Too many attempts", 429)
		return nil, false
	}
	if len(in.Pw) > 72 || err != nil || bcrypt.CompareHashAndPassword([]byte(v.hash), []byte(in.Pw)) != nil || v.Account == 0 {
		if errors.Is(err, sql.ErrNoRows) {
			_ = bcrypt.CompareHashAndPassword(invalidUserPasswordHash, []byte(in.Pw))
		}
		limiter.recordFailure(client, time.Now())
		return fail()
	}
	pw, err := decryptSiteAccountSecret(v.cipher)
	if err != nil || pw == "" {
		return fail()
	}
	auth, err := readViewerAuth(r)
	if err != nil {
		return fail()
	}
	deviceID := "mrd-" + rand.Text()
	payload, _ := json.Marshal(map[string]string{"Username": v.upstream, "Pw": pw})
	u := *r.URL
	u.RawQuery = ""
	applyUpstreamURL(&u, g.target)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(payload))
	if err != nil {
		return fail()
	}
	req.Header.Set("User-Agent", r.UserAgent())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Emby-Authorization", auth.identity(deviceID))
	prepareUpstreamHeadersWithClientIPMode(req.Header, r, g.ua, g.site.ClientIPMode, g.instance.trustedProxies)
	applySiteForwardedHost(req.Header, r, g.site)
	g.headers.apply(req.Header, g.target)
	// A single round trip prevents credential replay across redirects and backup hosts.
	resp, err := g.instance.transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "Emby unavailable", 502)
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail()
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var result map[string]any
	if err != nil || json.Unmarshal(data, &result) != nil {
		return fail()
	}
	user, _ := result["User"].(map[string]any)
	policy, _ := user["Policy"].(map[string]any)
	uid, _ := user["Id"].(string)
	token, _ := result["AccessToken"].(string)
	if uid == "" || token == "" || policy["IsAdministrator"] != false {
		return fail()
	}
	cipher, err := encryptSiteAccountSecret(token)
	if err != nil {
		return fail()
	}
	public := viewerTokenPrefix + rand.Text()
	// Recheck the assignment and credentials after the upstream network call.
	res, err := g.db.db.Exec(`INSERT INTO mapped_sessions(viewer_id,site_id,token_hash,upstream_cipher,user_id,device,device_id)
 SELECT v.id,s.id,?,?,?,?,? FROM meridian_accounts v
 JOIN account_mappings m ON m.viewer_id=v.id JOIN site_accounts a ON a.id=m.account_id
 JOIN sites s ON s.id=m.site_id WHERE v.id=? AND v.enabled=1 AND v.password_hash=? AND v.username=?
 AND s.id=? AND s.account_mapping_enabled=1 AND s.target_url=? AND a.id=? AND a.username=? AND a.password_ciphertext=?`,
		viewerDigest(public), cipher, uid, auth.device, deviceID, v.Viewer, v.hash, v.username, v.Site, g.site.TargetURL, v.Account, v.upstream, v.cipher)
	if err != nil {
		return fail()
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fail()
	}
	limiter.reset(client)
	user["Name"] = v.username
	result["AccessToken"] = public
	if session, ok := result["SessionInfo"].(map[string]any); ok {
		session["UserName"] = v.username
		session["DeviceId"] = auth.deviceID
	}
	data, _ = json.Marshal(result)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(bytes.ReplaceAll(data, []byte(token), []byte(public)))
	return nil, false
}
