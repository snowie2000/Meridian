package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestViewerLoginProxy(t *testing.T) {
	old := jwtSecretEphemeral
	jwtSecretEphemeral = false
	t.Cleanup(func() { jwtSecretEphemeral = old })
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if mode := r.Header.Get("X-Test-Account"); mode != "" {
			if strings.Contains(r.URL.RawQuery+fmt.Sprint(r.Header), viewerTokenPrefix) {
				t.Error("Meridian credential reached upstream")
			}
			if r.URL.Query().Get("format") != "json" {
				t.Error("lost request parameters")
			}
			if mode == "discovery" {
				if r.Header.Get("X-Emby-Token") != "" || r.Header.Get("Cookie") != "" || r.URL.Query().Get("api_key") != "" {
					t.Error("discovery forwarded stale credentials")
				}
			} else {
				want := "ordinary-token"
				if mode == "mapped" {
					want = "private-token"
				}
				if r.Header.Get("X-Emby-Token") != want {
					t.Errorf("%s %s received incorrect %s credentials", r.Method, r.URL.Path, mode)
					w.WriteHeader(401)
					return
				}
			}
			_, _ = w.Write([]byte(`{"Id":"u1","Name":"real"}`))
			return
		}
		switch viewerPath(r.URL.Path) {
		case "/users/authenticatebyname":
			if r.URL.Query().Get("Username") == "real" && r.URL.Query().Get("Pw") == "real-password" {
				_, _ = w.Write([]byte(`{"AccessToken":"ordinary-token"}`))
				return
			}
			var login struct{ Username, Pw string }
			if json.NewDecoder(r.Body).Decode(&login) != nil {
				t.Error("bad login body")
			}
			if login.Username == "ordinary" {
				_, _ = w.Write([]byte(`{"AccessToken":"ordinary-token"}`))
				return
			}
			if login.Username != "real" || login.Pw != "real-password" || !strings.Contains(r.Header.Get("X-Emby-Authorization"), `DeviceId="mrd-`) {
				t.Error("login was not replaced")
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"AccessToken":"private-token","User":{"Name":"real","Id":"u1","Policy":{"IsAdministrator":false}},"SessionInfo":{"UserName":"real","DeviceId":"internal"}}`))
		case "/embywebsocket":
			if r.URL.Query().Get("api_key") != "private-token" || r.Header.Get("X-Emby-Token") != "private-token" {
				t.Error("websocket token not translated")
				w.WriteHeader(401)
				return
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_, _ = io.Copy(io.Discard, conn)
		case "/system/info/public":
			_, _ = w.Write([]byte("{}"))
		case "/items/1/playbackinfo":
			_, _ = fmt.Fprintf(w, `{"MediaSources":[{"DirectStreamUrl":"http://%s/Videos/1/stream?api_key=private-token"}]}`, r.Host)
		case "/reject":
			w.WriteHeader(401)
		default:
			if r.Header.Get("X-Emby-Token") == "ordinary-token" {
				_, _ = w.Write([]byte("{}"))
				return
			}
			if r.Header.Get("X-Emby-Token") != "private-token" {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("X-Emby-Token", "private-token")
			if strings.HasSuffix(r.URL.Path, ".m3u8") {
				w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
				_, _ = w.Write([]byte("#EXTM3U\npart.ts?api_key=private-token"))
				return
			}
			if strings.Contains(r.URL.Path, "/stream") {
				w.Header().Set("Content-Type", "video/mp4")
				_, _ = w.Write([]byte("media"))
				return
			}
			_, _ = w.Write([]byte(`{"Name":"real","Id":"u1","Url":"/Videos/1/stream?api_key=private-token"}`))
		}
	}))
	defer origin.Close()
	app := newTestApp(t)
	d := app.db
	site, err := d.CreateSite("mapped", freePort(t), origin.URL, "", "direct", "[]", "passthrough", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	site.MainVideoStreamMode = mainVideoStreamModeDirect
	releasePort(site.ListenPort)
	if err = app.pm.StartSite(*site); err != nil {
		t.Fatal(err)
	}
	defer app.pm.StopSite(site.ID)
	handler := app.pm.proxies[site.ID].handler
	clientAddr := "192.0.2.1:1234"
	const quoted = `MediaBrowser Client="App", Device="TV", DeviceId="device", Version="1"`
	const yamby = "Emby Client=Yamby, Device=Android TV, DeviceId=device, Version=1"
	authorization := quoted
	call := func(method, path, body, token string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = clientAddr
		req.Header.Set("X-Emby-Authorization", authorization)
		if token != "" {
			req.Header.Set("X-Emby-Token", token)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != status {
			t.Fatalf("%s returned %d want %d: %s", path, rr.Code, status, rr.Body.String())
		}
		if strings.Contains(rr.Body.String()+fmt.Sprint(rr.Header()), "private-token") {
			t.Fatal("upstream token exposed")
		}
		return rr.Body.String()
	}
	admin := func(method, path, body string) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rr := httptest.NewRecorder()
		if strings.HasPrefix(path, "/api/sites/") {
			app.handleSiteByID(rr, req)
		} else {
			app.handleViewers(rr, req)
		}
		if rr.Code != 200 {
			t.Fatalf("%s: %d %s", path, rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), "password_hash") || strings.Contains(rr.Body.String(), "real-password") {
			t.Fatal("admin response leaked secrets")
		}
		return rr.Body.String()
	}
	const login = "/emby/Users/AuthenticateByName"
	const ordinary = `{"Username":"ordinary","Pw":"pw"}`
	const viewerLogin = `{"Username":"alice","Pw":"viewer-password"}`
	checkEndpoints := func(mode, token string) {
		t.Helper()
		for _, endpoint := range []string{
			"GET /System/Info/Public", "HEAD /emby/system/info/public/", "GET /System/Ping",
			"HEAD /System/Ping", "POST /emby/System/Ping",
			"GET /System/Info", "GET /System/Endpoint", "GET /Users/Me", "GET /emby/Users/u1",
			"GET /Users/u1/Views", "GET /Users/u1/Items", "GET /Items/1/Images/Primary",
			"GET /Shows/NextUp", "GET /Search/Hints", "GET /Sessions",
			"POST /Sessions/Capabilities/Full", "POST /Sessions/Playing", "POST /Sessions/Playing/Progress",
			"POST /Sessions/Playing/Stopped", "POST /Items/1/PlaybackInfo", "GET /Videos/1/master.m3u8",
			"POST /Users/u1/FavoriteItems/1", "DELETE /Users/u1/PlayedItems/1",
			"POST /Users/u1/TypedSettings/key", "DELETE /Users/u1/RecentlySearched",
			"DELETE /Users/u1/TrackSelections/Audio",
		} {
			method, path, _ := strings.Cut(endpoint, " ")
			public := strings.HasSuffix(viewerPath(path), "/public") || viewerPath(path) == "/system/ping"
			if mode == "discovery" && !public {
				continue
			}
			req := httptest.NewRequest(method, path+"?format=json", nil)
			req.Header.Set("X-Emby-Authorization", yamby)
			req.Header.Set("X-Emby-Token", token)
			req.Header.Set("X-Test-Account", mode)
			if mode == "discovery" || (mode == "mapped" && public) {
				req.Header.Set("X-Test-Account", "discovery")
				req.Header.Set("Cookie", "stale=value")
				req.URL.RawQuery += "&api_key=" + token
			}
			if mode == "direct" {
				req.Header.Set("Authorization", "Basic opaque")
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if mode == "direct" && path == "/Videos/1/master.m3u8" {
				if rr.Code != http.StatusTemporaryRedirect || !strings.HasPrefix(rr.Header().Get("Location"), origin.URL+path) {
					t.Errorf("direct playback did not redirect to the configured origin: %d", rr.Code)
				}
				continue
			}
			if rr.Code != 200 {
				t.Errorf("%s %s returned %d", mode, endpoint, rr.Code)
			}
		}
	}
	call("POST", login, ordinary, "", 200)
	if err = d.setViewerPolicy(site.ID, viewerPolicy{true, false}); err == nil {
		t.Fatal("enabled without credentials")
	}
	acc, err := d.saveSiteAccount(site.ID, 0, SiteAccountInput{Username: "real", Password: "real-password", ExpiresAt: "2001-01-01"})
	if err != nil {
		t.Fatal(err)
	}
	const base = "/api/meridian-accounts"
	route := fmt.Sprintf("/api/sites/%d/mappings", site.ID)
	admin("PUT", route, `{"account_mapping_enabled":true}`)
	// Failed direct attempts while mapping-only must not lock out Emby once
	// the admin enables direct login, even before the first viewer exists.
	for i := 0; i < maxLoginFailures; i++ {
		call("POST", login, ordinary, "", 401)
	}
	admin("PUT", route, `{"account_mapping_enabled":true,"allow_direct_emby_login":true}`)
	if got := call("POST", login, ordinary, "", 200); !strings.Contains(got, "ordinary-token") {
		t.Fatal("direct login did not return the Emby token")
	}
	call("GET", "/Users/Me", "", "ordinary-token", 200)
	call("POST", login+"?Username=real&Pw=real-password", "", "", 200)
	admin("POST", base, `{"username":"alice","password":"viewer-password"}`)
	call("POST", login+"?Username=real&Pw=real-password", "", "", 200)
	authorization = yamby
	call("POST", login, ordinary, "", 200)
	call("POST", login+"?Username=alice", ordinary, "", 401)
	call("GET", "/System/Info/Public", "", "", 200)
	call("GET", "/Users/Me", "", "ordinary-token", 200)
	authorization = quoted
	// After the first account is created, only Meridian names remain rate limited.
	call("POST", login, ordinary, "", 200)
	call("POST", login, viewerLogin, "", 429)
	clientAddr = "192.0.2.2:1234"
	admin("PUT", route, `{"account_mapping_enabled":true}`)
	admin("POST", base, `{"username":"bob","password":"viewer-password"}`)
	call("POST", login, viewerLogin, "", 401)
	for _, id := range []int{1, 2} {
		admin("POST", route, fmt.Sprintf(`{"viewer_id":%d,"account_id":%d}`, id, acc.ID))
	}
	admin("GET", route, "")
	checkEndpoints("discovery", "mrd_expired")
	checkEndpoints("discovery", "ordinary-token")
	call("GET", "/System/Endpoint", "", "ordinary-token", 401)
	call("GET", "/System/Info", "", "mrd_expired", 401)
	call("GET", "/System/Info/Public", "", "", 200)
	call("GET", "/Users/Me", "", "private-token", 401)
	call("GET", "/Users/Me?api_key=private-token", "", "", 401)
	call("POST", login, ordinary, "", 401)
	call("POST", login, `{"Username":"alice","Pw":"wrong"}`, "", 401)
	if _, err = d.db.Exec("DELETE FROM site_accounts WHERE id=?", acc.ID); err == nil {
		t.Fatal("removed last account")
	}
	signIn := func(body string) string {
		t.Helper()
		var response struct {
			AccessToken string
			User        struct{ Name string }
		}
		data := call("POST", login, body, "", 200)
		if json.Unmarshal([]byte(data), &response) != nil || response.User.Name == "real" || !strings.HasPrefix(response.AccessToken, viewerTokenPrefix) {
			t.Fatal("missing viewer identity")
		}
		return response.AccessToken
	}
	authorization = yamby
	call("GET", "/Users/Me", "", "ordinary-token", 401)
	alice := signIn(viewerLogin)
	checkEndpoints("mapped", alice)
	call("GET", "/Users/Me?api_key=%6Drd_"+strings.TrimPrefix(alice, viewerTokenPrefix), "", "", 200)
	call("GET", "/Users/Me?api_key=mrd_expired", "", "", 401)
	authorization = yamby + ", Token=" + alice
	call("GET", "/Users/Me", "", "", 200)
	call("GET", "/Users/Me", "", "other-token", 401)
	authorization = `Client=Yamby, Device="Android, TV", Token=` + alice
	call("GET", "/Users/Me", "", "", 200)
	authorization = `MediaBrowser Client="App, Token=` + alice
	call("GET", "/Users/Me", "", "", 401)
	authorization = quoted
	bob := signIn(strings.Replace(viewerLogin, "alice", "bob", 1))
	if alice == bob {
		t.Fatal("shared client token")
	}
	if _, err = d.resolveViewer(site.ID+1, alice); err == nil {
		t.Fatal("cross-site access")
	}
	if got := call("GET", "/Users/Me", "", alice, 200); !strings.Contains(got, "alice") || !strings.Contains(got, alice) {
		t.Fatal(got)
	}
	call("POST", "/Users/u1/Password", "{}", alice, 403)
	if got := call("POST", "/Items/1/PlaybackInfo", "{}", alice, 200); strings.Contains(got, origin.URL) || !strings.Contains(got, alice) {
		t.Fatal(got)
	}
	if got := call("GET", "/Videos/1/stream?api_key="+alice, "", "", 200); got != "media" {
		t.Fatal(got)
	}
	if got := call("GET", "/Videos/1/master.m3u8", "", alice, 200); !strings.Contains(got, alice) {
		t.Fatal(got)
	}
	other, err := d.saveSiteAccount(site.ID, 0, SiteAccountInput{Username: "second", Password: "second-password"})
	if err != nil {
		t.Fatal(err)
	}
	admin("POST", route, fmt.Sprintf(`{"viewer_id":1,"account_id":%d}`, other.ID))
	call("GET", "/Users/Me", "", alice, 401)
	call("GET", "/Users/Me", "", bob, 200)
	admin("GET", base+"/2/sessions", "")
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", site.ListenPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET /embywebsocket?api_key=%s HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", bob)
	reader := bufio.NewReader(conn)
	handshake, err := http.ReadResponse(reader, nil)
	if err != nil || handshake.StatusCode != 101 {
		t.Fatalf("websocket handshake: %v %v", handshake, err)
	}
	defer handshake.Body.Close()
	admin("DELETE", base+"/2/sessions", "")
	if _, err = reader.ReadByte(); !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatal("revoked websocket still connected")
	}
	call("GET", "/Users/Me", "", bob, 401)
	admin("PUT", route, `{"account_mapping_enabled":true,"allow_direct_emby_login":true}`)
	checkEndpoints("direct", "ordinary-token")
	checkEndpoints("discovery", "mrd_expired")
	call("POST", login, ordinary, "", 200)
	call("POST", login, `{"Username":"alice","Pw":"wrong"}`, "", 401)
	call("GET", "/Users/Me", "", "ordinary-token", 200)
	admin("POST", route, fmt.Sprintf(`{"viewer_id":1,"account_id":%d}`, acc.ID))
	alice = signIn(viewerLogin)
	checkEndpoints("mapped", alice)
	call("GET", "/Users/Me?X-Emby-Authorization=Emby%20Token%3D"+alice, "", "", 200)
	call("GET", "/Users/Me?api_key=%6Drd_"+strings.TrimPrefix(alice, viewerTokenPrefix), "", "", 200)
	call("GET", "/Users/Me?api_key=mrd_expired", "", "", 401)
	call("POST", "/Sessions/Logout", "", alice, 200)
	call("GET", "/Users/Me", "", alice, 401)
	alice = signIn(viewerLogin)
	call("GET", "/reject", "", alice, 401)
	call("GET", "/Users/Me", "", alice, 401)
	alice = signIn(viewerLogin)
	admin("PUT", base+"/1/password", `{"password":"new-password"}`)
	call("GET", "/Users/Me", "", alice, 401)
	admin("PUT", route, `{"account_mapping_enabled":false}`)
	call("POST", login, ordinary, "", 200)
}

func TestViewerSessionPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "viewer.db")
	d, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := d.CreateSite("viewer", freePort(t), "https://example.org", "", "direct", "[]", "passthrough", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, err := d.saveSiteAccount(s.ID, 0, SiteAccountInput{Username: "real", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := encryptSiteAccountSecret("secret-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.db.Exec("INSERT INTO meridian_accounts(username,password_hash) VALUES('alice','hash'); UPDATE sites SET account_mapping_enabled=1"); err != nil {
		t.Fatal(err)
	}
	if err = d.assignViewer(viewerAssignment{1, s.ID, a.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.db.Exec("INSERT INTO mapped_sessions(viewer_id,site_id,token_hash,upstream_cipher,user_id,device,device_id) VALUES(1,?,?,?,'id','TV','one')", s.ID, viewerDigest("public"), cipher); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err = openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	session, err := d.resolveViewer(s.ID, "public")
	if err != nil || session.upstream != "secret-token" || !d.viewerPolicy(s.ID).Enabled {
		t.Fatal("session did not persist", err)
	}
	issuer := newStructuredDiscoveryTestIssuer(t)
	issuer.database = d
	issuer.siteID = s.ID
	issuer.site.MainVideoStreamMode = mainVideoStreamModeDirect
	issuer.transportFactory = redirectRuntimeFactory(make(chan redirectRuntimeDialCapture, 1), func(*http.Request) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 4\r\n\r\ndata"
	})
	prev := mustStructuredURL(t, "https://api.example.com/Items/1/PlaybackInfo")
	target := mustStructuredURL(t, "https://cdn.example.com/video.mp4")
	ordinary, e := issuer.mint(t.Context(), prev, target, dynamicDiscoverySourcePlaybackInfo)
	if e != nil {
		t.Fatal(e)
	}
	route, e := issuer.forViewer(session).mint(t.Context(), prev, target, dynamicDiscoverySourcePlaybackInfo)
	if e != nil || route == ordinary {
		t.Fatal("missing session binding", e)
	}
	serve := func(route string) int {
		w := httptest.NewRecorder()
		issuer.serve(w, httptest.NewRequest("GET", "https://site.example.com"+route, nil))
		return w.Code
	}
	if serve(ordinary) != 404 || serve(route) != 200 {
		t.Fatal("mapped-only playback policy failed")
	}
	if _, err = d.saveSiteAccount(s.ID, a.ID, SiteAccountInput{Username: "real", Password: "changed"}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.resolveViewer(s.ID, "public"); err == nil {
		t.Fatal("old session survived credential update")
	}
	if serve(route) != 404 {
		t.Fatal("revoked capability remained valid")
	}
	if _, err = d.db.Exec("DELETE FROM sites WHERE id=?", s.ID); err != nil {
		t.Fatal(err)
	}
}
