package main

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type viewer struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Note     string `json:"note"`
	Enabled  bool   `json:"enabled"`
}

type viewerSessionInfo struct {
	ID      int64  `json:"id"`
	Site    int64  `json:"site_id"`
	Device  string `json:"device"`
	Created string `json:"created_at"`
	Active  string `json:"last_active"`
}

func viewerRows[T any](d *DB, q string, args []any, scan func(*sql.Rows, *T) error) ([]T, error) {
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []T{}
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

func (a *App) viewerResult(w http.ResponseWriter, data any, err error) {
	if err != nil {
		if isSQLiteUniqueConstraintError(err) {
			a.jsonErr(w, 409, "用户名已存在")
			return
		}
		a.jsonErr(w, 400, "无法保存或读取账号信息，请检查账号和站点配置")
		return
	}
	if data == nil {
		data = map[string]bool{"ok": true}
	}
	a.jsonOK(w, data)
}

func (a *App) handleSiteMappings(w http.ResponseWriter, r *http.Request, id int64) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "PUT" {
		var input struct {
			Enabled *bool `json:"account_mapping_enabled"`
			Direct  bool  `json:"allow_direct_emby_login"`
		}
		if decodeJSONBody(w, r, &input) != nil || input.Enabled == nil {
			a.jsonErr(w, 400, "站点设置无效")
			return
		}
		if err := a.db.setViewerPolicy(id, viewerPolicy{*input.Enabled, input.Direct}); err != nil {
			a.jsonErr(w, 400, err.Error())
			return
		}
		a.jsonOK(w, a.db.viewerPolicy(id))
		return
	}
	a.viewerMappings(w, r, id, 0)
}

// PUT on the site resource updates its login policy. POST changes one assignment.
// account_id=0 explicitly removes the selected viewer's assignment.
func (a *App) viewerMappings(w http.ResponseWriter, r *http.Request, site, id int64) {
	if r.Method == "GET" {
		rows, err := viewerRows(a.db, `SELECT viewer_id,site_id,account_id FROM account_mappings
 WHERE (?=0 OR site_id=?) AND (?=0 OR viewer_id=?) ORDER BY site_id,viewer_id`, []any{site, site, id, id},
			func(rows *sql.Rows, m *viewerAssignment) error { return rows.Scan(&m.Viewer, &m.Site, &m.Account) })
		if site != 0 && err == nil {
			items, e := a.db.listSiteAccounts(site)
			accounts := make([]SiteAccount, 0, len(items))
			for _, item := range items {
				accounts = append(accounts, publicSiteAccount(item, ""))
			}
			a.viewerResult(w, map[string]any{"assignments": rows, "accounts": accounts}, e)
			return
		}
		a.viewerResult(w, rows, err)
		return
	}
	if r.Method != "POST" {
		a.jsonErr(w, 405, "method not allowed")
		return
	}
	var input struct {
		Viewer  int64  `json:"viewer_id"`
		Site    int64  `json:"site_id"`
		Account *int64 `json:"account_id"`
	}
	if decodeJSONBody(w, r, &input) != nil || input.Account == nil {
		a.jsonErr(w, 400, "请选择账号")
		return
	}
	if site != 0 {
		input.Site = site
	} else {
		input.Viewer = id
	}
	if input.Site <= 0 || input.Viewer <= 0 || *input.Account < 0 {
		a.jsonErr(w, 400, "请选择站点和账号")
		return
	}
	a.viewerResult(w, nil, a.db.assignViewer(viewerAssignment{input.Viewer, input.Site, *input.Account}))
}

func (a *App) handleViewers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/meridian-accounts"), "/")
	raw, action, _ := strings.Cut(tail, "/")
	id, err := strconv.ParseInt(raw, 10, 64)
	if tail != "" && (err != nil || id <= 0) {
		a.jsonErr(w, 400, "invalid id")
		return
	}
	switch action {
	case "mappings":
		a.viewerMappings(w, r, 0, id)
		return
	case "sessions":
		if r.Method == "GET" {
			sessions, err := viewerRows(a.db, "SELECT id,site_id,device,created_at,last_active FROM mapped_sessions WHERE viewer_id=? ORDER BY last_active DESC", []any{id},
				func(rows *sql.Rows, s *viewerSessionInfo) error {
					return rows.Scan(&s.ID, &s.Site, &s.Device, &s.Created, &s.Active)
				})
			a.viewerResult(w, sessions, err)
			return
		}
		if r.Method == "DELETE" {
			sid := int64(0)
			if r.URL.Query().Has("id") {
				sid, err = strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
				if err != nil || sid <= 0 {
					a.jsonErr(w, 400, "invalid session")
					return
				}
			}
			_, err = a.db.db.Exec("DELETE FROM mapped_sessions WHERE viewer_id=? AND (?=0 OR id=?)", id, sid, sid)
			a.viewerResult(w, nil, err)
			return
		}
	case "":
		if r.Method == "GET" {
			list, err := viewerRows(a.db, "SELECT id,username,note,enabled FROM meridian_accounts WHERE ?=0 OR id=? ORDER BY username", []any{id, id},
				func(rows *sql.Rows, v *viewer) error { return rows.Scan(&v.ID, &v.Username, &v.Note, &v.Enabled) })
			if id > 0 && err == nil {
				if len(list) == 0 {
					a.jsonErr(w, 404, "账号不存在")
					return
				}
				a.jsonOK(w, list[0])
				return
			}
			a.viewerResult(w, list, err)
			return
		}
		if id > 0 && r.Method == "DELETE" {
			_, err = a.db.db.Exec("DELETE FROM meridian_accounts WHERE id=?", id)
			a.viewerResult(w, nil, err)
			return
		}
		if id == 0 && r.Method == "POST" || id > 0 && r.Method == "PUT" {
			a.saveViewer(w, r, id, false)
			return
		}
	case "password":
		if r.Method == "PUT" {
			a.saveViewer(w, r, id, true)
			return
		}
	}
	a.jsonErr(w, 405, "method not allowed")
}

func (a *App) saveViewer(w http.ResponseWriter, r *http.Request, id int64, reset bool) {
	var in struct {
		Username string `json:"username"`
		Note     string `json:"note"`
		Enabled  *bool  `json:"enabled"`
		Password string `json:"password"`
	}
	if decodeJSONBodyLimit(w, r, &in, 16384) != nil {
		a.jsonErr(w, 400, "输入无效")
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if !reset && (validateAdminUsername(in.Username) != nil || strings.ContainsAny(in.Username, "\r\n\x00") || len(in.Note) > 4096) {
		a.jsonErr(w, 400, "用户名或备注无效")
		return
	}
	var hash []byte
	if id == 0 || reset {
		if validateAdminPassword(in.Password) != nil {
			a.jsonErr(w, 400, "密码至少 6 个字符，最多 72 字节")
			return
		}
		var err error
		hash, err = bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if err != nil {
			a.jsonErr(w, 500, "密码处理失败")
			return
		}
	} else if in.Password != "" {
		a.jsonErr(w, 400, "请单独重置密码")
		return
	}
	var res sql.Result
	var err error
	switch {
	case reset:
		res, err = a.db.db.Exec("UPDATE meridian_accounts SET password_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", string(hash), id)
	case id == 0:
		res, err = a.db.db.Exec("INSERT INTO meridian_accounts(username,password_hash,enabled,note) VALUES(?,?,?,?)", in.Username, string(hash), in.Enabled == nil || *in.Enabled, in.Note)
		if err == nil {
			id, err = res.LastInsertId()
		}
	default:
		res, err = a.db.db.Exec("UPDATE meridian_accounts SET username=?,note=?,enabled=COALESCE(?,enabled),updated_at=CURRENT_TIMESTAMP WHERE id=?", in.Username, in.Note, in.Enabled, id)
	}
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			a.jsonErr(w, 404, "账号不存在")
			return
		}
	}
	a.viewerResult(w, map[string]int64{"id": id}, err)
}
