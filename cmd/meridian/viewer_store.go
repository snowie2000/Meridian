package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"
)

// Keep revocation in SQLite so imports, Telegram and panel edits share the same rules.
const viewerSchema = `
CREATE TABLE IF NOT EXISTS meridian_accounts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1,
 note TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_site_account_pair ON site_accounts(site_id,id);
CREATE TABLE IF NOT EXISTS account_mappings (
 viewer_id INTEGER NOT NULL REFERENCES meridian_accounts(id) ON DELETE CASCADE,
 site_id INTEGER NOT NULL,
 account_id INTEGER NOT NULL,
 PRIMARY KEY(viewer_id,site_id),
 FOREIGN KEY(site_id,account_id) REFERENCES site_accounts(site_id,id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mapped_sessions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 viewer_id INTEGER NOT NULL,
 site_id INTEGER NOT NULL,
 token_hash TEXT NOT NULL UNIQUE,
 upstream_cipher TEXT NOT NULL,
 user_id TEXT NOT NULL,
 device TEXT NOT NULL,
 device_id TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 last_active TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(viewer_id,site_id) REFERENCES account_mappings(viewer_id,site_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_session_viewer ON mapped_sessions(viewer_id,site_id);
CREATE TRIGGER IF NOT EXISTS revoke_viewer AFTER UPDATE ON meridian_accounts
 WHEN NEW.enabled=0 OR NEW.password_hash<>OLD.password_hash OR NEW.username<>OLD.username
 BEGIN DELETE FROM mapped_sessions WHERE viewer_id=OLD.id; END;
CREATE TRIGGER IF NOT EXISTS revoke_assignment AFTER UPDATE OF account_id ON account_mappings
 WHEN NEW.account_id<>OLD.account_id
 BEGIN DELETE FROM mapped_sessions WHERE viewer_id=OLD.viewer_id AND site_id=OLD.site_id; END;
CREATE TRIGGER IF NOT EXISTS revoke_upstream AFTER UPDATE OF password_ciphertext,username ON site_accounts
 WHEN NEW.password_ciphertext<>OLD.password_ciphertext OR NEW.username<>OLD.username
 BEGIN
 DELETE FROM mapped_sessions WHERE site_id=OLD.site_id AND viewer_id IN
 (SELECT viewer_id FROM account_mappings WHERE account_id=OLD.id);
 DELETE FROM account_mappings WHERE account_id=OLD.id AND (NEW.password_ciphertext='' OR trim(NEW.username)='');
 END;
CREATE TRIGGER IF NOT EXISTS revoke_site_mapping AFTER UPDATE OF account_mapping_enabled,target_url ON sites
 WHEN NEW.account_mapping_enabled=0 OR NEW.target_url<>OLD.target_url
 BEGIN DELETE FROM mapped_sessions WHERE site_id=OLD.id; END;
CREATE TRIGGER IF NOT EXISTS protect_last_account BEFORE DELETE ON site_accounts
 WHEN EXISTS(SELECT 1 FROM sites WHERE id=OLD.site_id AND account_mapping_enabled=1)
 AND NOT EXISTS(SELECT 1 FROM site_accounts WHERE site_id=OLD.site_id AND id<>OLD.id AND trim(username)<>'' AND password_ciphertext<>'')
 BEGIN SELECT RAISE(ABORT,'请先关闭账号映射或添加其他可用账号'); END;
CREATE TRIGGER IF NOT EXISTS protect_last_password BEFORE UPDATE OF password_ciphertext,username ON site_accounts
 WHEN (NEW.password_ciphertext='' OR trim(NEW.username)='')
 AND EXISTS(SELECT 1 FROM sites WHERE id=OLD.site_id AND account_mapping_enabled=1)
 AND NOT EXISTS(SELECT 1 FROM site_accounts WHERE site_id=OLD.site_id AND id<>OLD.id AND trim(username)<>'' AND password_ciphertext<>'')
 BEGIN SELECT RAISE(ABORT,'请先关闭账号映射或添加其他可用账号'); END;
`

type viewerPolicy struct {
	Enabled bool `json:"account_mapping_enabled"`
	Direct  bool `json:"allow_direct_emby_login"`
}

type viewerStore struct {
	policies sync.Map // site ID -> viewerPolicy, only enabled sites
	limiter  *loginRateLimiter
	mu       sync.Mutex
}

func (d *DB) loadViewerPolicies() error {
	d.viewers.limiter = newLoginRateLimiter()
	rows, err := d.db.Query("SELECT id,allow_direct_emby_login FROM sites WHERE account_mapping_enabled=1")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var direct bool
		if err = rows.Scan(&id, &direct); err != nil {
			return err
		}
		d.viewers.policies.Store(id, viewerPolicy{true, direct})
	}
	return rows.Err()
}

func (d *DB) viewerPolicy(id int64) viewerPolicy {
	if d == nil {
		return viewerPolicy{}
	}
	p, _ := d.viewers.policies.Load(id)
	v, _ := p.(viewerPolicy)
	return v
}

func (d *DB) setViewerPolicy(id int64, p viewerPolicy) error {
	d.viewers.mu.Lock()
	defer d.viewers.mu.Unlock()
	if !p.Enabled {
		p.Direct = false
	}
	if p.Enabled && jwtSecretEphemeral && !meridianSecretKeyConfigured {
		return errors.New("请先配置持久的 MERIDIAN_SECRET_KEY 或 JWT_SECRET")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if p.Enabled {
		rows, err := tx.Query("SELECT password_ciphertext FROM site_accounts WHERE site_id=? AND trim(username)<>'' AND password_ciphertext<>''", id)
		if err != nil {
			return err
		}
		usable := false
		for rows.Next() {
			var cipher string
			if err := rows.Scan(&cipher); err != nil {
				rows.Close()
				return err
			}
			if pw, err := decryptSiteAccountSecret(cipher); err == nil && pw != "" {
				usable = true
				break
			}
		}
		rows.Close()
		if !usable {
			return errors.New("请先添加包含用户名和密码的 Emby 账号")
		}
	}
	res, err := tx.Exec("UPDATE sites SET account_mapping_enabled=?,allow_direct_emby_login=? WHERE id=?", p.Enabled, p.Direct, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return sql.ErrNoRows
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if p.Enabled {
		d.viewers.policies.Store(id, p)
	} else {
		d.viewers.policies.Delete(id)
	}
	return nil
}

type viewerAssignment struct {
	Viewer  int64 `json:"viewer_id"`
	Site    int64 `json:"site_id"`
	Account int64 `json:"account_id"`
}

func (d *DB) assignViewer(m viewerAssignment) error {
	if m.Account == 0 {
		_, err := d.db.Exec("DELETE FROM account_mappings WHERE site_id=? AND viewer_id=?", m.Site, m.Viewer)
		return err
	}
	account, err := d.getSiteAccount(m.Site, m.Account)
	if err != nil {
		return err
	}
	if pw, err := decryptSiteAccountSecret(account.PasswordCiphertext); err != nil || pw == "" || strings.TrimSpace(account.Username) == "" {
		return errors.New("账号需要用户名和密码")
	}
	res, err := d.db.Exec(`INSERT INTO account_mappings(viewer_id,site_id,account_id)
 SELECT ?,site_id,id FROM site_accounts WHERE site_id=? AND id=? AND username=? AND password_ciphertext=?
 ON CONFLICT(viewer_id,site_id) DO UPDATE SET account_id=excluded.account_id`, m.Viewer, m.Site, m.Account, account.Username, account.PasswordCiphertext)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) monitorViewer(ctx context.Context, cancel context.CancelFunc, id int64) {
	timer := time.AfterFunc(time.Second, func() { d.watchViewer(ctx, cancel, id) })
	context.AfterFunc(ctx, func() { timer.Stop() })
}

// Recheck long-lived streams and hijacked sockets even if another writer revoked access.
func (d *DB) watchViewer(ctx context.Context, cancel context.CancelFunc, id int64) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			var ok int
			if d.db.QueryRowContext(ctx, "SELECT 1 FROM mapped_sessions WHERE id=?", id).Scan(&ok) != nil {
				cancel()
				return
			}
		}
	}
}
