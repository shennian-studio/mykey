package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// Account 一份账号文档在库中的一行：doc 为 AES-GCM 加密后的完整账号 JSON。
// 站点/账号标签只作为明文索引列便于列表与树渲染；登录标识(email/username)只在加密 JSON 内。
type Account struct {
	ID           int64
	Site         string // 站点单词（索引，明文）
	AccountLabel string // 账号标签（索引，明文；可空）
	Doc          []byte // 加密后的账号 JSON 明文经 AES-GCM（见 service 层）
	WrappedYou   []byte
	WrappedSvc   []byte
	Version      int
	Pinned       int
	CreatedAt    int64
	UpdatedAt    int64
}

func (a *Account) IsPinned() bool { return a.Pinned != 0 }

// AccountVersion 一份账号文档某个历史版本的归档三件套。
type AccountVersion struct {
	AccountID  int64
	Version    int
	Doc        []byte
	WrappedYou []byte
	WrappedSvc []byte
	Action     string
	CreatedAt  int64
}

func (d *DB) CreateAccount(a *Account) (int64, error) {
	res, err := d.sql.Exec(
		`INSERT INTO accounts(site,account_label,doc,wrapped_you,wrapped_svc,version,pinned,created_at,updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		a.Site, a.AccountLabel, a.Doc, a.WrappedYou, a.WrappedSvc, a.Version, a.Pinned, a.CreatedAt, a.UpdatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) UpdateAccount(a *Account) error {
	_, err := d.sql.Exec(
		`UPDATE accounts SET site=?,account_label=?,doc=?,wrapped_you=?,wrapped_svc=?,version=?,pinned=?,updated_at=? WHERE id=?`,
		a.Site, a.AccountLabel, a.Doc, a.WrappedYou, a.WrappedSvc, a.Version, a.Pinned, a.UpdatedAt, a.ID)
	return err
}

func (d *DB) GetAccountBySiteLabel(site, label string) (*Account, error) {
	var a Account
	err := d.sql.QueryRow(
		`SELECT id,site,account_label,doc,wrapped_you,wrapped_svc,version,pinned,created_at,updated_at
		 FROM accounts WHERE site=? AND account_label=?`, site, label).
		Scan(&a.ID, &a.Site, &a.AccountLabel, &a.Doc, &a.WrappedYou, &a.WrappedSvc, &a.Version, &a.Pinned, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (d *DB) GetAccountByID(id int64) (*Account, error) {
	var a Account
	err := d.sql.QueryRow(
		`SELECT id,site,account_label,doc,wrapped_you,wrapped_svc,version,pinned,created_at,updated_at
		 FROM accounts WHERE id=?`, id).
		Scan(&a.ID, &a.Site, &a.AccountLabel, &a.Doc, &a.WrappedYou, &a.WrappedSvc, &a.Version, &a.Pinned, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListAccounts 全量账号（不含解密，排序与旧列表一致：收藏优先、站点、账号标签）。
func (d *DB) ListAccounts() ([]Account, error) {
	rows, err := d.sql.Query(
		`SELECT id,site,account_label,doc,wrapped_you,wrapped_svc,version,pinned,created_at,updated_at
		 FROM accounts ORDER BY pinned DESC, site, account_label`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		if err := rows.Scan(&a.ID, &a.Site, &a.AccountLabel, &a.Doc, &a.WrappedYou, &a.WrappedSvc, &a.Version, &a.Pinned, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) DeleteAccount(id int64) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM account_versions WHERE account_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM accounts WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) ArchiveAccountVersion(v *AccountVersion) error {
	_, err := d.sql.Exec(
		`INSERT INTO account_versions(account_id,version,doc,wrapped_you,wrapped_svc,action,created_at)
		 VALUES(?,?,?,?,?,?,?)
		 ON CONFLICT(account_id,version) DO UPDATE SET doc=excluded.doc,
		   wrapped_you=excluded.wrapped_you,wrapped_svc=excluded.wrapped_svc,
		   action=excluded.action,created_at=excluded.created_at`,
		v.AccountID, v.Version, v.Doc, v.WrappedYou, v.WrappedSvc, v.Action, v.CreatedAt)
	return err
}

func (d *DB) GetAccountVersion(accountID int64, version int) (*AccountVersion, error) {
	var v AccountVersion
	err := d.sql.QueryRow(
		`SELECT account_id,version,doc,wrapped_you,wrapped_svc,action,created_at
		 FROM account_versions WHERE account_id=? AND version=?`, accountID, version).
		Scan(&v.AccountID, &v.Version, &v.Doc, &v.WrappedYou, &v.WrappedSvc, &v.Action, &v.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (d *DB) ListAccountVersions(accountID int64) ([]AccountVersion, error) {
	rows, err := d.sql.Query(
		`SELECT account_id,version,doc,wrapped_you,wrapped_svc,action,created_at
		 FROM account_versions WHERE account_id=? ORDER BY version DESC`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccountVersion
	for rows.Next() {
		var v AccountVersion
		if err := rows.Scan(&v.AccountID, &v.Version, &v.Doc, &v.WrappedYou, &v.WrappedSvc, &v.Action, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

var _ = fmt.Sprintf

// ListAccountIndex 列表索引：只取明文索引列，不取 doc 密文。
func (d *DB) ListAccountIndex() ([]Account, error) {
	rows, err := d.sql.Query(
		`SELECT id,site,account_label,version,pinned,created_at,updated_at FROM accounts
		 ORDER BY pinned DESC, site, account_label`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		if err := rows.Scan(&a.ID, &a.Site, &a.AccountLabel, &a.Version, &a.Pinned, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountAccountsBySite 站点计数（边栏树用，明文索引，不解密）。
func (d *DB) CountAccountsBySite() (map[string]int, error) {
	rows, err := d.sql.Query(`SELECT site, COUNT(*) FROM accounts GROUP BY site`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[s] = n
	}
	return out, rows.Err()
}
