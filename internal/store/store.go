package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

// DB 是 mykey 的 SQLite 存储（只存密文，不存明文）。
type DB struct {
	sql *sql.DB
}

func Open(path string) (*DB, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// 单进程场景：用回滚日志（DELETE）而非 WAL，避免多进程复检把旧帧盖回主库。
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite 写串行，避免 busy
	if err := db.Ping(); err != nil {
		return nil, err
	}
	return &DB{sql: db}, nil
}

func (d *DB) Close() error { return d.sql.Close() }

// Checkpoint 把 WAL 落盘到主库（备份/恢复前用，避免拷到旧主库丢未落盘写）。
// 非 WAL 模式（回滚日志）主库文件始终最新，无需落盘，直接返回成功。
func (d *DB) Checkpoint() (bool, error) {
	var mode string
	if err := d.sql.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		return false, err
	}
	if !strings.EqualFold(mode, "wal") {
		return false, nil
	}
	var pages, ckpt string
	// PRAGMA wal_checkpoint(TRUNCATE) 返回 busy, log pages, checkpointed pages
	err := d.sql.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&mode, &pages, &ckpt)
	if err != nil {
		return false, err
	}
	return mode != "", nil
}

// Init 建表（幂等）。
func (d *DB) Init() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS meta (
			key   TEXT PRIMARY KEY,
			value BLOB NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS secrets (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			name       TEXT NOT NULL,
			group_name TEXT NOT NULL DEFAULT '',
			kind       TEXT NOT NULL DEFAULT 'secret',
			site       TEXT NOT NULL DEFAULT '',
			account_label TEXT NOT NULL DEFAULT '',
			account    TEXT NOT NULL DEFAULT '',
			note       TEXT NOT NULL DEFAULT '',
			ciphertext BLOB NOT NULL,
			wrapped_you   BLOB NOT NULL,
			wrapped_svc   BLOB NOT NULL,
			version    INTEGER NOT NULL DEFAULT 1,
			pinned     INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(group_name, name)
		)`,
		`CREATE TABLE IF NOT EXISTS secret_versions (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			secret_id  INTEGER NOT NULL,
			version    INTEGER NOT NULL,
			ciphertext BLOB NOT NULL,
			wrapped_you   BLOB NOT NULL,
			wrapped_svc   BLOB NOT NULL,
			action     TEXT NOT NULL DEFAULT 'set',
			created_at INTEGER NOT NULL,
			UNIQUE(secret_id, version)
		)`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			name       TEXT NOT NULL,
			token_hash BLOB NOT NULL UNIQUE,
			readonly   INTEGER NOT NULL DEFAULT 1,
			expires_at INTEGER NOT NULL DEFAULT 0,
			revoked    INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			last_used_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS accounts (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			site          TEXT NOT NULL DEFAULT '',
			account_label TEXT NOT NULL DEFAULT '',
			doc           BLOB NOT NULL,
			wrapped_you   BLOB NOT NULL,
			wrapped_svc   BLOB NOT NULL,
			version       INTEGER NOT NULL DEFAULT 1,
			pinned        INTEGER NOT NULL DEFAULT 0,
			created_at    INTEGER NOT NULL,
			updated_at    INTEGER NOT NULL,
			UNIQUE(site, account_label)
		)`,
		`CREATE TABLE IF NOT EXISTS account_versions (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			account_id    INTEGER NOT NULL,
			version       INTEGER NOT NULL,
			doc           BLOB NOT NULL,
			wrapped_you   BLOB NOT NULL,
			wrapped_svc   BLOB NOT NULL,
			action        TEXT NOT NULL DEFAULT 'set',
			created_at    INTEGER NOT NULL,
			UNIQUE(account_id, version)
		)`,
		`CREATE TABLE IF NOT EXISTS audit (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			actor      TEXT NOT NULL,
			action     TEXT NOT NULL,
			target     TEXT NOT NULL DEFAULT '',
			detail     TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
	}
	for _, s := range stmts {
		if _, err := d.sql.Exec(s); err != nil {
			return err
		}
	}
	// 旧库迁移：若 secrets 缺 group_name / version 列则补上（新库已含，忽略报错）。
	_, _ = d.sql.Exec(`ALTER TABLE secrets ADD COLUMN group_name TEXT NOT NULL DEFAULT ''`)
	_, _ = d.sql.Exec(`ALTER TABLE secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1`)
	_, _ = d.sql.Exec(`ALTER TABLE secrets ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0`)
	_, _ = d.sql.Exec(`ALTER TABLE secrets ADD COLUMN account TEXT NOT NULL DEFAULT ''`)
	_, _ = d.sql.Exec(`ALTER TABLE secrets ADD COLUMN site TEXT NOT NULL DEFAULT ''`)
	_, _ = d.sql.Exec(`ALTER TABLE secrets ADD COLUMN account_label TEXT NOT NULL DEFAULT ''`)
	_, _ = d.sql.Exec(`ALTER TABLE audit ADD COLUMN detail TEXT NOT NULL DEFAULT ''`)
	// 旧数据 site 回填已在发布脚本完成；此处只兜底空 site（新行写入时由服务层填）
	return nil
}

// ---------- meta ----------

func (d *DB) GetMeta(key string) ([]byte, bool, error) {
	var v []byte
	err := d.sql.QueryRow(`SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return v, err == nil, err
}

func (d *DB) SetMeta(key string, value []byte) error {
	_, err := d.sql.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (d *DB) DeleteMeta(key string) error {
	_, err := d.sql.Exec(`DELETE FROM meta WHERE key=?`, key)
	return err
}

func (d *DB) Initialized() (bool, error) {
	_, ok, err := d.GetMeta("salt")
	return ok, err
}

// ---------- secrets ----------

type Secret struct {
	ID           int64
	Name         string
	Group        string // 分组（项目/环境，如 cloudflare/prod），空=未分组
	Kind         string // 类型：password/apikey/token/ssh_key/cert/conn/secret
	Site         string // 站点（单词，如 github）；结构：站点 → 账号 → 条目
	AccountLabel string // 账号标签：可空（不填邮箱/用户名时留空），只是归属分组标签
	Account      string // 登录标识原文（邮箱/用户名），无登录账号时留空（旧列，兼容保留）
	Note         string
	Cipher       []byte
	WrappedYou   []byte
	WrappedSvc   []byte
	Version      int // 当前版本号（每次修改 +1，从 1 起）
	Pinned       int
	CreatedAt    int64
	UpdatedAt    int64
}

// FullName 组内全名：group 为空时就是 name，否则 group/name。
func (s *Secret) FullName() string {
	if s.Group == "" {
		return s.Name
	}
	return s.Group + "/" + s.Name
}

func (d *DB) UpsertSecret(s *Secret) error {
	_, err := d.sql.Exec(
		`INSERT INTO secrets(name,group_name,kind,site,account_label,account,note,ciphertext,wrapped_you,wrapped_svc,version,created_at,updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(group_name,name) DO UPDATE SET kind=excluded.kind,site=excluded.site,account_label=excluded.account_label,account=excluded.account,note=excluded.note,
		   ciphertext=excluded.ciphertext,wrapped_you=excluded.wrapped_you,
		   wrapped_svc=excluded.wrapped_svc,version=excluded.version,updated_at=excluded.updated_at`,
		s.Name, s.Group, s.Kind, s.Site, s.AccountLabel, s.Account, s.Note, s.Cipher, s.WrappedYou, s.WrappedSvc, s.Version, s.CreatedAt, s.UpdatedAt)
	return err
}

func (d *DB) GetSecretByGroup(group, name string) (*Secret, error) {
	var s Secret
	err := d.sql.QueryRow(
		`SELECT id,name,group_name,kind,site,account_label,account,note,ciphertext,wrapped_you,wrapped_svc,version,pinned,created_at,updated_at
		 FROM secrets WHERE group_name=? AND name=?`, group, name).
		Scan(&s.ID, &s.Name, &s.Group, &s.Kind, &s.Site, &s.AccountLabel, &s.Account, &s.Note, &s.Cipher, &s.WrappedYou, &s.WrappedSvc, &s.Version, &s.Pinned, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &s, err
}

// GetSecret 按全名取：含 "/" 时拆组，否则全名匹配（兼容旧调用：只给 name 时找未分组的精确行，不做模糊）。
func (d *DB) GetSecret(full string) (*Secret, error) {
	g, n := SplitFullName(full)
	return d.GetSecretByGroup(g, n)
}

// SplitFullName 把 "group/name" 拆成 (group, name)；无斜杠则组为空。
// 按最后一个斜杠拆：分组本身可含层级（如 cloudflare/prod），名称是最后一段。
func SplitFullName(full string) (group, name string) {
	if i := strings.LastIndex(full, "/"); i >= 0 {
		return full[:i], full[i+1:]
	}
	return "", full
}

func (d *DB) ListSecrets() ([]Secret, error) {
	return d.listSecrets(false)
}

// ListSecretsWithCiphertext 返回包含密文三件套的旧表行，仅供迁移到账号文档使用。
// 普通列表只取元信息，避免不必要的密文读取。
func (d *DB) ListSecretsWithCiphertext() ([]Secret, error) {
	return d.listSecrets(true)
}

// CountSecrets 返回旧表记录数。
func (d *DB) CountSecrets() (int, error) {
	var n int
	err := d.sql.QueryRow(`SELECT COUNT(*) FROM secrets`).Scan(&n)
	return n, err
}

func (d *DB) listSecrets(withCiphertext bool) ([]Secret, error) {
	query := `SELECT id,name,group_name,kind,site,account_label,account,note,version,pinned,created_at,updated_at FROM secrets ORDER BY pinned DESC, group_name, name`
	if withCiphertext {
		query = `SELECT id,name,group_name,kind,site,account_label,account,note,ciphertext,wrapped_you,wrapped_svc,version,pinned,created_at,updated_at FROM secrets ORDER BY pinned DESC, group_name, name`
	}
	rows, err := d.sql.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Secret
	for rows.Next() {
		var s Secret
		if withCiphertext {
			if err := rows.Scan(&s.ID, &s.Name, &s.Group, &s.Kind, &s.Site, &s.AccountLabel, &s.Account, &s.Note, &s.Cipher, &s.WrappedYou, &s.WrappedSvc, &s.Version, &s.Pinned, &s.CreatedAt, &s.UpdatedAt); err != nil {
				return nil, err
			}
		} else {
			if err := rows.Scan(&s.ID, &s.Name, &s.Group, &s.Kind, &s.Site, &s.AccountLabel, &s.Account, &s.Note, &s.Version, &s.Pinned, &s.CreatedAt, &s.UpdatedAt); err != nil {
				return nil, err
			}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListPage 分页查询；q 非空时按 name/group/note 做大小写不敏感的子串匹配。
// 返回本页数据、过滤后总数、以及各分组在全量过滤结果中的计数。
func (d *DB) ListPage(q, sort string, limit, offset int) ([]Secret, int, map[string]int, error) {
	return d.ListPageFiltered(q, sort, "", false, limit, offset)
}

// ListPageFiltered 在 ListPage 基础上支持分组前缀筛选与仅收藏筛选。
func (d *DB) ListPageFiltered(q, sort, group string, pinnedOnly bool, limit, offset int) ([]Secret, int, map[string]int, error) {
	q = strings.TrimSpace(q)
	orderBy := "pinned DESC, site, account_label, name"
	switch sort {
	case "updated":
		orderBy = "pinned DESC, updated_at DESC, name"
	case "created":
		orderBy = "pinned DESC, created_at DESC, name"
	case "name":
		orderBy = "pinned DESC, name"
	}
	var conds []string
	where, args := "", []any{}
	if q != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q))
		like := "%" + esc + "%"
		where = ` WHERE lower(name) LIKE ? ESCAPE '\' OR lower(group_name) LIKE ? ESCAPE '\' OR lower(site) LIKE ? ESCAPE '\' OR lower(account_label) LIKE ? ESCAPE '\' OR lower(account) LIKE ? ESCAPE '\' OR lower(note) LIKE ? ESCAPE '\'`
		args = append(args, like, like, like, like, like, like)
	}
	if strings.TrimSpace(group) != "" {
		escG := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(group)
		conds = append(conds, `(group_name = ? OR group_name LIKE ? ESCAPE '\')`)
		args = append(args, group, escG+"/%")
	}
	if pinnedOnly {
		conds = append(conds, `pinned != 0`)
	}
	if len(conds) > 0 {
		if strings.TrimSpace(q) != "" {
			// q 已写进 where（带前导 WHERE），把新条件以 AND 追加
			where = where + " AND " + strings.Join(conds, " AND ")
		} else {
			where = " WHERE " + strings.Join(conds, " AND ")
		}
	}
	var total int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM secrets`+where, args...).Scan(&total); err != nil {
		return nil, 0, nil, err
	}
	// 边栏树计数：全量分组（只跟随搜索词 q，不跟随 group/pinned 筛选），
	// 否则选一个组后边栏会只剩该组、其他组像消失了一样。
	counts := map[string]int{}
	{
		treeWhere, treeArgs := "", []any{}
		if q != "" {
			esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q))
			like := "%" + esc + "%"
			treeWhere = ` WHERE lower(name) LIKE ? ESCAPE '\' OR lower(group_name) LIKE ? ESCAPE '\' OR lower(site) LIKE ? ESCAPE '\' OR lower(account_label) LIKE ? ESCAPE '\' OR lower(account) LIKE ? ESCAPE '\' OR lower(note) LIKE ? ESCAPE '\'`
			treeArgs = append(treeArgs, like, like, like, like, like, like)
		}
		rows, err := d.sql.Query(`SELECT CASE WHEN site='' THEN group_name ELSE site END AS sk, COUNT(*) FROM secrets`+treeWhere+` GROUP BY sk`, treeArgs...)
		if err != nil {
			return nil, 0, nil, err
		}
		for rows.Next() {
			var g string
			var n int
			if err := rows.Scan(&g, &n); err != nil {
				rows.Close()
				return nil, 0, nil, err
			}
			counts[g] = n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, 0, nil, err
		}
	}
	args2 := append(append([]any{}, args...), limit, offset)
	rows, err := d.sql.Query(`SELECT id,name,group_name,kind,site,account_label,account,note,version,pinned,created_at,updated_at FROM secrets`+where+` ORDER BY `+orderBy+` LIMIT ? OFFSET ?`, args2...)
	if err != nil {
		return nil, 0, nil, err
	}
	defer rows.Close()
	var out []Secret
	for rows.Next() {
		var s Secret
		if err := rows.Scan(&s.ID, &s.Name, &s.Group, &s.Kind, &s.Site, &s.AccountLabel, &s.Account, &s.Note, &s.Version, &s.Pinned, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, 0, nil, err
		}
		out = append(out, s)
	}
	return out, total, counts, rows.Err()
}

// IsPinned 是否已收藏。
func (s *Secret) IsPinned() bool { return s.Pinned != 0 }

// SetPinned 切换收藏状态（按全名更新 pinned 列）。
func (d *DB) SetPinned(full string, pinned bool) error {
	g, n := SplitFullName(full)
	v := 0
	if pinned {
		v = 1
	}
	_, err := d.sql.Exec(`UPDATE secrets SET pinned=? WHERE group_name=? AND name=?`, v, g, n)
	return err
}

func (d *DB) DeleteSecret(full string) (bool, error) {
	g, n := SplitFullName(full)
	sec, err := d.GetSecretByGroup(g, n)
	if err != nil {
		return false, nil
	}
	// 先删版本归档，再删主行（单人版无外键级联，手删保证干净）。
	if _, err := d.sql.Exec(`DELETE FROM secret_versions WHERE secret_id=?`, sec.ID); err != nil {
		return false, err
	}
	res, err := d.sql.Exec(`DELETE FROM secrets WHERE id=?`, sec.ID)
	if err != nil {
		return false, err
	}
	nrows, _ := res.RowsAffected()
	return nrows > 0, nil
}

// ---------- secret versions（历史版本归档，单人版固定）----------

type SecretVersion struct {
	SecretID   int64
	Version    int
	Cipher     []byte
	WrappedYou []byte
	WrappedSvc []byte
	Action     string // set / rollback
	CreatedAt  int64
}

// ArchiveVersion 归档一版密文三件套（幂等 upsert）。
func (d *DB) ArchiveVersion(v *SecretVersion) error {
	_, err := d.sql.Exec(
		`INSERT INTO secret_versions(secret_id,version,ciphertext,wrapped_you,wrapped_svc,action,created_at)
		 VALUES(?,?,?,?,?,?,?)
		 ON CONFLICT(secret_id,version) DO UPDATE SET ciphertext=excluded.ciphertext,
		   wrapped_you=excluded.wrapped_you,wrapped_svc=excluded.wrapped_svc,
		   action=excluded.action,created_at=excluded.created_at`,
		v.SecretID, v.Version, v.Cipher, v.WrappedYou, v.WrappedSvc, v.Action, v.CreatedAt)
	return err
}

// GetVersion 取指定版本密文三件套。
func (d *DB) GetVersion(secretID int64, version int) (*SecretVersion, error) {
	var v SecretVersion
	err := d.sql.QueryRow(
		`SELECT secret_id,version,ciphertext,wrapped_you,wrapped_svc,action,created_at
		 FROM secret_versions WHERE secret_id=? AND version=?`, secretID, version).
		Scan(&v.SecretID, &v.Version, &v.Cipher, &v.WrappedYou, &v.WrappedSvc, &v.Action, &v.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &v, err
}

// ListVersions 列版本元信息（version 倒序，不含密文）。
func (d *DB) ListVersions(secretID int64) ([]SecretVersion, error) {
	rows, err := d.sql.Query(
		`SELECT secret_id,version,action,created_at FROM secret_versions WHERE secret_id=? ORDER BY version DESC`, secretID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretVersion
	for rows.Next() {
		var v SecretVersion
		if err := rows.Scan(&v.SecretID, &v.Version, &v.Action, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------- tokens ----------

type Token struct {
	ID        int64
	Name      string
	Hash      []byte
	Readonly  bool
	ExpiresAt int64
	Revoked   bool
	CreatedAt int64
	LastUsed  int64
}

func (d *DB) CreateToken(t *Token) (int64, error) {
	res, err := d.sql.Exec(
		`INSERT INTO tokens(name,token_hash,readonly,expires_at,created_at) VALUES(?,?,?,?,?)`,
		t.Name, t.Hash, boolToInt(t.Readonly), t.ExpiresAt, t.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) FindTokenByHash(hash []byte) (*Token, error) {
	var t Token
	var ro, rev int
	err := d.sql.QueryRow(
		`SELECT id,name,token_hash,readonly,expires_at,revoked,created_at,last_used_at
		 FROM tokens WHERE token_hash=?`, hash).
		Scan(&t.ID, &t.Name, &t.Hash, &ro, &t.ExpiresAt, &rev, &t.CreatedAt, &t.LastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Readonly = ro != 0
	t.Revoked = rev != 0
	return &t, nil
}

func (d *DB) ListTokens() ([]Token, error) {
	rows, err := d.sql.Query(
		`SELECT id,name,readonly,expires_at,revoked,created_at,last_used_at FROM tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var ro, rev int
		if err := rows.Scan(&t.ID, &t.Name, &ro, &t.ExpiresAt, &rev, &t.CreatedAt, &t.LastUsed); err != nil {
			return nil, err
		}
		t.Readonly = ro != 0
		t.Revoked = rev != 0
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) RevokeToken(id int64) error {
	_, err := d.sql.Exec(`UPDATE tokens SET revoked=1 WHERE id=?`, id)
	return err
}

func (d *DB) TouchToken(id int64, ts int64) error {
	_, err := d.sql.Exec(`UPDATE tokens SET last_used_at=? WHERE id=?`, ts, id)
	return err
}

// ---------- audit ----------

const auditDefaultMax = 5000

func (d *DB) Audit(actor, action, target string, ts int64) error {
	return d.AuditWith(actor, action, target, "", ts)
}

// AuditWith 记一条审计（含变更摘要 detail）；写入后按上限修剪最旧记录，防无限增长。
func (d *DB) AuditWith(actor, action, target, detail string, ts int64) error {
	_, err := d.sql.Exec(`INSERT INTO audit(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, actor, action, target, detail, ts)
	if err != nil {
		return err
	}
	_ = d.pruneAudit()
	return nil
}

// AuditMax 返回审计保留上限（meta audit_max，默认 5000）。
func (d *DB) AuditMax() int {
	v, ok, _ := d.GetMeta("audit_max")
	if !ok {
		return auditDefaultMax
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(v)))
	if err != nil || n < 100 || n > 100000 {
		return auditDefaultMax
	}
	return n
}

// pruneAudit 只留最近 max 条，删更旧的。
func (d *DB) pruneAudit() error {
	max := d.AuditMax()
	var total int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&total); err != nil {
		return err
	}
	if total <= max {
		return nil
	}
	_, err := d.sql.Exec(`DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT ?)`, max)
	return err
}

type AuditEntry struct {
	ID        int64  `json:"id"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Detail    string `json:"detail"`
	CreatedAt int64  `json:"created_at"`
}

func (d *DB) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.sql.Query(
		`SELECT id,actor,action,target,detail,created_at FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.Actor, &a.Action, &a.Target, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAuditFiltered 按 操作者/动作/关键字 过滤 + 分页；返回 (本页条目, 过滤后总数)。
func (d *DB) ListAuditFiltered(actor, action, q string, limit, offset int) ([]AuditEntry, int, error) {
	where := " WHERE (1=1)"
	args := []any{}
	if actor != "" {
		where += " AND actor=?"
		args = append(args, actor)
	}
	if action != "" {
		where += " AND action=?"
		args = append(args, action)
	}
	if q != "" {
		where += " AND (target LIKE ? OR detail LIKE ? OR actor LIKE ?)"
		kw := "%" + q + "%"
		args = append(args, kw, kw, kw)
	}
	var total int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM audit`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := d.sql.Query(`SELECT id,actor,action,target,detail,created_at FROM audit`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.Actor, &a.Action, &a.Target, &a.Detail, &a.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

var ErrNotFound = errors.New("not found")

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func fmtErr(format string, args ...any) error { return fmt.Errorf(format, args...) }
