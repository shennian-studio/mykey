package mykey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"mykey/internal/crypto"
	"mykey/internal/store"
)

// Service 聚合 DB + root key，提供解锁后的业务操作。
type Service struct {
	DB          *store.DB
	DBPath      string
	RootKeyPath string
	RootKey     []byte // KEK-服务（来自 root.key 文件）
	kekYou      []byte // KEK-你（主密码派生），解锁后才有
	svc         *store.DB

	backupMu              sync.Mutex
	backupAutoMu          sync.Mutex
	backupLastAutoAttempt int64
}

func New(dbPath, rootKeyPath string) (*Service, error) {
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	if err := db.Init(); err != nil {
		return nil, err
	}
	rk, err := loadOrCreateRootKey(rootKeyPath)
	if err != nil {
		return nil, err
	}
	s := &Service{DB: db, DBPath: dbPath, RootKeyPath: rootKeyPath, RootKey: rk, svc: db}
	return s, nil
}

func (s *Service) Close() error { return s.DB.Close() }

func loadOrCreateRootKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		k, err := crypto.DecodeRootKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("root key 文件损坏: %w", err)
		}
		return k, nil
	}
	k, err := crypto.NewRootKey()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(crypto.EncodeRootKey(k)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Init 设置主密码（首次）。同时生成 salt + verifier（KEK-你 的验证块）。
func (s *Service) Init(password string) error {
	ok, err := s.DB.Initialized()
	if err != nil {
		return err
	}
	if ok {
		return errors.New("mykey 已初始化；如需改密码请先用旧密码解锁后执行 rotate")
	}
	salt, err := crypto.NewSalt()
	if err != nil {
		return err
	}
	kek, err := crypto.DeriveMasterKey(password, salt)
	if err != nil {
		return err
	}
	verifier, err := crypto.MakeVerifier(kek)
	if err != nil {
		return err
	}
	if err := s.DB.SetMeta("salt", crypto.PackSalt(salt)); err != nil {
		return err
	}
	if err := s.DB.SetMeta("verifier", verifier); err != nil {
		return err
	}
	s.kekYou = kek
	return nil
}

// Unlock 用主密码解锁（验证 verifier）。成功后 kekYou 就绪。
func (s *Service) Unlock(password string) error {
	packed, ok, err := s.DB.GetMeta("salt")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("mykey 未初始化，请先执行 init")
	}
	salt, _, err := crypto.UnpackSalt(packed)
	if err != nil {
		return err
	}
	kek, err := crypto.DeriveMasterKey(password, salt)
	if err != nil {
		return err
	}
	verifier, ok, err := s.DB.GetMeta("verifier")
	if err != nil {
		return err
	}
	if !ok || !crypto.VerifyKEK(kek, verifier) {
		return errors.New("主密码错误")
	}
	s.kekYou = kek
	// 首次解锁时把旧 secrets 迁移为账号文档（幂等，accounts 非空即跳过）。
	if _, err := s.MigrateSecretsToAccounts("you(migrate)"); err != nil {
		return fmt.Errorf("迁移旧密钥失败: %w", err)
	}
	return nil
}

func (s *Service) Unlocked() bool { return len(s.kekYou) == 32 }

// SetSecret 加密并存一条（kind/note/group 明文存，value 密文）。
// name 支持全名 "group/name" 形式；也可用 group 参数单独指定（参数优先）。
func (s *Service) SetSecret(actor, name, kind, note, value string) error {
	return s.SetSecretGrouped(actor, "", name, kind, "", note, value)
}

// SetSecretFields 结构化写入：站点 → 账号 → 条目。
//
//	site         站点单词（组名，如 example.com），必填，只存你给的值不拼不猜
//	accountLabel 账号标签（可空）：不填邮箱/用户名时留空，只是归属分组
//	account      登录标识原文（邮箱/用户名），无登录账号时留空
//	kind         类型词（password/apikey/token/ssh_key/cert/conn/secret）
//	name         条目名（该账号下这条东西叫什么，调用方给什么存什么）
//
// 本函数只校验站点非空并落字段，不自动生成账号、不补序号、不改条目名。
func (s *Service) SetSecretFields(actor, site, accountLabel, account, name, kind, note, value string) error {
	if site == "" {
		return errors.New("站点（组名）不能为空：请用单个单词，如 example.com")
	}
	if name == "" {
		return errors.New("条目名不能为空")
	}
	if kind == "" {
		kind = "secret"
	}
	return s.SetSecretGroupedFields(actor, site, accountLabel, account, name, kind, note, value)
}

// SetSecretGroupedFields 是结构化写入的底层实现（站点/账号标签/账号三字段一并落库）。
func (s *Service) SetSecretGroupedFields(actor, site, accountLabel, account, name, kind, note, value string) error {
	return s.setGrouped(actor, site, accountLabel, account, name, kind, note, value)
}

// NormalizeKind 把类型词收敛到规范集合，避免 api-key/apikey 混写。
func NormalizeKind(k string) string {
	switch k {
	case "", "secret":
		return "secret"
	case "password", "passwd", "pwd":
		return "password"
	case "apikey", "api_key", "api", "key":
		return "apikey"
	case "token", "pat":
		return "token"
	case "ssh_key", "sshkey", "ssh":
		return "ssh_key"
	case "cert", "certificate":
		return "cert"
	case "conn", "connection", "dsn":
		return "conn"
	default:
		return k
	}
}

func (s *Service) SetSecretGrouped(actor, group, name, kind, account, note, value string) error {
	return s.setGrouped(actor, group, "", account, name, kind, note, value)
}

func (s *Service) setGrouped(actor, group, accountLabel, account, name, kind, note, value string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	if group == "" {
		group, name = store.SplitFullName(name)
	}
	group = strings.TrimSpace(group)
	name = strings.TrimSpace(name)
	if group == "" {
		return errors.New("站点不能为空：请用 --group 站点，或 NAME 写成 站点/条目")
	}
	if strings.Contains(group, "/") {
		return errors.New("站点不能包含斜杠 /")
	}
	if name == "" {
		return errors.New("条目名不能为空")
	}
	if strings.Contains(name, "/") {
		return errors.New("条目名不能包含斜杠 /")
	}
	return s.UpsertAccountItem(actor, group, accountLabel, account, name, kind, note, value)
}

// legacyAccountExists 判断名称是否对应一个已存在的账号（文档行在，条目可能已删）。
func (s *Service) legacyAccountExists(name string) bool {
	acct, _, err := s.findAccountAndItemName(name)
	return err == nil && acct != nil
}

// GetWithYou 用主密码路径解密条目值（文档模型优先，旧表兜底）。
// 若账号文档行已存在但条目已被删除，直接返回未找到，绝不回退旧表复活已删条目。
func (s *Service) GetWithYou(name string) (string, error) {
	if !s.Unlocked() {
		return "", errors.New("未解锁")
	}
	if v, err := s.GetAccountItemValue(name, true); err == nil {
		return v, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if s.legacyAccountExists(name) {
		return "", store.ErrNotFound
	}
	sec, err := s.DB.GetSecret(name)
	if err != nil {
		return "", err
	}
	return s.decryptWith(sec, sec.Cipher, sec.WrappedYou, true)
}

// GetWithSvc 用 root key 路径解密条目值（文档模型优先，旧表兜底；AI/token 路径）。
func (s *Service) GetWithSvc(name string) (string, error) {
	if v, err := s.GetAccountItemValue(name, false); err == nil {
		return v, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if s.legacyAccountExists(name) {
		return "", store.ErrNotFound
	}
	sec, err := s.DB.GetSecret(name)
	if err != nil {
		return "", err
	}
	return s.decryptWith(sec, sec.Cipher, sec.WrappedSvc, false)
}

// ListSecretsAsFlat 兼容旧接口：返回扁平条目（文档优先；文档为空时回退旧表）。
func (s *Service) ListSecretsAsFlat(useYou bool) ([]FlatItem, error) {
	items, err := s.ListFlatItems("", "", "", false, useYou)
	if err != nil {
		return nil, err
	}
	if len(items) > 0 {
		return items, nil
	}
	secs, err := s.DB.ListSecrets()
	if err != nil {
		return nil, err
	}
	out := make([]FlatItem, 0, len(secs))
	for _, r := range secs {
		out = append(out, FlatItem{
			Site: r.Site, AccountLabel: r.AccountLabel, Email: "", Username: "",
			Name: r.Name, Kind: r.Kind, Note: r.Note,
			Version: r.Version, Pinned: r.IsPinned(),
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
		if r.Account != "" {
			if strings.Contains(r.Account, "@") {
				out[len(out)-1].Email = r.Account
			} else {
				out[len(out)-1].Username = r.Account
			}
		}
		if out[len(out)-1].Site == "" {
			out[len(out)-1].Site = r.Group
		}
	}
	sortFlat(out, "", nil, nil)
	return out, nil
}

// decryptWith 解密三件套中的一组。AAD 用条目全名+该三件套所属版本号构造；
// 历史版本归档的三件套用其自身版本号，老裸格式（无 v1 前缀）自动走无 AAD 兼容路径。
func (s *Service) decryptWith(sec *store.Secret, cipher, wrapped []byte, useYou bool) (string, error) {
	aad := crypto.BuildAAD(sec.FullName(), effectiveVersion(sec))
	kek := s.RootKey
	if useYou {
		if !s.Unlocked() {
			return "", errors.New("未解锁")
		}
		kek = s.kekYou
	}
	dek, err := crypto.UnwrapDEK(kek, wrapped, aad)
	if err != nil {
		return "", fmt.Errorf("解开 DEK 失败: %w", err)
	}
	pt, err := crypto.DecryptValue(dek, cipher, aad)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}
	return string(pt), nil
}

// effectiveVersion：老库行 version 可能为 0（加列前数据），统一当 1 处理。
func effectiveVersion(sec *store.Secret) int {
	if sec == nil || sec.Version <= 0 {
		return 1
	}
	return sec.Version
}

// AuthToken 校验只读 token：哈希比对 + 未撤销 + 未过期。
// 返回 token 记录；成功顺带更新 last_used。
func (s *Service) AuthToken(presented string) (*store.Token, error) {
	if presented == "" {
		return nil, errors.New("缺少 token")
	}
	tok, err := s.DB.FindTokenByHash(crypto.HashToken(presented))
	if err != nil {
		return nil, errors.New("token 无效")
	}
	if tok.Revoked {
		return nil, errors.New("token 已撤销")
	}
	now := crypto.NowUnix()
	if tok.ExpiresAt > 0 && tok.ExpiresAt < now {
		return nil, errors.New("token 已过期")
	}
	_ = s.DB.TouchToken(tok.ID, now)
	return tok, nil
}

// CreateReadonlyToken 签发一个只读 token（明文只返回一次）。
func (s *Service) CreateReadonlyToken(name string, ttlSeconds int64) (string, error) {
	plain, err := crypto.GenerateToken()
	if err != nil {
		return "", err
	}
	now := crypto.NowUnix()
	exp := int64(0)
	if ttlSeconds > 0 {
		exp = now + ttlSeconds
	}
	t := &store.Token{Name: name, Hash: crypto.HashToken(plain), Readonly: true, ExpiresAt: exp, CreatedAt: now}
	if _, err := s.DB.CreateToken(t); err != nil {
		return "", err
	}
	_ = s.DB.Audit("you", "token.create", name, now)
	return plain, nil
}

func (s *Service) RevokeToken(id int64) error {
	if err := s.DB.RevokeToken(id); err != nil {
		return err
	}
	return s.DB.Audit("you", "token.revoke", fmt.Sprint(id), crypto.NowUnix())
}

// ---------- 版本历史与回滚（单人版）----------

// History 列出账号文档的历史版本（倒序）。只返回该条目曾出现过的版本。
func (s *Service) History(fullName string) ([]store.SecretVersion, error) {
	vers, acct, _, err := s.AccountHistoryByItem(fullName)
	if err == nil && acct != nil {
		out := make([]store.SecretVersion, 0, len(vers))
		for _, v := range vers {
			out = append(out, store.SecretVersion{
				SecretID: acct.ID, Version: v.Version, Cipher: v.Doc,
				WrappedYou: v.WrappedYou, WrappedSvc: v.WrappedSvc,
				Action: v.Action, CreatedAt: v.CreatedAt,
			})
		}
		// 账号历史至少含当前版本（归档表在每次 save 时写入）
		if len(out) == 0 {
			out = append(out, store.SecretVersion{
				SecretID: acct.ID, Version: acctVersion(acct), Cipher: acct.Doc,
				WrappedYou: acct.WrappedYou, WrappedSvc: acct.WrappedSvc,
				Action: "set", CreatedAt: acct.UpdatedAt,
			})
		}
		return out, nil
	}
	sec, serr := s.DB.GetSecret(fullName)
	if serr != nil {
		return nil, serr
	}
	return s.DB.ListVersions(sec.ID)
}

// GetVersionValue 解密指定历史版本里该条目的值（文档优先，旧表兜底）。
func (s *Service) GetVersionValue(fullName string, version int, useYou bool) (string, error) {
	if acct, _, ferr := s.findAccountAndItemName(fullName); ferr == nil && acct != nil {
		doc, derr := s.GetAccountVersionDoc(acct, version, useYou)
		if derr != nil {
			return "", derr
		}
		parts := strings.Split(fullName, "/")
		want := parts[len(parts)-1]
		it := doc.FindItem(want)
		if it == nil {
			return "", fmt.Errorf("版本 v%d 中没有条目 %s", version, want)
		}
		return it.Value, nil
	}
	sec, err := s.DB.GetSecret(fullName)
	if err != nil {
		return "", err
	}
	// 当前版直接走主表；历史版走归档表。
	if version == effectiveVersion(sec) {
		cipher, wrapped := sec.Cipher, sec.WrappedSvc
		if useYou {
			wrapped = sec.WrappedYou
		}
		return s.decryptWith(sec, cipher, wrapped, useYou)
	}
	hv, err := s.DB.GetVersion(sec.ID, version)
	if err != nil {
		return "", fmt.Errorf("版本 v%d 不存在", version)
	}
	clone := *sec
	clone.Version = version
	wrapped := hv.WrappedSvc
	if useYou {
		wrapped = hv.WrappedYou
	}
	return s.decryptWith(&clone, hv.Cipher, wrapped, useYou)
}

// Rollback 把指定历史版本的值恢复为当前值（生成新版本，action=rollback，审计可追）。
// 恢复走重新加密路径（新 DEK、新版本 AAD），不直接搬密文——保证版本连续且防替换。
func (s *Service) Rollback(actor, fullName string, toVersion int) (int, error) {
	if _, _, acct, ferr := s.findItem(fullName, true); ferr == nil && acct != nil {
		return s.RollbackDocItem(actor, fullName, toVersion)
	}
	if acct, _, ferr := s.findAccountAndItemName(fullName); ferr == nil && acct != nil {
		return s.RollbackDocItem(actor, fullName, toVersion)
	}
	val, err := s.GetVersionValue(fullName, toVersion, true)
	if err != nil {
		return 0, err
	}
	sec, err := s.DB.GetSecret(fullName)
	if err != nil {
		return 0, err
	}
	if err := s.SetSecretGrouped(actor, sec.Group, sec.Name, sec.Kind, sec.Account, sec.Note, val); err != nil {
		return 0, err
	}
	// SetSecretGrouped 已把本次写入记为普通 set；再补一条 rollback 审计指向源版本。
	target := fmt.Sprintf("%s@v%d", sec.FullName(), toVersion)
	_ = s.DB.Audit(actor, "rollback", target, crypto.NowUnix())
	updated, err := s.DB.GetSecret(fullName)
	if err != nil {
		return 0, err
	}
	return effectiveVersion(updated), nil
}
