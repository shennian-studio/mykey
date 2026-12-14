package mykey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	return nil
}

func (s *Service) Unlocked() bool { return len(s.kekYou) == 32 }

// SetSecret 加密并存一条（kind/note/group 明文存，value 密文）。
// name 支持全名 "group/name" 形式；也可用 group 参数单独指定（参数优先）。
func (s *Service) SetSecret(actor, name, kind, note, value string) error {
	return s.SetSecretGrouped(actor, "", name, kind, "", note, value)
}

// SetSecretFields 结构化写入：站点 → 账号 → 条目。
//   site         站点单词（组名，如 github），必填，只存你给的值不拼不猜
//   accountLabel 账号标签（可空）：不填邮箱/用户名时留空，只是归属分组
//   account      登录标识原文（邮箱/用户名），无登录账号时留空
//   kind         类型词（password/apikey/token/ssh_key/cert/conn/secret）
//   name         条目名（该账号下这条东西叫什么，调用方给什么存什么）
// 本函数只校验站点非空并落字段，不自动生成账号、不补序号、不改条目名。
func (s *Service) SetSecretFields(actor, site, accountLabel, account, name, kind, note, value string) error {
	if site == "" {
		return errors.New("站点（组名）不能为空：请用单个单词，如 github")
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
	// 兼容旧签名：account 参数同时充当账号标签（无标签场景传空即可）。
	return s.setGrouped(actor, group, "", account, name, kind, note, value)
}

func (s *Service) setGrouped(actor, group, accountLabel, account, name, kind, note, value string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	// name 是全名带斜杠时拆开（group 参数为空时才拆，避免双写）。
	if group == "" {
		group, name = store.SplitFullName(name)
	}
	now := crypto.NowUnix()

	// 先取旧行：算新版本号、保 created_at/id，并把旧密文三件套归档进版本表。
	old, _ := s.DB.GetSecretByGroup(group, name) // 不存在时为 nil
	newVersion := 1
	createdAt := now
	var secretID int64
	if old != nil {
		newVersion = old.Version + 1
		createdAt = old.CreatedAt
		secretID = old.ID
	}

	dek, err := crypto.NewDEK()
	if err != nil {
		return err
	}
	fullName := name
	if group != "" {
		fullName = group + "/" + name
	}
	aad := crypto.BuildAAD(fullName, newVersion)
	ct, err := crypto.EncryptValue(dek, []byte(value), aad)
	if err != nil {
		return err
	}
	wYou, err := crypto.WrapDEK(s.kekYou, dek, aad)
	if err != nil {
		return err
	}
	wSvc, err := crypto.WrapDEK(s.RootKey, dek, aad)
	if err != nil {
		return err
	}
	kind = NormalizeKind(kind)
	site := group
	if idx := len(site) - 1; idx >= 0 {
		// 站点只存单词：group 形如 a/b 时取末段（结构化录入时 group 本就单段，此处兜底）
		for i := len(site) - 1; i >= 0; i-- {
			if site[i] == '/' {
				site = site[i+1:]
				break
			}
		}
	}
	sec := &store.Secret{Name: name, Group: group, Kind: kind, Site: site, AccountLabel: accountLabel, Account: account, Note: note, Cipher: ct, WrappedYou: wYou, WrappedSvc: wSvc, Version: newVersion, CreatedAt: createdAt, UpdatedAt: now}
	if err := s.DB.UpsertSecret(sec); err != nil {
		return err
	}
	// Upsert 后回读拿到 id（新建时 AUTOINCREMENT 才生成），再归档本版 + 上一版历史。
	saved, err := s.DB.GetSecretByGroup(group, name)
	if err == nil && saved != nil {
		secretID = saved.ID
		_ = s.DB.ArchiveVersion(&store.SecretVersion{
			SecretID: saved.ID, Version: newVersion,
			Cipher: ct, WrappedYou: wYou, WrappedSvc: wSvc,
			Action: "set", CreatedAt: now,
		})
		if old != nil {
			// 旧版若还没归档过（老数据首次升级），补归档一次，保证 history 连续。
			_ = s.DB.ArchiveVersion(&store.SecretVersion{
				SecretID: old.ID, Version: old.Version,
				Cipher: old.Cipher, WrappedYou: old.WrappedYou, WrappedSvc: old.WrappedSvc,
				Action: "set", CreatedAt: old.UpdatedAt,
			})
		}
	}
	_ = secretID
	return s.DB.Audit(actor, "set", sec.FullName(), now)
}

// GetWithYou 用主密码路径解密（你本人）。
func (s *Service) GetWithYou(name string) (string, error) {
	if !s.Unlocked() {
		return "", errors.New("未解锁")
	}
	sec, err := s.DB.GetSecret(name)
	if err != nil {
		return "", err
	}
	return s.decryptWith(sec, sec.Cipher, sec.WrappedYou, true)
}

// GetWithSvc 用 root key 路径解密（AI/服务端路径，不需要主密码）。
func (s *Service) GetWithSvc(name string) (string, error) {
	sec, err := s.DB.GetSecret(name)
	if err != nil {
		return "", err
	}
	return s.decryptWith(sec, sec.Cipher, sec.WrappedSvc, false)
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

// History 列出某密钥的版本元信息（倒序）。
func (s *Service) History(fullName string) ([]store.SecretVersion, error) {
	sec, err := s.DB.GetSecret(fullName)
	if err != nil {
		return nil, err
	}
	return s.DB.ListVersions(sec.ID)
}

// GetVersionValue 解密指定历史版本的值（useYou=true 走主密码，false 走服务路径）。
func (s *Service) GetVersionValue(fullName string, version int, useYou bool) (string, error) {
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
