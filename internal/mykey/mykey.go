package mykey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"mykey/internal/crypto"
	"mykey/internal/store"
)

// Service 聚合 DB + root key，提供解锁后的业务操作。
type Service struct {
	DB       *store.DB
	RootKey  []byte // KEK-服务（来自 root.key 文件）
	kekYou   []byte // KEK-你（主密码派生），解锁后才有
	svc      *store.DB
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
	s := &Service{DB: db, RootKey: rk, svc: db}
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
	return s.SetSecretGrouped(actor, "", name, kind, note, value)
}

func (s *Service) SetSecretGrouped(actor, group, name, kind, note, value string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	// name 是全名带斜杠时拆开（group 参数为空时才拆，避免双写）。
	if group == "" {
		group, name = store.SplitFullName(name)
	}
	dek, err := crypto.NewDEK()
	if err != nil {
		return err
	}
	ct, err := crypto.EncryptValue(dek, []byte(value))
	if err != nil {
		return err
	}
	wYou, err := crypto.WrapDEK(s.kekYou, dek)
	if err != nil {
		return err
	}
	wSvc, err := crypto.WrapDEK(s.RootKey, dek)
	if err != nil {
		return err
	}
	now := crypto.NowUnix()
	sec := &store.Secret{Name: name, Group: group, Kind: kind, Note: note, Cipher: ct, WrappedYou: wYou, WrappedSvc: wSvc, CreatedAt: now, UpdatedAt: now}
	// 已存在则保留原 created_at
	if old, err := s.DB.GetSecretByGroup(group, name); err == nil {
		sec.CreatedAt = old.CreatedAt
	}
	if err := s.DB.UpsertSecret(sec); err != nil {
		return err
	}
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
	dek, err := crypto.UnwrapDEK(s.kekYou, sec.WrappedYou)
	if err != nil {
		return "", fmt.Errorf("解开 DEK 失败: %w", err)
	}
	pt, err := crypto.DecryptValue(dek, sec.Cipher)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}
	return string(pt), nil
}

// GetWithSvc 用 root key 路径解密（AI/服务端路径，不需要主密码）。
func (s *Service) GetWithSvc(name string) (string, error) {
	sec, err := s.DB.GetSecret(name)
	if err != nil {
		return "", err
	}
	dek, err := crypto.UnwrapDEK(s.RootKey, sec.WrappedSvc)
	if err != nil {
		return "", fmt.Errorf("解开 DEK(服务) 失败: %w", err)
	}
	pt, err := crypto.DecryptValue(dek, sec.Cipher)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}
	return string(pt), nil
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
