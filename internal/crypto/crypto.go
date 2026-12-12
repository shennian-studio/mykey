// Package crypto 实现 mykey 的加密原语：主密码派生 + 信封加密 + 只读 token。
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/pbkdf2"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PBKDF2 参数（主密码派生）。iter 要够高，但不能高到解锁卡顿。
const (
	pbkdf2Iter   = 600_000
	pbkdf2KeyLen = 32 // AES-256
	saltLen      = 16
)

// DeriveMasterKey 从主密码 + salt 派生 32 字节 AES 密钥。
func DeriveMasterKey(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, pbkdf2Iter, pbkdf2KeyLen)
}

func NewSalt() ([]byte, error) {
	b := make([]byte, saltLen)
	_, err := rand.Read(b)
	return b, err
}

// ---------- 信封加密 ----------
// 每条记录的“值”用随机 DEK 加密；DEK 再被 KEK 包装后存库。
// KEK 有两把：KEK-你（主密码派生） + KEK-服务（root key 文件）。
// 于是：你解锁走主密码；AI 走只读 token → 服务端用 root key 解 DEK → 值。全程不需要主密码。

// EncryptValue 用 DEK 加密明文。
// v1 格式: "v1:" + nonce(12) + ciphertext+tag，AAD 绑定 fullName+version 防搬运替换。
// 旧裸格式（无前缀）仍可解密（迁移窗口兼容）。
func EncryptValue(dek, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body := gcm.Seal(nonce, nonce, plaintext, aad)
	out := make([]byte, 0, len("v1:")+len(body))
	out = append(out, []byte("v1:")...)
	out = append(out, body...)
	return out, nil
}

func DecryptValue(dek, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	body := ciphertext
	if len(body) >= 3 && string(body[:3]) == "v1:" {
		body = body[3:]
		// v1 必须有 AAD 校验；aad 为空说明调用方没传上下文，直接拒绝（防降级绕过）。
		if len(aad) == 0 {
			return nil, errors.New("v1 cipher requires AAD")
		}
	} else {
		// 旧裸格式：无 AAD（历史数据），仍可解。
		aad = nil
	}
	if len(body) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := body[:gcm.NonceSize()], body[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, aad)
}

// WrapDEK 用 KEK 包装 DEK（v1 前缀 + AAD 绑定 fullName+version）。
func WrapDEK(kek, dek, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body := gcm.Seal(nonce, nonce, dek, aad)
	out := make([]byte, 0, len("v1:")+len(body))
	out = append(out, []byte("v1:")...)
	out = append(out, body...)
	return out, nil
}

func UnwrapDEK(kek, wrapped, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	body := wrapped
	if len(body) >= 3 && string(body[:3]) == "v1:" {
		body = body[3:]
		if len(aad) == 0 {
			return nil, errors.New("v1 wrapped dek requires AAD")
		}
	} else {
		aad = nil
	}
	if len(body) < gcm.NonceSize() {
		return nil, errors.New("wrapped dek too short")
	}
	nonce, ct := body[:gcm.NonceSize()], body[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, aad)
}

func NewDEK() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

// ---------- root key（服务端密钥文件）----------

func NewRootKey() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

func EncodeRootKey(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func DecodeRootKey(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
}

// ---------- 只读 token ----------
// token 明文只显示一次；库里存 SHA-256 哈希。用了就过期/可撤销。

// GenerateToken 生成 "vlt_" + 32 字节 base64url。
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "vlt_" + base64.RawURLEncoding.EncodeToString(b), nil
}

func HashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// TokenValid 判断哈希是否匹配（常量时间比较）。storedHash 是库里存的 SHA-256。
func TokenValid(storedHash, presented string) bool {
	return hmac.Equal([]byte(storedHash), HashToken(presented))
}

// ---------- 校验包裹的 DEK 是否能被 KEK 解开（解锁验证）----------
// 做法：把一个已知明文用 KEK 加密后存下来，解锁时尝试解密比对。

const VerifyPlaintext = "mykey-verify-v1"

var verifierAAD = []byte("mykey-verify")

func MakeVerifier(kek []byte) ([]byte, error) {
	return EncryptValue(kek, []byte(VerifyPlaintext), verifierAAD)
}

func VerifyKEK(kek, verifier []byte) bool {
	pt, err := DecryptValue(kek, verifier, verifierAAD)
	if err != nil {
		// 兼容旧 verifier（v1 改名前生成的裸密文）：无 AAD 再试一次。
		if pt2, err2 := DecryptValue(kek, verifier, nil); err2 == nil {
			return string(pt2) == VerifyPlaintext
		}
		return false
	}
	return string(pt) == VerifyPlaintext
}

// BuildAAD 构造秘密值的绑定上下文：fullName + 版本。
// 密文被搬到别的条目/版本上时 AAD 对不上，解密直接失败（防替换攻击）。
func BuildAAD(fullName string, version int) []byte {
	return []byte(fmt.Sprintf("mykey:%s:v%d", fullName, version))
}

// ---------- 工具 ----------

func FormatTime(t int64) string {
	if t == 0 {
		return "-"
	}
	return time.Unix(t, 0).Format("2006-01-02 15:04")
}

func NowUnix() int64 { return time.Now().Unix() }

// PackSalt 把 salt + iter 打包存库（当前 iter 写死，salt 单独列存也行，这里用前缀拼接便于扩展）。
func PackSalt(salt []byte) []byte {
	out := make([]byte, 4+len(salt))
	binary.BigEndian.PutUint32(out[:4], uint32(pbkdf2Iter))
	copy(out[4:], salt)
	return out
}

func UnpackSalt(packed []byte) ([]byte, int, error) {
	if len(packed) < 4 {
		return nil, 0, fmt.Errorf("salt too short")
	}
	iter := int(binary.BigEndian.Uint32(packed[:4]))
	return packed[4:], iter, nil
}
