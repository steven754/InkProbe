package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

// 密码以 PBKDF2-HMAC-SHA256 加盐哈希保存在数据目录 auth.json，绝不明文。
type authFile struct {
	Salt string `json:"salt"`
	Hash string `json:"hash"`
	Iter int    `json:"iter"`
}

func pbkdf2(password, salt []byte, iter, keyLen int) []byte {
	hLen := 32
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// SetPasswordFile 供安装/设置向导回调与应用内改密调用。
func SetPasswordFile(dir, password string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	iter := 120000
	hash := pbkdf2([]byte(password), salt, iter, 32)
	b, _ := json.Marshal(authFile{Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(hash), Iter: iter})
	tmp := filepath.Join(dir, "auth.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "auth.json"))
}

func verifyPassword(dir, password string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "auth.json"))
	if err != nil {
		return false
	}
	var a authFile
	if json.Unmarshal(b, &a) != nil {
		return false
	}
	salt, err1 := hex.DecodeString(a.Salt)
	want, err2 := hex.DecodeString(a.Hash)
	if err1 != nil || err2 != nil || a.Iter <= 0 {
		return false
	}
	got := pbkdf2([]byte(password), salt, a.Iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func hasPassword(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "auth.json"))
	return err == nil
}

func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
