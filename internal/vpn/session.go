package vpn

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

// sessionFile 是登录态缓存。它保存三类互相独立、但必须成套使用的材料：
//
//   - DeviceID / MAC / SignKey：设备身份，服务端按设备做信任记录；
//   - SIDTicket：门户签发的长期票据，进程重启后可以换回新会话，不需要密码；
//   - SID / Cookies / Resource：当前会话和资源列表，用于快速 resume。
//
// 恢复顺序是 SIDTicket → SID/Cookies → 重新登录。SID 失效时不要丢掉
// SIDTicket：它往往还能换回一个新 SID，这正是“登录一次、以后一键连接”的关键。
type sessionFile struct {
	DeviceID  string          `json:"deviceId"`
	Username  string          `json:"username"`
	SID       string          `json:"sid"`
	SIDTicket string          `json:"sidTicket,omitempty"`
	SignKey   string          `json:"signKey,omitempty"`
	Cookies   []auth.Cookie   `json:"cookies"`
	MACs      []string        `json:"macs,omitempty"`
	Resource  json.RawMessage `json:"resource,omitempty"`
	SavedAt   time.Time       `json:"savedAt"`
}

type sessionStore struct{ path string }

func newSessionStore(dir string) *sessionStore {
	return &sessionStore{path: filepath.Join(dir, "session.json")}
}

func (s *sessionStore) load() (*sessionFile, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var sf sessionFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return nil, err
	}
	if sf.DeviceID == "" {
		return nil, errors.New("empty session")
	}
	return &sf, nil
}

func (s *sessionStore) save(sf *sessionFile) error {
	sf.SavedAt = time.Now()
	b, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// clearLoginState 只清除会话材料，保留设备身份和 SIDTicket。
// SID 过期并不代表票据也过期；下一次连接会先用票据换一个新会话。
func (s *sessionStore) clearLoginState() {
	sf, err := s.load()
	if err != nil || sf == nil {
		return
	}
	sf.SID = ""
	sf.Cookies = nil
	sf.Resource = nil
	_ = s.save(sf)
}

// clearTicket 在门户明确拒绝票据时调用，之后必须重新登录。
func (s *sessionStore) clearTicket() {
	sf, err := s.load()
	if err != nil || sf == nil {
		return
	}
	sf.SIDTicket = ""
	_ = s.save(sf)
}

// clear 清空会话和票据，但保留设备标识与 MAC：aTrust 会按设备做信任记录，
// 每次重新登录都换一个 deviceId 会让账号下面堆出一串“新设备”。
func (s *sessionStore) clear() {
	sf, err := s.load()
	if err == nil {
		sf.SID = ""
		sf.Username = ""
		sf.SIDTicket = ""
		sf.Cookies = nil
		sf.Resource = nil
		if serr := s.save(sf); serr == nil {
			return
		}
	}
	_ = os.Remove(s.path)
}

func (sf *sessionFile) clientData() ([]byte, error) {
	return json.Marshal(auth.ClientAuthData{
		DeviceID:     sf.DeviceID,
		Cookies:      sf.Cookies,
		MACAddresses: sf.MACs,
		SignKey:      sf.SignKey,
		SIDTicket:    sf.SIDTicket,
	})
}

func (sf *sessionFile) sidFromCookies() string {
	for _, c := range sf.Cookies {
		if strings.EqualFold(c.Name, "sid") && c.Value != "" {
			return c.Value
		}
	}
	return sf.SID
}
