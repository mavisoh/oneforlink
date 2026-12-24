package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/mythologyli/zju-connect/log"
)

var (
	// ErrStaleTicket 表示门户拒绝了 sidTicket 本身；调用方应该重新登录换一张。
	ErrStaleTicket = errors.New("aTrust sidTicket was refused; a new one is needed")
	// ErrRestoreNotConfirmed 表示门户返回 code 0 却没有真的让会话上线。
	// 只把 code 0 当成功会让客户端带着一个死会话去建隧道。
	ErrRestoreNotConfirmed = errors.New("aTrust restore was not confirmed as online")
)

// 门户在会话/票据层面使用的业务码（与 goTrust 的实测记录一致）。
const (
	codeSessionNotFound      = 10000004
	codeSessionTimeout       = 75500001
	codeSessionInvalid       = 75500002
	codeStaleTicket          = 75500304
	codeStaleRandomCheckCode = 75500307
)

func isSessionDeathCode(code int) bool {
	return code == codeSessionNotFound || code == codeSessionTimeout || code == codeSessionInvalid
}

func isDeadTicketCode(code int) bool {
	return isSessionDeathCode(code) || code == codeStaleTicket || code == codeStaleRandomCheckCode
}

// TicketExchange 用当前仍然有效的会话换一张长期 sidTicket。
// 它需要有效的 Cookie（整个请求没有 body），所以只能在登录成功后立刻调用；
// 它不是绕过登录的入口。
func (s *Session) TicketExchange(ctx context.Context) (string, error) {
	log.Println("Perform POST /passport/v1/public/ticketExchange")

	u := s.baseURL + "/passport/v1/public/ticketExchange"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+WithSharedParams(nil).Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", UserAgent)
	// 这个 POST 没有 body，但门户要求 JSON content type，否则会返回 401。
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	log.DebugPrintf("Received ticket exchange: %s", string(body))

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ticketExchange HTTP %d", resp.StatusCode)
	}

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			SIDTicket string `json:"sidTicket"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return "", fmt.Errorf("ticketExchange returned invalid json: %w", err)
	}
	if re.Code != 0 {
		return "", fmt.Errorf("ticketExchange failed with code %d: %s", re.Code, re.Message)
	}
	if re.Data.SIDTicket == "" {
		return "", fmt.Errorf("%w: ticketExchange answered code 0 without a sidTicket", ErrRestoreNotConfirmed)
	}
	return re.Data.SIDTicket, nil
}

// RestoreByTicket 用一张 sidTicket 换回会话，并确认它真的在线。
// 顺序与门户一致：authConfig（准备 Cookie 家族）、sessionIdExchange、
// authConfig、onlineInfo。整个过程不需要密码，也不需要打开 SSO 页面。
func (s *Session) RestoreByTicket(ctx context.Context, sidTicket string) (LoginResult, error) {
	if sidTicket == "" {
		return LoginResult{}, errors.New("aTrust restore: no sidTicket")
	}

	// 预检：建立 sessionIdExchange 需要的 Cookie。会话已死时这里会报错，
	// 但真正的结论以 exchange 的结果为准，所以只记录不返回。
	if _, _, err := s.authConfigContext(ctx, false, true, false); err != nil {
		log.Printf("aTrust restore: pre-flight authConfig: %v", err)
	}

	if err := s.sessionIDExchange(ctx, sidTicket); err != nil {
		return LoginResult{}, err
	}
	// 第二个 authConfig 用 needTicket=0：此时会话已经由 exchange 换回，
	// 只需要刷新 Cookie / CSRF，needTicket=1 是续期语义，不应在这里使用。
	if _, _, err := s.authConfigContext(ctx, false, false, true); err != nil {
		return LoginResult{}, err
	}
	online, username, err := s.onlineInfoContext(ctx)
	if err != nil {
		return LoginResult{}, err
	}
	if !online {
		return LoginResult{}, fmt.Errorf("%w: onlineInfo did not report an online session", ErrRestoreNotConfirmed)
	}

	sid, cookies := sessionCookies(s)
	if sid == "" {
		return LoginResult{}, ErrSessionInvalid
	}
	return LoginResult{Username: username, SID: sid, Cookies: cookies}, nil
}

func (s *Session) sessionIDExchange(ctx context.Context, sidTicket string) error {
	log.Println("Perform POST /passport/v1/public/sessionIdExchange")

	payload, err := json.Marshal(map[string]string{"sidTicket": sidTicket})
	if err != nil {
		return err
	}

	u := s.baseURL + "/passport/v1/public/sessionIdExchange"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	log.DebugPrintf("Received session id exchange: %s", string(body))

	if resp.StatusCode != http.StatusOK {
		// 实测部分网关：带合法 CSRF/Cookie 的无效票据返回 200 +
		// {"code":75500304,"message":"当前票据已失效"}；HTTP 400 通常表示
		// 请求本身缺 Cookie/CSRF，属于可重试的临时问题，不能据此丢掉票据。
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("%w: sessionIdExchange HTTP %d", ErrStaleTicket, resp.StatusCode)
		}
		return fmt.Errorf("sessionIdExchange HTTP %d", resp.StatusCode)
	}

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			IsOnline   *bool `json:"isOnline"`
			OnlineInfo *struct {
				IsOnline *bool `json:"isOnline"`
			} `json:"onlineInfo"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return fmt.Errorf("sessionIdExchange returned invalid json: %w", err)
	}
	if re.Code != 0 {
		// 这是“用这张票换会话”的接口；任何表示会话/票据已死的业务码都说明
		// 这张票不能再用了，调用方应重新登录而不是无脑重试。
		if isDeadTicketCode(re.Code) {
			return fmt.Errorf("%w: %s (code %d)", ErrStaleTicket, re.Message, re.Code)
		}
		return fmt.Errorf("sessionIdExchange failed with code %d: %s", re.Code, re.Message)
	}

	var online *bool
	if re.Data.IsOnline != nil {
		online = re.Data.IsOnline
	} else if re.Data.OnlineInfo != nil {
		online = re.Data.OnlineInfo.IsOnline
	}
	if online != nil && !*online {
		return fmt.Errorf("%w: sessionIdExchange answered code 0 without an online session", ErrRestoreNotConfirmed)
	}
	return nil
}

// onlineInfoContext 读取当前会话的在线状态和用户名。门户不同版本对
// isOnline 字段的提供不一致：字段缺失时以 code 0 + 用户名为准。
func (s *Session) onlineInfoContext(ctx context.Context) (bool, string, error) {
	log.Println("Perform GET /passport/v1/user/onlineInfo")

	u := s.baseURL + "/passport/v1/user/onlineInfo"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+WithSharedParams(nil).Encode(), nil)
	if err != nil {
		return false, "", err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, "", err
	}
	log.DebugPrintf("Received online info: %s", string(body))

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Username string `json:"username"`
			IsOnline *bool  `json:"isOnline"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return false, "", err
	}
	if re.Code != 0 {
		return false, "", fmt.Errorf("onlineInfo failed with code %d: %s", re.Code, re.Message)
	}
	if re.Data.IsOnline != nil && !*re.Data.IsOnline {
		return false, re.Data.Username, nil
	}
	if re.Data.Username == "" {
		return false, "", fmt.Errorf("%w: onlineInfo answered without a username", ErrRestoreNotConfirmed)
	}
	return true, re.Data.Username, nil
}
