package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Logout asks the portal to end the current session. It is best-effort: a
// session that has already expired returns an error, which the caller can log
// and ignore. Calling Refresh first gives us a fresh CSRF token and also tells
// us whether there is still a session worth logging out.
func (s *Session) Logout(ctx context.Context) error {
	if _, err := s.Refresh(ctx); err != nil {
		return err
	}
	u := s.baseURL + "/passport/v1/user/logout"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var result struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("logout response: %w", err)
	}
	if result.Code != 0 {
		return fmt.Errorf("logout failed with code %d: %s", result.Code, result.Message)
	}
	return nil
}
