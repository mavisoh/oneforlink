package vpn

import "time"

type State string

const (
	StateDisconnected State = "disconnected"
	StateConnecting   State = "connecting"
	StateNeedsLogin   State = "needs-login"
	StateConnected    State = "connected"
	StateError        State = "error"
)

type Status struct {
	State    State     `json:"state"`
	Message  string    `json:"message"`
	Username string    `json:"username"`
	IP       string    `json:"ip"`
	Since    time.Time `json:"since"`
	Attempt  int       `json:"attempt"`
	// Mode 为 "tun" 时表示全局虚拟网卡模式正在工作；空/"proxy" 表示仅本机代理。
	Mode string `json:"mode,omitempty"`
	// Warning 表示隧道已建立但数据面有问题（例如保活目标全部不可达）。
	Warning string `json:"warning,omitempty"`
	// RetryAt 非空时表示后台会在该时刻自动重试。
	RetryAt *time.Time `json:"retryAt,omitempty"`
}

type Event struct {
	Kind   string `json:"kind"` // status | log | login | login-done
	Status Status `json:"status"`
	Level  string `json:"level,omitempty"`
	Text   string `json:"text,omitempty"`
	URL    string `json:"url,omitempty"`
}

// LoginUI 由界面实现：打开 SSO 页面并等待用户完成登录。
type LoginUI interface {
	// Login 阻塞直到拿到带 ticket 的回调 URL，或返回错误（用户取消 / 超时）。
	// quiet 表示后台自动重试触发的登录，不应把窗口弹到最前面。
	Login(loginURL string, quiet bool) (callbackURL string, err error)
	// LoginDone 在登录流程结束后调用，界面可以切回主视图。
	LoginDone()
	// AskCode 请求用户输入动态验证码（短信 / OTP）。
	AskCode(message string, canSkip bool) (code string, skip bool, err error)
}
