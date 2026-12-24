// Package netwatch 跟踪本机物理网络是否可用、是否发生切换。
//
// 它不轮询：Windows 在网卡或地址变化时回调，平时没有任何开销。没有调用
// Start（命令行、测试、其它平台）时始终视为在线，也不会产生事件。
package netwatch

import (
	"sync"
	"time"
)

const (
	// settle 是网络变化后等待稳定的时间，合并短时间内的多次通知。
	settle = time.Second
	// settleMax 防止通知持续不断时一直等下去。
	settleMax = 5 * time.Second
)

type watcher struct {
	mu      sync.Mutex
	online  bool
	sig     string
	changed chan struct{}
	logf    func(level, text string)

	kick chan bool // true 表示即使网络看起来没变也要通知（睡眠唤醒）
}

func newWatcher() *watcher {
	return &watcher{online: true, changed: make(chan struct{}), kick: make(chan bool, 8)}
}

var std = newWatcher()

// Online 报告当前是否有可用的物理网络（已拿到 IP 和网关）。
func Online() bool { return std.isOnline() }

// Changed 返回一个通道：网络切换、恢复或系统唤醒并稳定后会被关闭。
// 每次事件后需要重新调用取得新的通道。
func Changed() <-chan struct{} { return std.changedCh() }

// Wait 等待 d 后返回；没有网络时继续等到恢复。changed（应在上一次尝试
// 之前取得）触发时立即返回，这样尝试期间发生的切换也不会漏掉。
func Wait(stop, changed <-chan struct{}, d time.Duration) (ok, netChanged bool) {
	return std.wait(stop, changed, d)
}

// Poke 要求重新检查网络，用于系统从睡眠中唤醒。
func Poke() { std.poke(true) }

func (w *watcher) isOnline() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.online
}

func (w *watcher) changedCh() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.changed
}

func (w *watcher) wait(stop, changed <-chan struct{}, d time.Duration) (ok, netChanged bool) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stop:
		return false, false
	case <-changed:
		return true, true
	case <-t.C:
	}
	// 先取通道再看状态：恢复在线和关闭通道是同一次加锁完成的。
	ch := w.changedCh()
	if w.isOnline() {
		return true, false
	}
	select {
	case <-stop:
		return false, false
	case <-ch:
		return true, true
	}
}

// poke 不阻塞，可以在系统回调线程里调用。
func (w *watcher) poke(force bool) {
	select {
	case w.kick <- force:
	default:
	}
}

func (w *watcher) log(level, text string) {
	if w.logf != nil {
		w.logf(level, text)
	}
}

// apply 用最新的网络标识更新状态；sig 为空表示没有网络。
func (w *watcher) apply(sig string, force bool) {
	w.mu.Lock()
	if sig == "" {
		was := w.online
		w.online = false
		w.sig = ""
		w.mu.Unlock()
		if was {
			w.log("info", "网络已断开，联网后会自动重连")
		}
		return
	}
	if w.online && sig == w.sig && !force {
		w.mu.Unlock()
		return
	}
	text := "网络已切换，正在检查连接"
	if !w.online {
		text = "网络已恢复，正在检查连接"
	} else if sig == w.sig {
		text = "系统已唤醒，正在检查连接"
	}
	w.online = true
	w.sig = sig
	close(w.changed)
	w.changed = make(chan struct{})
	w.mu.Unlock()
	w.log("info", text)
}

// run 处理系统通知。snapshot 返回当前网络标识，读取失败时返回错误并保持原状态。
func (w *watcher) run(snapshot func() (string, error), settle, settleMax time.Duration) {
	for force := range w.kick {
		// 断网立即生效；其它变化等稳定后再处理。
		if sig, err := snapshot(); err == nil && sig == "" {
			w.apply("", false)
		}
		limit := time.NewTimer(settleMax)
		quiet := time.NewTimer(settle)
	collect:
		for {
			select {
			case f := <-w.kick:
				force = force || f
				// 切换过程中短暂的断开也要记下，否则新旧网络相同时会漏掉。
				if sig, err := snapshot(); err == nil && sig == "" {
					w.apply("", false)
				}
				quiet.Reset(settle)
			case <-quiet.C:
				break collect
			case <-limit.C:
				break collect
			}
		}
		limit.Stop()
		quiet.Stop()
		if sig, err := snapshot(); err == nil {
			w.apply(sig, force)
		}
	}
}
