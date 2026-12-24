package netwatch

import (
	"sync/atomic"
	"testing"
	"time"
)

func fired(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

func startTest(sig string) (*watcher, *atomic.Value) {
	w := newWatcher()
	w.sig = sig
	cur := &atomic.Value{}
	cur.Store(sig)
	go w.run(func() (string, error) { return cur.Load().(string), nil }, 20*time.Millisecond, 200*time.Millisecond)
	return w, cur
}

func TestUnrelatedNotificationIsIgnored(t *testing.T) {
	w, _ := startTest("wifi-a")
	ch := w.changedCh()
	w.poke(false)
	if fired(ch, 100*time.Millisecond) {
		t.Fatal("notification without a real change fired an event")
	}
	w.poke(true)
	if !fired(ch, time.Second) {
		t.Fatal("wake-up did not fire an event")
	}
}

func TestSwitchFiresOnce(t *testing.T) {
	w, cur := startTest("wifi-a")
	ch := w.changedCh()
	cur.Store("wifi-b")
	for i := 0; i < 5; i++ {
		w.poke(false)
	}
	if !fired(ch, time.Second) {
		t.Fatal("switch did not fire")
	}
	if fired(w.changedCh(), 100*time.Millisecond) {
		t.Fatal("one switch fired twice")
	}
}

func TestWaitPausesWhileOffline(t *testing.T) {
	w, cur := startTest("wifi-a")
	cur.Store("")
	w.poke(false)
	for i := 0; w.isOnline(); i++ {
		if i > 100 {
			t.Fatal("offline not detected")
		}
		time.Sleep(5 * time.Millisecond)
	}
	done := make(chan bool, 1)
	go func() {
		ok, changed := w.wait(nil, w.changedCh(), time.Millisecond)
		done <- ok && changed
	}()
	select {
	case <-done:
		t.Fatal("wait returned while offline")
	case <-time.After(100 * time.Millisecond):
	}
	// 回到同一个网络也算恢复。
	cur.Store("wifi-a")
	w.poke(false)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("wait did not report the recovery")
		}
	case <-time.After(time.Second):
		t.Fatal("wait did not resume after recovery")
	}
}

func TestWaitStops(t *testing.T) {
	w := newWatcher()
	stop := make(chan struct{})
	close(stop)
	if ok, _ := w.wait(stop, w.changedCh(), time.Minute); ok {
		t.Fatal("stopped wait reported ok")
	}
}
