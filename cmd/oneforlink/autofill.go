package main

import (
	"encoding/json"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

// ssoAutofillHosts 返回允许自动填写登录表单的域名。只信任配置里
// 显式填写的 CAS/SSO 地址（或由服务器地址推导出的 SSO 域名）以及
// 用户在配置里追加的域名，绝不自动信任任意页面。
func ssoAutofillHosts(c cfg.Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
		if i := strings.IndexAny(h, "/:"); i >= 0 {
			h = h[:i]
		}
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	add(c.EffectiveCASLoginURL())
	for _, h := range c.Auth.SSOHosts {
		add(h)
	}
	return out
}

// buildSSOAutofillJS 生成一段只在受信任 SSO 域名上运行的脚本：
// 找到用户名/密码框，用原生 setter 填值并派发 input/change 事件，
// 让 React/Vue 等前端框架也能感知。遇到验证码或滑块时不会自动提交。
func buildSSOAutofillJS(hosts []string, username, password string, autoSubmit bool) string {
	hostsJSON, _ := json.Marshal(hosts)
	userJSON, _ := json.Marshal(username)
	passJSON, _ := json.Marshal(password)
	autoJSON := "false"
	if autoSubmit {
		autoJSON = "true"
	}
	script := `(function () {
  try {
    var allowed = __HOSTS__;
    var host = (location.hostname || '').toLowerCase();
    var ok = allowed.some(function (h) {
      return host === h || host.slice(-(h.length + 1)) === '.' + h;
    });
    if (!ok) return;

    function visible(el) {
      if (!el) return false;
      var r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) return false;
      var s = getComputedStyle(el);
      return s.visibility !== 'hidden' && s.display !== 'none';
    }
    function setVal(el, value) {
      var proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
      var desc = Object.getOwnPropertyDescriptor(proto, 'value');
      if (desc && desc.set) desc.set.call(el, value); else el.value = value;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      el.dispatchEvent(new Event('keyup', { bubbles: true, key: 'a' }));
    }
    function looksUser(el) {
      var s = ((el.id || '') + ' ' + (el.name || '') + ' ' + (el.placeholder || '') + ' ' +
               (el.getAttribute('autocomplete') || '') + ' ' + (el.getAttribute('aria-label') || '')).toLowerCase();
      return /user|account|uname|login|student|学号|工号|账号|帐号|用户|手机|身份证/.test(s);
    }
    function findUser(pw) {
      var inputs = Array.prototype.slice.call(document.querySelectorAll('input'));
      var text = inputs.filter(function (el) {
        if (el === pw || !visible(el)) return false;
        var t = (el.type || 'text').toLowerCase();
        return ['text', 'tel', 'email', 'number'].indexOf(t) >= 0;
      });
      var named = text.filter(looksUser)[0];
      if (named) return named;
      return pw && text.length ? text[0] : null;
    }
    function hasCaptcha() {
      var nodes = Array.prototype.slice.call(document.querySelectorAll(
        'input[placeholder*="验证码"], input[id*="captcha" i], input[name*="captcha" i], ' +
        'input[id*="verify" i], [class*="captcha" i], [class*="slider" i], [id*="slider" i], ' +
        '[class*="nc-container"], [id*="nc_"]'));
      // 只把真正可见的验证码/滑块当成阻断条件：SSO 页面会预置隐藏模板，
      // 旧逻辑会因此永远不自动提交。
      return nodes.some(visible);
    }
    function findSubmit() {
      var nodes = Array.prototype.slice.call(document.querySelectorAll('button, input[type=submit], input[type=button], a, div[role=button]'));
      return nodes.filter(function (b) {
        if (!visible(b)) return false;
        var t = ((b.innerText || b.value || '') + ' ' + (b.id || '') + ' ' + (b.className || '')).toLowerCase();
        if (/忘记|forgot|注册|register|二维码|扫码|qrcode|切换|switch/.test(t)) return false;
        // “登 录”这类按钮中间有空格/换行，不能只匹配连续的两个字。
        return /登\s*录|登\s*陆|sign\s*in|log\s*in|submit|确定/.test(t);
      })[0] || null;
    }

    var pw = document.querySelector('input[type=password]');
    if (pw && !visible(pw)) pw = null;
    var user = findUser(pw);

    // 只填空字段，绝不覆盖用户手动输入的内容。
    if (user && __USER__ && !user.value) setVal(user, __USER__);
    if (pw && __PASS__ && !pw.value) setVal(pw, __PASS__);

    var readyUser = !!(user && __USER__ && user.value === __USER__);
    var readyPw = !!(pw && __PASS__ && pw.value === __PASS__);
    if (!readyUser && !readyPw) return;

    // 用户名框存在但内容不是保存的账号（例如被预填成别的账号）时不自动提交，
    // 避免把密码提交到错误账号上。
    var userOK = !user || __USER__ === '' || readyUser;
    if (__AUTO__ && readyPw && userOK && !hasCaptcha() && !window.__oneforlinkSubmitted) {
      var btn = findSubmit();
      if (btn) {
        window.__oneforlinkSubmitted = true;
        setTimeout(function () { try { btn.click(); } catch (e) {} }, 350);
      }
    }
  } catch (e) {}
})();`
	script = strings.ReplaceAll(script, "__HOSTS__", string(hostsJSON))
	script = strings.ReplaceAll(script, "__USER__", string(userJSON))
	script = strings.ReplaceAll(script, "__PASS__", string(passJSON))
	script = strings.ReplaceAll(script, "__AUTO__", autoJSON)
	return script
}

// officialATrustRunning 检测官方 aTrust 客户端是否在运行。同一个账号同时
// 登录会被服务端互相挤下线，这是“连上了但 SSH 马上断”的常见原因。
func officialATrustRunning() bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return false
	}
	for {
		name := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		switch name {
		case "atrusttray.exe", "atrustagent.exe", "atrustcore.exe", "atrustservice.exe":
			return true
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			return false
		}
	}
}
