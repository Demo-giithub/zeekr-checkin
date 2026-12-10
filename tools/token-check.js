/**
 * 极氪 Token 自检 / 导出脚本
 *
 * 作用：读取客户端持久化存储里的 zeekr_val，把 Token 状态用通知显示出来，
 *       不用去翻日志。适配小火箭 / Surge / Loon / Stash（$persistentStore）
 *       与 Quantumult X（$prefs）。
 *
 * 用法（小火箭）：配置 → 模块 → + → 新建模块，粘贴：
 *
 *   [Script]
 *   极氪Token自检 = type=cron,cronexpr="* * * * *",script-path=<本脚本地址>?v=1,timeout=30,wake-system=true,enable=true
 *
 *   等 1~2 分钟（或把 cronexpr 改成下一分钟的具体时间），通知里会显示：
 *   - 账号、设备 ID、有效期、存储时间
 *   - 完整 Token（同时尝试复制到剪贴板）
 *   验证完把这条临时模块删掉。
 *
 * 存储为空时，通知会提示抓取没成功的排查方向。
 */
(function () {
  var STORE_KEY = "zeekr_val";

  function finish() {
    try {
      if (typeof $done === "function") $done({});
    } catch (e) {}
  }

  function notify(title, body, token) {
    try {
      if (
        typeof $notification !== "undefined" &&
        $notification &&
        typeof $notification.post === "function"
      ) {
        var opts = null;
        if (token) {
          // 小火箭 / Surge 兼容：点通知或直接写入剪贴板
          opts = { "update-pasteboard": token };
        }
        try {
          if (opts) $notification.post(title, "", body, opts);
          else $notification.post(title, "", body);
        } catch (e) {
          $notification.post(title, "", body);
        }
        return;
      }
    } catch (e2) {}
    try {
      if (typeof $notify === "function") $notify(title, "", body);
    } catch (e3) {}
  }

  /* ---------- 读存储 ---------- */
  var raw = null;
  try {
    if (
      typeof $persistentStore !== "undefined" &&
      $persistentStore &&
      typeof $persistentStore.read === "function"
    ) {
      raw = $persistentStore.read(STORE_KEY);
    }
  } catch (e4) {}
  if (raw == null) {
    try {
      if (typeof $prefs !== "undefined" && $prefs && typeof $prefs.valueForKey === "function") {
        raw = $prefs.valueForKey(STORE_KEY);
      }
    } catch (e5) {}
  }

  if (raw == null || String(raw).trim() === "") {
    notify(
      "❌ 没有找到极氪 Token",
      "持久化存储里没有 " + STORE_KEY + "，说明抓取没成功。\n\n" +
        "请确认：\n" +
        "1) 小火箭 VPN 已连接（首页开关打开）\n" +
        "2) 模块已启用，且 HTTPS 解密已开启、证书已信任\n" +
        "3) 打开极氪 App 点几下页面（首页/我的/消息）\n" +
        "4) 抓取行 argument 可临时改成 ZEEKR_CAPDEBUG=true 看是否命中\n\n" +
        "抓到后通知里会写「已存入 ✓」，再跑一次本脚本即可看到 Token。"
    );
    finish();
    return;
  }

  /* ---------- 解析存储 ---------- */
  var obj = null;
  try {
    obj = JSON.parse(raw);
  } catch (e6) {}
  var token = "";
  var deviceId = "";
  var savedAt = 0;
  if (obj && typeof obj === "object") {
    token = String(obj.authorization || obj.token || "").trim();
    deviceId = String(obj.device_id || obj.deviceId || "").trim();
    savedAt = Number(obj.ts || 0) || 0;
  } else if (/^Bearer\s/i.test(String(raw).trim())) {
    token = String(raw).trim();
  }

  if (!token) {
    notify(
      "⚠️ 存储格式无法识别",
      "找到了 " + STORE_KEY + "，但没有 authorization 字段。\n原始内容前 300 字：\n" +
        String(raw).slice(0, 300)
    );
    finish();
    return;
  }

  /* ---------- JWT 解析（纯 JS，不依赖 atob） ---------- */
  var B64C = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function b64urlDecode(str) {
    str = String(str)
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .replace(/[^A-Za-z0-9+/=]/g, "");
    var out = "",
      buf = 0,
      bits = 0;
    for (var i = 0; i < str.length; i++) {
      if (str.charAt(i) === "=") break;
      var idx = B64C.indexOf(str.charAt(i));
      if (idx < 0) continue;
      buf = (buf << 6) | idx;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out += String.fromCharCode((buf >> bits) & 255);
      }
    }
    return out;
  }

  function utf8Decode(bytes) {
    var s = "",
      i = 0;
    while (i < bytes.length) {
      var c = bytes.charCodeAt(i++);
      if (c < 0x80) s += String.fromCharCode(c);
      else if (c < 0xe0)
        s += String.fromCharCode(((c & 31) << 6) | (bytes.charCodeAt(i++) & 63));
      else if (c < 0xf0)
        s += String.fromCharCode(
          ((c & 15) << 12) |
            ((bytes.charCodeAt(i++) & 63) << 6) |
            (bytes.charCodeAt(i++) & 63)
        );
      else {
        var cp =
          ((c & 7) << 18) |
          ((bytes.charCodeAt(i++) & 63) << 12) |
          ((bytes.charCodeAt(i++) & 63) << 6) |
          (bytes.charCodeAt(i++) & 63);
        cp -= 0x10000;
        s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023));
      }
    }
    return s;
  }

  function cstDate(ms) {
    if (!ms) return "未知";
    var d = new Date(ms + 8 * 3600 * 1000);
    return (
      d.getUTCFullYear() + "/" + (d.getUTCMonth() + 1) + "/" + d.getUTCDate()
    );
  }
  function cstTime(ms) {
    if (!ms) return "";
    var d = new Date(ms + 8 * 3600 * 1000);
    function p(n) {
      return n < 10 ? "0" + n : String(n);
    }
    return (
      d.getUTCFullYear() + "/" + (d.getUTCMonth() + 1) + "/" + d.getUTCDate() +
      " " + p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" + p(d.getUTCSeconds())
    );
  }

  var accountId = "";
  var exp = 0;
  var jwtDeviceId = "";
  try {
    var parts = token.replace(/^Bearer\s+/i, "").split(".");
    if (parts.length >= 2) {
      var payload = JSON.parse(utf8Decode(b64urlDecode(parts[1])));
      exp = Number(payload.exp || 0) || 0;
      var sub = payload.sub;
      if (typeof sub === "string") {
        try {
          sub = JSON.parse(sub);
        } catch (e7) {}
      }
      if (sub && typeof sub === "object") {
        accountId = String(
          (sub.accountInfoDTO && sub.accountInfoDTO.accountId) || ""
        );
        jwtDeviceId = String(
          (sub.accountLoginInfoDTO &&
            sub.accountLoginInfoDTO.lastLoginDeviceId) ||
            ""
        );
      }
    }
  } catch (e8) {}

  /* ---------- 组织通知 ---------- */
  var lines = [];
  lines.push("✅ 已找到 Token（存储键 " + STORE_KEY + "）");
  if (accountId) lines.push("账号: " + accountId);
  if (jwtDeviceId || deviceId) lines.push("设备 ID: " + (deviceId || jwtDeviceId));
  if (exp) {
    var left = Math.floor((exp * 1000 - Date.now()) / 86400000);
    lines.push(
      "有效期至: " + cstDate(exp * 1000) +
        (left >= 0 ? "（剩余 " + left + " 天）" : "（已过期）")
    );
  }
  if (savedAt) lines.push("存储时间: " + cstTime(savedAt));
  lines.push("");
  lines.push("完整 Token（也已尝试复制到剪贴板）：");
  lines.push(token);

  notify("极氪 Token 自检", lines.join("\n"), token);
  try {
    console.log(
      "[Token自检] " + (accountId || "未知账号") + " | 有效期 " + (exp ? cstDate(exp * 1000) : "未知")
    );
  } catch (e9) {}
  finish();
})();
