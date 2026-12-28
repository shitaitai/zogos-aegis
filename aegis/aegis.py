# -*- coding: utf-8 -*-
"""
ZOGOS AEGIS // 公网穿透暴露面防御中枢
------------------------------------------------
设计铁律（见 README.md）：
  1. 控制面只监听 127.0.0.1，永不通过任何隧道对外暴露；
  2. 只允许回环来源 + 回环 Host + 会话 Token + 同源 Origin 的 POST 改状态；
  3. 任何伪造/越权/蜜罐探测 -> 记事件 + 触发自锁（拒绝一切状态变更 N 秒）；
  4. 防御只碰自己创建的东西（防火墙规则组 ZOGOS-AEGIS），绝不改 SakuraFrp、代理、DNS；
  5. 规则持久化在 Windows 防火墙里：进程被杀/界面关掉，防御仍然生效；
  6. 没管理员权限时如实报「待提权」，绝不假装已封锁。
纯标准库，Python 3.8+。
"""
import ctypes
import csv
import io
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(HERE, "config.json")
STATE_PATH = os.path.join(HERE, "aegis_state.json")
EVENTS_PATH = os.path.join(HERE, "aegis_events.jsonl")
HTML_PATH = os.path.join(HERE, "Aegis控制台.html")
FW_GROUP = "ZOGOS-AEGIS"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

DEFAULT_CFG = {
    "port": 8788,
    "bind": "127.0.0.1",
    "watch_interval": 25,
    "sakurafrp_config": r"C:\ProgramData\SakuraFrpService\config.json",
    "policy": {
        "port_fence": {"ports": [445, 135, 139, 5040, 5357, 7680, 59869, 39171, 39172, 39173, 7790]},
        "legacy_remote": {"ports": [3389, 4899]},
        "tunnel_watch": {"bad_ports": [3389, 4899, 445, 135, 139, 8788, 8777], "bad_names": []}
    },
    "tunnel_baseline": []
}

RISK_LABELS = {
    3389: ("high", "RDP 远程桌面"),
    4899: ("high", "Radmin Server V3 远控"),
    445: ("high", "SMB 文件共享"),
    135: ("high", "RPC 端点映射"),
    139: ("high", "NetBIOS"),
    59869: ("mid", "罗技外设本地服务"),
    39171: ("mid", "希沃 EasiUpdate 更新器"),
    39172: ("mid", "希沃 EasiUpdate 更新器"),
    39173: ("mid", "希沃 EasiUpdate 更新器"),
    7790: ("mid", "本机模型网关 OC-HA（token 为空=无鉴权）"),
    5040: ("low", "CDP 邻近设备服务"),
    5357: ("low", "WSD 设备发现"),
    7680: ("low", "交付优化 DoSvc"),
    7788: ("info", "创世神纪元大世界服（走隧道）"),
    25565: ("info", "Minecraft 服务端（走隧道）"),
    7210: ("info", "PVE 联机服（走隧道）"),
    3080: ("info", "dsh（仅回环，不得对外）"),
}

LOCK = threading.RLock()
CFG = {}
STATE = {"master": False, "modules": {"port_fence": False, "legacy_remote": False,
                                       "tunnel_watch": False, "surface_scan": False}}
EVENTS = []
SEQ = 0
LOCKDOWN_UNTIL = 0.0
TOKEN = secrets.token_urlsafe(24)
SNAP = {"tunnels": [], "tunnel_error": None, "listeners": [], "tunnel_checked": 0}
FW_RULES = 0
INCIDENTS = 0
LAST_SCAN = 0.0
DEFENDER = {"ok": None}
_last_incident_ts = 0.0


# ------------------------------------------------------------------ 基础工具

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
        out = p.stdout.decode("mbcs", "replace") if os.name == "nt" else p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("mbcs", "replace") if os.name == "nt" else p.stderr.decode("utf-8", "replace")
        return p.returncode, out, err
    except Exception as e:
        return -1, "", str(e)


def _ps(script, timeout=25):
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-Command", script], timeout)


def add_event(level, msg, force_log=False):
    global SEQ
    with LOCK:
        SEQ += 1
        ev = {"seq": SEQ, "ts": time.time(), "level": level, "msg": msg}
        EVENTS.append(ev)
        if len(EVENTS) > 400:
            del EVENTS[:100]
    try:
        with open(EVENTS_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except Exception:
        pass


def incident(msg):
    """外部诱导关闭 / 伪造控制请求：记事件 + 自锁。"""
    global LOCKDOWN_UNTIL, INCIDENTS, _last_incident_ts
    now = time.time()
    with LOCK:
        INCIDENTS += 1
        _last_incident_ts = now
        LOCKDOWN_UNTIL = now + 120.0
    add_event("CRIT", "未授权控制请求：" + msg + " → 已拒绝并自锁 120s", force_log=True)


# ------------------------------------------------------------------ 防火墙（端口护栏）

def fw_rule_names(ports):
    return ["AEGIS-BLOCK-TCP-%d" % p for p in ports]


def fw_count_rules():
    rc, out, _ = _ps("(Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | Measure-Object).Count" % FW_GROUP, 20)
    try:
        return int(out.strip().splitlines()[-1])
    except Exception:
        return 0


def fw_apply(ports):
    """按端口列表补齐 AEGIS 阻断规则（需管理员）。返回 (ok, detail)。"""
    if not is_admin():
        return False, "需要管理员权限（请用「以管理员身份启动Aegis.bat」）"
    if not ports:
        return True, "端口列表为空"
    plist = ",".join(str(int(p)) for p in ports)
    script = (
        "$ErrorActionPreference='Stop';"
        "foreach($p in @(%s)){"
        "  $n='AEGIS-BLOCK-TCP-'+$p;"
        "  if(-not (Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue)){"
        "    New-NetFirewallRule -DisplayName $n -Group '%s' -Direction Inbound -Action Block "
        "-Protocol TCP -LocalPort $p -Profile Any -Description 'ZOGOS AEGIS port fence' | Out-Null"
        "  }"
        "};'OK'" % (plist, FW_GROUP))
    rc, out, err = _ps(script, 30)
    if rc == 0 and "OK" in out:
        return True, "已封锁 %d 个端口" % len(ports)
    return False, ("应用失败：" + (err or out).strip().splitlines()[-1][:120]) if (err or out).strip() else "应用失败"


def fw_remove_all():
    if not is_admin():
        return False, "需要管理员权限"
    rc, out, err = _ps("Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; 'OK'" % FW_GROUP, 25)
    return (rc == 0), ("已清除" if rc == 0 else "清除失败")


def _policy_ports(mod):
    return list(CFG.get("policy", {}).get(mod, {}).get("ports", []))


def enforce_fw():
    """按当前模块状态收敛防火墙（补齐或清除规则）。"""
    global FW_RULES
    want = []
    with LOCK:
        if STATE["modules"].get("port_fence"):
            want += _policy_ports("port_fence")
        if STATE["modules"].get("legacy_remote"):
            want += _policy_ports("legacy_remote")
    if not is_admin():
        FW_RULES = 0
        return
    if want:
        ok, detail = fw_apply(want)
    else:
        ok, detail = fw_remove_all()
    FW_RULES = fw_count_rules() if is_admin() else 0
    if not ok and is_admin():
        add_event("WARN", "防火墙收敛：" + detail)


# ------------------------------------------------------------------ 隧道哨兵（SakuraFrp 只读）

def fetch_tunnels():
    cfgp = CFG.get("sakurafrp_config", "")
    tg = _load_json(cfgp, {}) if cfgp and os.path.isfile(cfgp) else {}
    tok = tg.get("token", "") if isinstance(tg, dict) else ""
    if not tok:
        return None, "读不到 SakuraFrp 访问令牌（未安装或配置缺失）"
    try:
        req = urllib.request.Request("https://api.natfrp.com/v4/tunnels",
                                     headers={"Authorization": "Bearer " + tok,
                                              "User-Agent": "ZOGOS-AEGIS/1.0"})
        with urllib.request.urlopen(req, timeout=12) as r:
            data = json.loads(r.read().decode("utf-8"))
        if isinstance(data, dict):
            data = data.get("data") or data.get("tunnels") or []
        return data, None
    except Exception as e:
        return None, "隧道接口不可达：" + str(e)[:80]


def eval_tunnels(raw):
    bad_ports = set(CFG.get("policy", {}).get("tunnel_watch", {}).get("bad_ports", []))
    baseline = {(t.get("name"), int(t.get("local_port", -1))) for t in CFG.get("tunnel_baseline", [])}
    out = []
    for t in raw or []:
        try:
            name = str(t.get("name", ""))
            lp = int(t.get("local_port", 0) or 0)
            online = bool(t.get("online"))
            if not online:
                out.append({"name": name, "local_port": lp, "remote": str(t.get("remote", "")),
                            "node": t.get("node"), "online": False, "risk": "off", "tag": "离线",
                            "type": t.get("type", "tcp")})
                continue
            risk = "ok"
            tag = "白名单"
            if lp in bad_ports:
                risk, tag = "danger", "高危映射!"
            elif baseline and (name, lp) not in baseline:
                risk, tag = "warn", "未登记隧道!"
            out.append({"name": name, "local_port": lp, "remote": str(t.get("remote", "")),
                        "node": t.get("node"), "online": online, "risk": risk, "tag": tag,
                        "type": t.get("type", "tcp")})
        except Exception:
            continue
    return out


# ------------------------------------------------------------------ 暴露面巡检

def _proc_names():
    names = {}
    rc, out, _ = _run(["tasklist", "/fo", "csv", "/nh"], 15)
    if rc == 0:
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 2:
                try:
                    names[int(row[1])] = row[0]
                except Exception:
                    pass
    return names


def scan_listeners():
    rc, out, _ = _run(["netstat", "-ano", "-p", "tcp"], 15)
    raw = []
    if rc == 0:
        for line in out.splitlines():
            m = re.match(r"^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$", line)
            if not m:
                continue
            if "LISTEN" not in m.group(3).upper():
                continue
            try:
                addr, pstr = m.group(1).rsplit(":", 1)
                port = int(pstr)
            except Exception:
                continue
            if addr.startswith("127.") or addr in ("[::1]", "::1"):
                continue
            raw.append((addr, port, int(m.group(4))))
    names = _proc_names()
    seen = set()
    lst = []
    for addr, port, pid in raw:
        key = (port, pid)
        if key in seen:
            continue
        seen.add(key)
        lv, note = RISK_LABELS.get(port, ("low", ""))
        lst.append({"addr": addr, "port": port, "pid": pid,
                    "proc": names.get(pid, "?"), "risk": lv, "note": note})
    lst.sort(key=lambda x: ({"high": 0, "mid": 1, "low": 2, "info": 3}.get(x["risk"], 3), x["port"]))
    return lst


def scan_defender():
    rc, out, _ = _ps("try{$s=Get-MpComputerStatus;$true.ToString()+'|'+$s.RealTimeProtectionEnabled+'|'+$s.AntivirusEnabled}catch{'ERR'}", 20)
    try:
        parts = out.strip().splitlines()[-1].split("|")
        if parts[0] == "True":
            return {"ok": True, "realtime": parts[1] == "True", "av": parts[2] == "True"}
    except Exception:
        pass
    return {"ok": None, "realtime": None, "av": None}


# ------------------------------------------------------------------ 后台巡检线程

def refresh(force_scan=False):
    global LAST_SCAN, SNAP
    now = time.time()
    with LOCK:
        tw_on = STATE["modules"].get("tunnel_watch")
        ss_on = STATE["modules"].get("surface_scan") or True  # 巡检只读，常开不打扰
    if tw_on:
        raw, err = fetch_tunnels()
        if err:
            with LOCK:
                SNAP["tunnel_error"] = err
            add_event("WARN", err)
        else:
            tl = eval_tunnels(raw)
            with LOCK:
                SNAP["tunnels"] = tl
                SNAP["tunnel_error"] = None
                SNAP["tunnel_checked"] = now
            for t in tl:
                if t["online"] and t["risk"] == "danger":
                    add_event("CRIT", "隧道哨兵：高危映射 %s → 本机 %d 端口（%s）" % (t["name"], t["local_port"], t["tag"]))
                elif t["online"] and t["risk"] == "warn":
                    add_event("WARN", "隧道哨兵：发现未登记隧道 %s → 本机 %d" % (t["name"], t["local_port"]))
    else:
        with LOCK:
            SNAP["tunnel_error"] = None
    if ss_on or force_scan:
        lst = scan_listeners()
        with LOCK:
            SNAP["listeners"] = lst
            LAST_SCAN = time.time()


def worker():
    # 启动即把防火墙收敛一次（fail-safe：上次开了防御但规则丢了会自动补回）
    try:
        enforce_fw()
    except Exception:
        pass
    add_event("INFO", "AEGIS 防御中枢上线 · 控制面 127.0.0.1:%d · 管理员=%s" % (CFG.get("port", 8788), "是" if is_admin() else "否"))
    while True:
        try:
            refresh()
            if time.time() - _last_defender_check[0] > 120:
                DEFENDER.update(scan_defender())
                _last_defender_check[0] = time.time()
        except Exception as e:
            add_event("WARN", "巡检异常：" + str(e)[:80])
        time.sleep(max(8, int(CFG.get("watch_interval", 25))))


_last_defender_check = [0.0]


# ------------------------------------------------------------------ 请求处理

ALLOWED_HOSTS = set()


def _host_ok(h):
    return (h or "").strip().lower() in ALLOWED_HOSTS


def build_status():
    now = time.time()
    with LOCK:
        master = STATE["master"]
        mods = dict(STATE["modules"])
        tunnels = list(SNAP["tunnels"])
        terr = SNAP["tunnel_error"]
        listeners = list(SNAP["listeners"])
        lockdown_until = LOCKDOWN_UNTIL
        incidents = INCIDENTS
        seq = SEQ
        fw_rules = FW_RULES
        last_scan = LAST_SCAN
    high = [l for l in listeners if l["risk"] == "high"]
    mid = [l for l in listeners if l["risk"] == "mid"]
    online_t = [t for t in tunnels if t["online"]]
    admin = is_admin()
    blocked_ports = []
    if mods.get("port_fence"):
        blocked_ports += _policy_ports("port_fence")
    if mods.get("legacy_remote"):
        blocked_ports += _policy_ports("legacy_remote")
    # 没提权时防火墙规则并不存在，风险不能算“已封锁”
    eff_ports = blocked_ports if admin else []
    unlocked_high = [l for l in high + mid if l["port"] not in eff_ports]

    pf_on = mods.get("port_fence")
    pf_enf = bool(pf_on and admin and fw_rules > 0)
    lr_on = mods.get("legacy_remote")
    lr_enf = bool(lr_on and admin and fw_rules > 0)

    modules = [
        {"id": "port_fence", "name": "端口护栏", "code": "PORT FENCE", "locked": False,
         "on": pf_on, "enforced": pf_enf, "requires_admin": True, "tone": "cyan",
         "desc": "封锁 LAN 侧高危入站端口（445/135/139/59869/39171-3/5040/5357/7680/7790）。回环流量不受影响，dsh 隧道照常。",
         "detail": ("已封锁 %d 条规则" % fw_rules) if pf_enf else ("已勾选 %d 个端口 · 待管理员提权生效" % len(_policy_ports("port_fence")) if pf_on else "未启用 · 高危端口对局域网敞开")},
        {"id": "tunnel_watch", "name": "隧道哨兵", "code": "TUNNEL WATCH", "locked": False,
         "on": mods.get("tunnel_watch"), "enforced": bool(mods.get("tunnel_watch") and not terr),
         "requires_admin": False, "tone": "violet",
         "desc": "轮询 SakuraFrp 隧道表：白名单核验、高危端口映射告警、新隧道出现即警。只读，不动任何隧道。",
         "detail": (terr if terr else ("在线 %d / 共 %d 条 · 最后核验 %s" % (len(online_t), len(tunnels),
                   time.strftime("%H:%M:%S", time.localtime(SNAP.get("tunnel_checked", 0) or now)))) if mods.get("tunnel_watch") else "未启用 · 公网映射无监控")},
        {"id": "surface_scan", "name": "暴露面巡检", "code": "SURFACE SCAN", "locked": False,
         "on": True, "enforced": True, "requires_admin": False, "tone": "green",
         "desc": "实测本机 0.0.0.0 监听端口，与公网隧道交叉比对，给出真实攻击面。只读常驻。",
         "detail": "发现 %d 个对外监听 · 高危 %d · 中危 %d · 上次 %s" % (
             len(listeners), len(high), len(mid), time.strftime("%H:%M:%S", time.localtime(last_scan or now)))},
        {"id": "guard_trap", "name": "自锁守卫", "code": "SELF-LOCK TRAP", "locked": True,
         "on": True, "enforced": True, "requires_admin": False, "tone": "amber",
         "desc": "防外部诱导关闭：仅回环 + Host 白名单 + 一次性会话令牌 + 同源校验 + 蜜罐路径；任何越权尝试触发 120s 自锁。",
         "detail": "永久武装 LOCKED · 已拦截 %d 次违规尝试%s" % (incidents, (" · 自锁中 %.0fs" % max(0, lockdown_until - now)) if lockdown_until > now else "")},
        {"id": "legacy_remote", "name": "旧式远控封锁", "code": "LEGACY REMOTE", "locked": False,
         "on": lr_on, "enforced": lr_enf, "requires_admin": True, "tone": "red",
         "desc": "封锁 3389（RDP 远程桌面）与 4899（Radmin Server V3）的入站。若你平时用它们远程本机，别开。",
         "detail": ("已封锁 3389/4899" if lr_enf else ("已勾选 · 待管理员提权生效" if lr_on else "未启用 · 3389/4899 对局域网敞开（RDP 有 NLA）"))},
    ]
    # 威胁等级
    level = 0
    if not admin:
        level += 1
    if unlocked_high:
        level += 2
    if any(t.get("risk") == "danger" for t in online_t):
        level += 3
    if lockdown_until > now:
        level += 2
    if master and admin and not unlocked_high:
        level = max(0, level - 2)
    level = max(0, min(5, level))
    return {
        "ts": now, "seq": seq, "version": "1.0", "port": CFG.get("port", 8788),
        "elevated": admin, "master": master, "lockdown_until": lockdown_until,
        "modules": modules,
        "stats": {"tunnels_online": len(online_t), "tunnels_total": len(tunnels),
                  "listeners": len(listeners), "high": len(high), "mid": len(mid),
                  "unlocked_risk": len(unlocked_high), "blocked_rules": fw_rules,
                  "blocked_ports": len(blocked_ports), "incidents": incidents,
                  "events": seq, "threat": level},
        "tunnels": tunnels, "tunnel_error": terr, "listeners": listeners,
        "defender": DEFENDER,
        "fw_group": FW_GROUP,
        "baseline": CFG.get("tunnel_baseline", []),
        "policy_ports": {"port_fence": _policy_ports("port_fence"), "legacy_remote": _policy_ports("legacy_remote")},
    }


def set_master(on):
    with LOCK:
        if on:
            STATE["master"] = True
            STATE["modules"]["port_fence"] = True
            STATE["modules"]["tunnel_watch"] = True
            STATE["modules"]["surface_scan"] = True
            # legacy_remote 保持用户自己的选择，不强制打开
        else:
            STATE["master"] = False
            for k in STATE["modules"]:
                STATE["modules"][k] = False
        _save_json(STATE_PATH, STATE)
    add_event("CRIT" if not on else "INFO", "总闸：" + ("防御协议已启动" if on else "防御已解除，全部模块关闭"))
    enforce_fw()
    refresh(force_scan=True)


def set_module(mid, on):
    if mid not in ("port_fence", "legacy_remote", "tunnel_watch", "surface_scan"):
        return False, "未知模块"
    with LOCK:
        STATE["modules"][mid] = bool(on)
        # 手工关掉任一核心模块 -> 总闸不再算“全开”
        core = ["port_fence", "tunnel_watch"]
        if STATE["master"] and any(not STATE["modules"].get(k) for k in core):
            STATE["master"] = False
        if on and all(STATE["modules"].get(k) for k in core):
            STATE["master"] = True
        _save_json(STATE_PATH, STATE)
    add_event("INFO" if on else "WARN", "模块 %s → %s" % (mid, "开启" if on else "关闭"))
    enforce_fw()
    if mid == "tunnel_watch" and on:
        refresh()
    return True, "ok"


class Handler(BaseHTTPRequestHandler):
    server_version = "AEGIS/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    # ---- 通用响应
    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    # ---- 守卫：来源 / Host（防 DNS rebinding）/ 蜜罐路径
    def _guard(self, is_post):
        ra = self.client_address[0] if self.client_address else ""
        host = self.headers.get("Host", "")
        if ra not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            incident("非回环来源 %s 访问 %s" % (ra, self.path))
            self._json(403, {"ok": False, "error": "forbidden: non-loopback client"})
            return False
        if not _host_ok(host):
            incident("Host 伪造/外部域名 %r 访问 %s" % (host, self.path))
            self._json(403, {"ok": False, "error": "forbidden: host not allowed"})
            return False
        path = self.path.split("?", 1)[0]
        for k in ("/__admin", "/api/disable", "/.env", "/wp-admin", "/actuator", "/admin",
                  "/api/shutdown", "/api/kill", "/api/off", "/api/auto-disable"):
            if path.lower().startswith(k):
                incident("蜜罐/诱导关闭路径命中 %s" % path)
                self._json(403, {"ok": False, "error": "forbidden: honeypot"})
                return False
        if is_post:
            origin = self.headers.get("Origin", "")
            if origin:
                ok_origins = {"http://" + h for h in ALLOWED_HOSTS}
                if origin.rstrip("/").lower() not in ok_origins:
                    incident("跨源 POST（Origin=%s）" % origin[:80])
                    self._json(403, {"ok": False, "error": "forbidden: cross-origin"})
                    return False
            sfs = (self.headers.get("Sec-Fetch-Site") or "").lower()
            if sfs and sfs not in ("same-origin", "none"):
                incident("Sec-Fetch-Site=%s 拒绝" % sfs)
                self._json(403, {"ok": False, "error": "forbidden: fetch-site"})
                return False
            if (self.headers.get("X-Aegis-Token") or "") != TOKEN:
                incident("会话令牌缺失/错误（可能的外来诱导关闭尝试）")
                self._json(403, {"ok": False, "error": "forbidden: bad token"})
                return False
        return True

    def _lockdown_left(self):
        return max(0.0, LOCKDOWN_UNTIL - time.time())

    # ---- GET
    def do_GET(self):
        if not self._guard(False):
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                with open(HTML_PATH, "r", encoding="utf-8") as f:
                    html = f.read()
                html = html.replace("__AEGIS_TOKEN__", TOKEN)
                self._send(200, html, "text/html; charset=utf-8")
            except Exception as e:
                self._send(500, "控制台页面缺失：" + str(e), "text/plain; charset=utf-8")
            return
        if path == "/api/status":
            self._json(200, {"ok": True, "data": build_status()})
            return
        if path == "/api/events":
            try:
                since = int((self.path.split("since=")[1].split("&")[0]) if "since=" in self.path else 0)
            except Exception:
                since = 0
            with LOCK:
                ev = [e for e in EVENTS if e["seq"] > since]
            self._json(200, {"ok": True, "events": ev, "seq": SEQ})
            return
        if path == "/api/session":
            self._json(200, {"ok": True, "token": TOKEN})
            return
        self._json(404, {"ok": False, "error": "not found"})

    # ---- POST
    def do_POST(self):
        if not self._guard(True):
            return
        path = self.path.split("?", 1)[0]
        try:
            ln = int(self.headers.get("Content-Length", "0") or "0")
        except Exception:
            ln = 0
        if ln > 16384:
            self._json(413, {"ok": False, "error": "too large"})
            return
        raw = self.rfile.read(ln) if ln > 0 else b"{}"
        if self._lockdown_left() > 0:
            add_event("WARN", "自锁期内拒绝变更请求 %s（剩余 %.0fs）" % (path, self._lockdown_left()))
            self._json(423, {"ok": False, "error": "self-lock engaged", "retry_after": int(self._lockdown_left())})
            return
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            self._json(400, {"ok": False, "error": "bad json"})
            return
        if path == "/api/master":
            set_master(bool(body.get("on")))
            self._json(200, {"ok": True, "data": build_status()})
            return
        if path == "/api/module":
            ok, detail = set_module(str(body.get("id", "")), bool(body.get("on")))
            if not ok:
                self._json(400, {"ok": False, "error": detail})
            else:
                self._json(200, {"ok": True, "data": build_status()})
            return
        if path == "/api/scan":
            refresh(force_scan=True)
            add_event("INFO", "手动触发暴露面巡检")
            self._json(200, {"ok": True, "data": build_status()})
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_PUT(self):
        self._json(405, {"ok": False, "error": "method not allowed"})

    do_DELETE = do_PUT
    do_PATCH = do_PUT


def main():
    global CFG
    CFG = _load_json(CFG_PATH, DEFAULT_CFG)
    for k, v in DEFAULT_CFG.items():
        CFG.setdefault(k, v)
    st = _load_json(STATE_PATH, None)
    if isinstance(st, dict) and isinstance(st.get("modules"), dict):
        STATE.update(st)
        for k in ("port_fence", "legacy_remote", "tunnel_watch", "surface_scan"):
            STATE["modules"].setdefault(k, False)
        if not is_admin():
            # 非管理员启动且重启前占着防御：保留已勾选状态，UI 会如实显示“待提权”
            pass
    port = int(CFG.get("port", 8788))
    for h in ("127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port):
        ALLOWED_HOSTS.add(h.lower())
    t = threading.Thread(target=worker, daemon=True)
    t.start()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    print("ZOGOS AEGIS listening on http://127.0.0.1:%d/  admin=%s" % (port, is_admin()))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()