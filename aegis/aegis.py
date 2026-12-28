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
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import secrets
import socket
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
TRACE_PATH = os.path.join(HERE, "aegis_intel.json")
TRAP_PATH = os.path.join(HERE, "aegis_trap.json")
HTML_PATH = os.path.join(HERE, "Aegis控制台.html")
KEY_PATH = os.path.join(HERE, "aegis_control.key")
CONTROL_KEY = ""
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
        "tunnel_watch": {"bad_ports": [3389, 4899, 445, 135, 139, 8788, 8777], "bad_names": []},
        "tunnel_probe": {"allowed_open_ports": [], "timeout": 2.5},
        "relay_guard": {"path": r"D:\astra87\relay\guard.json", "tokensPerDay": 120000,
                        "sessionsPerDay": 40, "chatPerMinute": 12}
    },
    "tunnel_baseline": [],
    "trace": {
        "enabled": True,
        "auto_block": True,
        "auto_block_score": 70,
        "block_ttl_min": 60,
        "relay_db": r"D:\astra87\relay\relay.db",
        "import_relay": True,
        "honeypot_paths": ["/__canary", "/__trap", "/api/__canary", "/api/__trap"],
        "trap_files": [r"C:\Users\85190\Desktop\ZOGOS.txt"],
        "bait_tokens": ["ocgw-zogos-", "zogos_9a0f5e2c", "zogos-2b8d6e1f", "zogos-77e1a0c3"],
        "geo_api": "http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,mobile,proxy,hosting,query&lang=zh-CN"
    }
}
INTEL = {"ips": {}}
TRAP = {"files": {}}
_last_relay_import = [0.0]

CORE_MODULES = ("port_fence", "tunnel_watch", "tunnel_probe", "relay_guard")
ALL_MODULES = CORE_MODULES + ("surface_scan", "legacy_remote")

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
                                       "tunnel_watch": False, "surface_scan": False,
                                       "tunnel_probe": False, "relay_guard": False}}
EVENTS = []
SEQ = 0
LOCKDOWN_UNTIL = 0.0
TOKEN = secrets.token_urlsafe(24)
SNAP = {"tunnels": [], "tunnel_error": None, "listeners": [], "tunnel_checked": 0,
        "probes": {}, "probe_checked": 0}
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


def incident(msg, meta=None, weight=45, force_block=False):
    """外部诱导关闭 / 伪造控制请求：记事件 + 自锁 + TRACE 反溯记录。"""
    global LOCKDOWN_UNTIL, INCIDENTS, _last_incident_ts
    now = time.time()
    with LOCK:
        INCIDENTS += 1
        _last_incident_ts = now
        LOCKDOWN_UNTIL = now + 120.0
    add_event("CRIT", "未授权控制请求：" + msg + " → 已拒绝并自锁 120s", force_log=True)
    try:
        trace_note(meta, msg, weight=weight, force_block=force_block)
    except Exception as e:
        add_event("WARN", "TRACE 记录失败：" + str(e)[:80])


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


# ------------------------------------------------------------------ 隧道体检（应用层探测，只读）

def _probe_one(port, timeout):
    """对 127.0.0.1:<port> 发一次 HTTP GET /，判断门后服务的鉴权姿态。"""
    try:
        c = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
        c.request("GET", "/")
        r = c.getresponse()
        code = r.status
        try:
            r.read(256)
        except Exception:
            pass
        try:
            c.close()
        except Exception:
            pass
        if code in (401, 403):
            return {"state": "auth", "code": code}
        if code < 400:
            return {"state": "open", "code": code}
        return {"state": "err", "code": code}
    except ConnectionRefusedError:
        return {"state": "down", "code": 0}
    except socket.timeout:
        return {"state": "nonhttp", "code": 0}
    except ConnectionResetError:
        return {"state": "nonhttp", "code": 0}
    except Exception as e:
        if "refused" in str(e).lower():
            return {"state": "down", "code": 0}
        return {"state": "nonhttp", "code": 0}


def run_probes(tunnels):
    """给每条在线隧道打一个应用层体检标签（回环访问 127.0.0.1:<本地端口>）。"""
    pol = CFG.get("policy", {}).get("tunnel_probe", {})
    timeout = float(pol.get("timeout", 2.5))
    out = {}
    for t in tunnels or []:
        if not t.get("online"):
            continue
        lp = int(t.get("local_port", 0) or 0)
        if lp <= 0 or lp > 65535:
            continue
        out[t["name"]] = _probe_one(lp, timeout)
    return out


def probe_label(p):
    if not p:
        return ""
    st = p.get("state")
    code = p.get("code") or 0
    if st == "auth":
        return "%d 需令牌✓" % code
    if st == "open":
        return "%d 公开响应!" % code
    if st == "err":
        return "HTTP %d" % code
    if st == "down":
        return "本地未监听"
    if st == "nonhttp":
        return "非 HTTP/无应答"
    return str(st)


# ------------------------------------------------------------------ relay 护栏开关（写 guard.json，即时生效）

def relay_guard_path():
    return CFG.get("policy", {}).get("relay_guard", {}).get("path") or r"D:\astra87\relay\guard.json"


def apply_relay_guard(on):
    """AEGIS relay_guard 模块：写 relay 的 guard.json。返回 (ok, detail)。"""
    pol = CFG.get("policy", {}).get("relay_guard", {})
    p = relay_guard_path()
    body = {"enabled": bool(on)}
    if on:
        body.update({"tokensPerDay": int(pol.get("tokensPerDay", 120000)),
                     "sessionsPerDay": int(pol.get("sessionsPerDay", 40)),
                     "chatPerMinute": int(pol.get("chatPerMinute", 12)),
                     "by": "ZOGOS-AEGIS"})
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + ".tmp", "w", encoding="utf-8") as f:
            json.dump(body, f, ensure_ascii=False)
        os.replace(p + ".tmp", p)
        if on:
            return True, "relay 限流护栏已开：%d token/天 · %d 会话/天 · %d 条/分" % (
                body["tokensPerDay"], body["sessionsPerDay"], body["chatPerMinute"])
        return True, "未启用 · relay 按 config.json 原配额（400k token/天）"
    except Exception as e:
        return False, "写 guard.json 失败：" + str(e)[:80]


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
            # 先把体检结果挂好，再原子替换 SNAP，避免状态轮询看到"没体检"的闪烁
            with LOCK:
                tp_now = STATE["modules"].get("tunnel_probe")
            if tp_now and tl:
                try:
                    _pr = run_probes(tl)
                    for _t in tl:
                        if _t.get("name") in _pr:
                            _t["probe"] = _pr[_t["name"]]
                except Exception:
                    pass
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
    # 隧道体检：只读 HTTP 探测每条在线隧道门后的鉴权姿态
    with LOCK:
        tp_on = STATE["modules"].get("tunnel_probe")
        cur_tunnels = list(SNAP["tunnels"])
    if tp_on and cur_tunnels and any(t.get("online") and not t.get("probe") for t in cur_tunnels):
        probes = run_probes(cur_tunnels)
        allowed = set(int(x) for x in CFG.get("policy", {}).get("tunnel_probe", {}).get("allowed_open_ports", []) if str(x).isdigit())
        with LOCK:
            SNAP["probes"] = probes
            SNAP["probe_checked"] = now
            for t in SNAP["tunnels"]:
                p = probes.get(t.get("name"))
                if p is not None:
                    t["probe"] = p
    if tp_on and cur_tunnels:
        allowed = set(int(x) for x in CFG.get("policy", {}).get("tunnel_probe", {}).get("allowed_open_ports", []) if str(x).isdigit())
        with LOCK:
            SNAP["probe_checked"] = SNAP.get("probe_checked") or now
            seen = SNAP.setdefault("_probe_warned", set())
            for t in SNAP["tunnels"]:
                p = t.get("probe") or {}
                if t.get("online") and p.get("state") == "open" and int(t.get("local_port", 0)) not in allowed:
                    key = (t.get("name"), int(t.get("local_port", 0)))
                    if key not in seen:
                        seen.add(key)
                        add_event("WARN", "隧道体检：%s → 本机 %d 无鉴权响应(HTTP %s)，建议加令牌或加白名单" % (
                            t.get("name"), t.get("local_port"), p.get("code")))
    if ss_on or force_scan:
        lst = scan_listeners()
        with LOCK:
            SNAP["listeners"] = lst
            LAST_SCAN = time.time()


def worker():
    # 启动即把防火墙 / relay 护栏收敛一次（fail-safe：上次开了防御但状态丢了会自动补回）
    try:
        enforce_fw()
    except Exception:
        pass
    try:
        if STATE["modules"].get("relay_guard"):
            apply_relay_guard(True)
    except Exception:
        pass
    add_event("INFO", "AEGIS 防御中枢上线 · 控制面 127.0.0.1:%d · 管理员=%s" % (CFG.get("port", 8788), "是" if is_admin() else "否"))
    while True:
        try:
            refresh()
            trace_maintain()
            try:
                trap_check()
            except Exception:
                pass
            if time.time() - _last_defender_check[0] > 120:
                DEFENDER.update(scan_defender())
                _last_defender_check[0] = time.time()
        except Exception as e:
            add_event("WARN", "巡检异常：" + str(e)[:80])
        time.sleep(max(8, int(CFG.get("watch_interval", 25))))


_last_defender_check = [0.0]


# ------------------------------------------------------------------ TRACE 反入侵溯源 / 反定位 / 截断标记

GEO_BUSY = set()


def _ip_kind(ip):
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except Exception:
        return "unknown"
    if a.is_loopback:
        return "loopback"
    if a.is_private:
        return "private"
    return "public"


def _trim_ip(s):
    s = (s or "").strip()
    if s.startswith("::ffff:"):
        s = s[7:]
    try:
        ipaddress.ip_address(s)
        return s
    except Exception:
        return ""


def _trace_cfg():
    t = CFG.get("trace") or {}
    return t if isinstance(t, dict) else {}


def _trace_save():
    try:
        _save_json(TRACE_PATH, INTEL)
    except Exception:
        pass


def _trace_rec(ip):
    """需持 LOCK 调用。"""
    recs = INTEL.setdefault("ips", {})
    rec = recs.get(ip)
    if not rec:
        rec = {"ip": ip, "kind": _ip_kind(ip), "via": "peer", "score": 0, "hits": 0,
               "first": 0, "last": 0, "status": "watched", "tags": [], "evidence": [],
               "geo": None, "hostname": ""}
        recs[ip] = rec
    return rec


def _geo_lookup(ip):
    """公网 IP 反定位：ip-api.com 免费接口（45 次/分），成功缓存；失败保留空。"""
    tpl = _trace_cfg().get("geo_api") or DEFAULT_CFG["trace"]["geo_api"]
    url = tpl.format(ip=ip)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ZOGOS-AEGIS/1.2"})
        with urllib.request.urlopen(req, timeout=5) as r:
            j = json.loads(r.read().decode("utf-8", "replace"))
        if isinstance(j, dict) and j.get("status") == "success":
            geo = {k: j.get(k) for k in ("country", "regionName", "city", "isp", "org", "as",
                                          "mobile", "proxy", "hosting", "query")}
            geo["src"] = "ip-api.com"
            geo["ts"] = time.time()
            return geo, ""
        return None, str((j or {}).get("message") or "lookup failed")[:80]
    except Exception as e:
        return None, str(e)[:80]


def _trace_enrich(ip):
    """异步补全归属地 / 反查主机名 / 粗判是否代理机房。"""
    if ip in GEO_BUSY:
        return
    GEO_BUSY.add(ip)
    try:
        with LOCK:
            rec = _trace_rec(ip)
            kind = rec["kind"]
        if kind == "public":
            geo, err = _geo_lookup(ip)
            host = ""
            try:
                host = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass
            with LOCK:
                rec = _trace_rec(ip)
                if geo:
                    rec["geo"] = geo
                    rec["geo_err"] = ""
                elif err:
                    rec["geo_err"] = err
                if host:
                    rec["hostname"] = host
                # 机房/代理 IP 加权（仅加一次）
                if geo and not rec.get("geo_scored"):
                    rec["geo_scored"] = True
                    if geo.get("proxy") or geo.get("hosting"):
                        rec["score"] = min(100, int(rec.get("score", 0)) + 15)
                        if "机房/代理" not in rec["tags"]:
                            rec["tags"].append("机房/代理")
            _trace_save()
        else:
            host = ""
            try:
                host = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass
            if host:
                with LOCK:
                    _trace_rec(ip)["hostname"] = host
    finally:
        GEO_BUSY.discard(ip)


def _trace_rule_name(ip):
    return "AEGIS-TRACE-" + re.sub(r"[^0-9A-Za-z]", "_", ip)[:60]


def block_ip(ip, reason="manual", minutes=60, auto=False):
    """截断：写 Windows 防火墙入站拦截（管理员）或标记待提权；回环源只标记不可封。"""
    ip = _trim_ip(ip)
    if not ip:
        return None, "非法 IP"
    now = time.time()
    kind = _ip_kind(ip)
    minutes = max(1, min(72 * 60, int(minutes or 60)))
    with LOCK:
        rec = _trace_rec(ip)
        rec["block_reason"] = str(reason)[:160]
        rec["block_auto"] = bool(auto)
        rec["blocked_at"] = now
        rec["block_until"] = now + minutes * 60
        if kind == "loopback":
            rec["status"] = "marked"
            rec["fw"] = False
            rec["pending"] = False
            rec["note"] = "回环/隧道后匿名源：无法按 IP 截断（封 127.0.0.1 等于封自己）"
        else:
            rec["status"] = "blocked"
            rec["note"] = ""
            if "待封禁" not in rec["tags"]:
                rec["tags"].append("待封禁")
    fw_ok = False
    if kind in ("public", "private"):
        if is_admin():
            rule = _trace_rule_name(ip)
            desc = ("ZOGOS AEGIS TRACE block " + str(reason)).replace("'", "")[:70]
            script = (
                "$ErrorActionPreference='Stop';"
                "if(-not (Get-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue)){"
                "New-NetFirewallRule -DisplayName '%s' -Group '%s-TRACE' -Direction Inbound -Action Block "
                "-RemoteAddress '%s' -Profile Any -Description '%s' | Out-Null};'OK'"
                % (rule, rule, FW_GROUP, ip, desc))
            rc, out, err = _ps(script, 25)
            fw_ok = (rc == 0 and "OK" in out)
        with LOCK:
            rec = _trace_rec(ip)
            rec["fw"] = fw_ok
            rec["pending"] = (not fw_ok)
            rec["rule"] = _trace_rule_name(ip)
        _trace_save()
        add_event("WARN", "TRACE 截断 %s（%s）：%s" % (
            ip, ("自动" if auto else "手动") + " " + reason,
            "已写入防火墙拦截规则" if fw_ok else "当前非管理员 → 待提权后生效"))
    else:
        _trace_save()
        add_event("WARN", "TRACE 标记 %s（%s）：回环/隧道后匿名源，仅标记不封禁" % (ip, reason))
    return rec, ""


def unblock_ip(ip):
    ip = _trim_ip(ip)
    if not ip:
        return None, "非法 IP"
    with LOCK:
        rec = _trace_rec(ip)
        rule = rec.get("rule") or _trace_rule_name(ip)
        was_blocked = rec.get("status") == "blocked"
    if was_blocked and _ip_kind(ip) != "loopback" and is_admin():
        _ps("Remove-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue; 'OK'" % rule, 20)
    with LOCK:
        rec = _trace_rec(ip)
        rec["status"] = "marked" if rec.get("tags") else "watched"
        rec["block_until"] = 0
        rec["fw"] = False
        rec["pending"] = False
        rec.pop("blocked_at", None)
        if "待封禁" in rec["tags"]:
            rec["tags"].remove("待封禁")
    _trace_save()
    add_event("INFO", "TRACE 解封 %s" % ip)
    return rec, ""


def mark_ip(ip, tag="重点观察"):
    ip = _trim_ip(ip)
    if not ip:
        return None, "非法 IP"
    with LOCK:
        rec = _trace_rec(ip)
        if tag and tag not in rec["tags"]:
            rec["tags"].append(str(tag)[:20])
        if rec.get("status") not in ("blocked",):
            rec["status"] = "marked"
    _trace_save()
    add_event("INFO", "TRACE 标记 %s（%s）" % (ip, tag))
    return rec, ""


def trace_note(meta, reason, weight=45, force_block=False):
    """记录一条入侵线索：确定可定位 IP（peer 优先，回环时取转发头并注明来源）、
    计分、异步反定位、超阈值自动截断。"""
    if not _trace_cfg().get("enabled", True):
        return
    meta = meta or {}
    peer = _trim_ip(meta.get("peer", ""))
    via = "socket"
    ip = peer
    if _ip_kind(peer) == "loopback":
        cand = ""
        fwd = meta.get("xff") or meta.get("xreal") or ""
        for part in str(fwd).split(","):
            c = _trim_ip(part)
            if c:
                cand = c
                break
        if cand:
            ip = cand
            via = "forwarded-head"
        else:
            ip = peer or "127.0.0.1"
            via = "loopback-only"
    now = time.time()
    with LOCK:
        # 合并转发头候选（记录 XFF 原文，UI 提示可伪造）
        rec = _trace_rec(ip)
        rec["via"] = via
        rec["hits"] = int(rec.get("hits", 0)) + 1
        if not rec.get("first"):
            rec["first"] = now
        rec["last"] = now
        rec["score"] = min(100, int(rec.get("score", 0)) + int(weight))
        rec["last_reason"] = str(reason)[:160]
        while len(rec["evidence"]) >= 12:
            rec["evidence"].pop(0)
        rec["evidence"].append({
            "ts": now, "reason": str(reason)[:140], "path": str(meta.get("path", ""))[:160],
            "method": meta.get("method", "GET"), "host": str(meta.get("host", ""))[:80],
            "ua": str(meta.get("ua", ""))[:160], "peer": peer, "xff": str(meta.get("xff", ""))[:120],
        })
        if via == "forwarded-head" and "转发头自称" not in rec["tags"]:
            rec["tags"].append("转发头自称")
        if rec["kind"] == "loopback" and "隧道后匿名" not in rec["tags"]:
            rec["tags"].append("隧道后匿名")
        if rec["kind"] == "private" and "内网设备" not in rec["tags"]:
            rec["tags"].append("内网设备")
        score = rec["score"]
        status = rec.get("status", "watched")
    _trace_save()
    if _ip_kind(ip) == "public":
        threading.Thread(target=_trace_enrich, args=(ip,), daemon=True).start()
    tcfg = _trace_cfg()
    thr = int(tcfg.get("auto_block_score", 70))
    if (force_block or score >= thr) and tcfg.get("auto_block", True) and status != "blocked":
        if _ip_kind(ip) in ("public", "private"):
            block_ip(ip, "自动截断 score=%d %s" % (score, str(reason)[:60]),
                     minutes=tcfg.get("block_ttl_min", 60), auto=True)


def trace_maintain():
    """worker 周期任务：到期自动解封 + 导入 relay 会话来源 IP（只读其 sqlite）。"""
    now = time.time()
    changed = False
    with LOCK:
        for ip, rec in list(INTEL.get("ips", {}).items()):
            bu = float(rec.get("block_until") or 0)
            if rec.get("status") == "blocked" and bu and bu < now and rec.get("block_auto"):
                rec["status"] = "marked" if rec.get("tags") else "watched"
                rec["block_until"] = 0
                rec["fw"] = False
                rec.pop("blocked_at", None)
                changed = True
                # 防火墙规则也要清（下面统一处理，不在锁内跑 PowerShell）
    if changed:
        for ip in [ip for ip, r in INTEL.get("ips", {}).items()
                   if r.get("status") != "blocked" and r.get("rule") and is_admin()]:
            _ps("Remove-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue; 'OK'" % _trace_rule_name(ip), 20)
            with LOCK:
                _trace_rec(ip)["rule"] = ""
        _trace_save()
        add_event("INFO", "TRACE：到期自动解封已完成")
    tcfg = _trace_cfg()
    if tcfg.get("import_relay", True) and time.time() - _last_relay_import[0] > 300:
        _last_relay_import[0] = time.time()
        try:
            trace_import_relay(tcfg.get("relay_db") or "")
        except Exception:
            pass


def trace_import_relay(db_path):
    """从 relay 的 sessions 表只读导入来源 IP（非回环的才算可定位线索）。"""
    import sqlite3
    if not db_path or not os.path.isfile(db_path):
        return
    uri = "file:%s?mode=ro" % db_path.replace("\\", "/").replace("?", "%3F").replace("#", "%23")
    try:
        con = sqlite3.connect(uri, uri=True, timeout=2)
    except Exception:
        return
    try:
        rows = con.execute(
            "select ip, count(*), max(created) from sessions where created > ? group by ip",
            (time.time() - 30 * 86400,)).fetchall()
    except Exception:
        rows = []
    finally:
        con.close()
    new_ips = []
    with LOCK:
        for ip, cnt, last in rows:
            ip = _trim_ip(ip)
            if not ip or _ip_kind(ip) == "loopback":
                continue
            rec = _trace_rec(ip)
            if not rec.get("first"):
                rec["first"] = last or time.time()
            rec["last"] = max(rec.get("last", 0), last or 0)
            rec["hits"] = max(rec.get("hits", 0), int(cnt))
            if "relay来访" not in rec["tags"]:
                rec["tags"].append("relay来访")
                rec["score"] = min(100, int(rec.get("score", 0)) + 5)
                rec["last_reason"] = rec.get("last_reason") or "relay 会话来源（信息级，非攻击）"
            new_ips.append(ip)
    if new_ips:
        _trace_save()
        for ip in new_ips[:8]:
            if _ip_kind(ip) == "public":
                threading.Thread(target=_trace_enrich, args=(ip,), daemon=True).start()


def _sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()


def _trap_stat(p):
    st = os.stat(p)
    return {"sha256": _sha256_file(p), "size": st.st_size, "mtime": st.st_mtime, "atime": st.st_atime}


def trap_init():
    st = _load_json(TRAP_PATH, None)
    if isinstance(st, dict) and isinstance(st.get("files"), dict):
        TRAP["files"] = st["files"]
    for p in (_trace_cfg().get("trap_files") or []):
        if p not in TRAP["files"] and os.path.isfile(p):
            try:
                with LOCK:
                    TRAP["files"][p] = dict(_trap_stat(p), status="ok", changed_ts=0)
                add_event("INFO", "蜜罐靶子文件入册：%s（sha256 %s…）" % (p, TRAP["files"][p]["sha256"][:12]))
            except Exception:
                pass
    _save_json(TRAP_PATH, TRAP)


def trap_check():
    """蜜罐靶子文件巡检：内容/大小/mtime 被动过 → CRIT 事件；被删 → CRIT；atime 变化 → WARN（若系统启用）。"""
    for p in list(_trace_cfg().get("trap_files") or []):
        with LOCK:
            rec = dict(TRAP["files"].get(p) or {})
        if not os.path.isfile(p):
            if rec and rec.get("status") != "missing":
                with LOCK:
                    rec.update(status="missing", changed_ts=time.time())
                    TRAP["files"][p] = rec
                _save_json(TRAP_PATH, TRAP)
                add_event("CRIT", "蜜罐靶子文件被删除/移走：%s" % p, force_log=True)
            continue
        try:
            cur = _trap_stat(p)
        except Exception:
            continue
        if not rec:
            with LOCK:
                TRAP["files"][p] = dict(cur, status="ok", changed_ts=0)
            _save_json(TRAP_PATH, TRAP)
            add_event("INFO", "蜜罐靶子文件入册：%s" % p)
            continue
        changed = (cur["sha256"] != rec.get("sha256") or cur["size"] != rec.get("size")
                   or abs(cur["mtime"] - float(rec.get("mtime") or 0)) > 1.0)
        # atime 读取检测默认关闭：AEGIS 自己算 sha256 也会刷新 atime 造成自触发误报
        read_hit = (bool(_trace_cfg().get("trap_atime")) and (not changed) and rec.get("atime")
                    and cur["atime"] > float(rec["atime"]) + 1.0)
        if changed:
            with LOCK:
                TRAP["files"][p] = dict(cur, status="tampered", changed_ts=time.time())
            _save_json(TRAP_PATH, TRAP)
            add_event("CRIT", "蜜罐靶子文件被改动：%s（内容/大小/修改时间变了）" % p, force_log=True)
        elif read_hit:
            with LOCK:
                TRAP["files"][p]["atime"] = cur["atime"]
            _save_json(TRAP_PATH, TRAP)
            add_event("WARN", "蜜罐靶子文件被读取（atime 变化）：%s" % p)


def trace_public():
    """给 UI 的列表视图（按风险 + 最近活跃排序）。"""
    order = {"blocked": 0, "marked": 1, "watched": 2}
    now = time.time()
    items = []
    with LOCK:
        for ip, rec in INTEL.get("ips", {}).items():
            r = json.loads(json.dumps(rec, ensure_ascii=False))
            r["block_left"] = max(0, int(float(r.get("block_until") or 0) - now)) if r.get("status") == "blocked" else 0
            items.append(r)
    items.sort(key=lambda x: (order.get(x.get("status"), 3), -int(x.get("score", 0)), -float(x.get("last", 0))))
    with LOCK:
        traps = []
        for p in (_trace_cfg().get("trap_files") or []):
            r = TRAP["files"].get(p) or {}
            traps.append({"name": os.path.basename(p), "path": p, "status": r.get("status", "unknown"),
                          "changed_ts": r.get("changed_ts", 0)})
    return {"items": items[:60], "total": len(items),
            "blocked": sum(1 for x in items if x.get("status") == "blocked"),
            "marked": sum(1 for x in items if x.get("status") == "marked"),
            "admin": is_admin(), "auto_block_score": int(_trace_cfg().get("auto_block_score", 70)),
            "traps": traps}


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

    # 隧道体检统计
    tp_on = bool(mods.get("tunnel_probe"))
    allowed_open = set()
    for x in CFG.get("policy", {}).get("tunnel_probe", {}).get("allowed_open_ports", []):
        try:
            allowed_open.add(int(x))
        except Exception:
            pass
    probe_checked = SNAP.get("probe_checked", 0)
    probed = [t for t in online_t if t.get("probe")]
    open_tunnels = [t for t in probed if (t.get("probe") or {}).get("state") == "open"
                    and int(t.get("local_port", 0)) not in allowed_open]
    auth_tunnels = [t for t in probed if (t.get("probe") or {}).get("state") == "auth"]
    if not tp_on:
        tp_detail = "未启用 · 没有探测每条隧道门后的鉴权姿态"
    elif not probed:
        tp_detail = "已启用 · 等待下一轮探测（需隧道哨兵在线拿到隧道表）" if not mods.get("tunnel_watch") else "已启用 · 等待探测"
    else:
        brief = " · ".join("%s:%s" % (t["name"], probe_label(t.get("probe"))) for t in probed[:6])
        tp_detail = ("探测 %d 条：需鉴权 %d · 公开响应 %d（告警）· 上次 %s ｜ %s" % (
            len(probed), len(auth_tunnels), len(open_tunnels),
            time.strftime("%H:%M:%S", time.localtime(probe_checked or now)), brief))
    rg_on = bool(mods.get("relay_guard"))
    gp = relay_guard_path()
    gp_ok = os.path.isfile(gp)
    gp_enabled = False
    try:
        if gp_ok:
            with open(gp, "r", encoding="utf-8") as _f:
                gp_enabled = bool(json.load(_f).get("enabled"))
    except Exception:
        pass
    if rg_on:
        rg_detail = ("护栏已生效并写入 guard.json" if gp_enabled else "已开启但 guard.json 未落盘（检查 relay 路径）") + " · relay 热加载，无需重启"
    else:
        rg_detail = ("未启用 · relay 按 config.json 原配额（400k token/天）" +
                     ("" if not gp_enabled else " · 注意 guard.json 仍为 enabled"))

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
        {"id": "tunnel_probe", "name": "隧道体检", "code": "TUNNEL PROBE", "locked": False,
         "on": tp_on, "enforced": tp_on, "requires_admin": False, "tone": "cyan",
         "desc": "对每条在线隧道回环探测一次 HTTP：401/403=需令牌（安全）· 200=无鉴权公开响应（告警）· 非HTTP=游戏协议。只读、不打扰业务；关掉即停止探测。",
         "detail": tp_detail},
        {"id": "relay_guard", "name": "中转护栏", "code": "RELAY GUARD", "locked": False,
         "on": rg_on, "enforced": bool(rg_on and gp_enabled), "requires_admin": False, "tone": "green",
         "desc": "走 guard.json 热生效（不重启 relay）：token 日额度 400k→120k、全局报告 40 份/天、聊天 12 条/分、强制 deviceId。关掉立即恢复原配额。",
         "detail": rg_detail},
        {"id": "surface_scan", "name": "暴露面巡检", "code": "SURFACE SCAN", "locked": False,
         "on": True, "enforced": True, "requires_admin": False, "tone": "green",
         "desc": "实测本机 0.0.0.0 监听端口，与公网隧道交叉比对，给出真实攻击面。只读常驻。",
         "detail": "发现 %d 个对外监听 · 高危 %d · 中危 %d · 上次 %s" % (
             len(listeners), len(high), len(mid), time.strftime("%H:%M:%S", time.localtime(last_scan or now)))},
        {"id": "guard_trap", "name": "自锁守卫", "code": "SELF-LOCK TRAP", "locked": True,
         "on": True, "enforced": True, "requires_admin": False, "tone": "amber",
         "desc": "防外部诱导关闭：仅回环 + Host 白名单 + 一次性会话令牌 + 同源校验 + 蜜罐路径；任何越权尝试触发 120s 自锁。",
         "detail": "永久武装 LOCKED · 已拦截 %d 次违规尝试%s" % (incidents, (" · 自锁中 %.1fs" % max(0, lockdown_until - now)) if lockdown_until > now else "")},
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
    if open_tunnels:
        level += 1
    if lockdown_until > now:
        level += 2
    if master and admin and not unlocked_high:
        level = max(0, level - 2)
    level = max(0, min(5, level))
    return {
        "ts": now, "seq": seq, "version": "1.1", "port": CFG.get("port", 8788),
        "elevated": admin, "master": master, "lockdown_until": lockdown_until,
        "modules": modules,
        "stats": {"tunnels_online": len(online_t), "tunnels_total": len(tunnels),
                  "listeners": len(listeners), "high": len(high), "mid": len(mid),
                  "unlocked_risk": len(unlocked_high), "blocked_rules": fw_rules,
                  "blocked_ports": len(blocked_ports), "incidents": incidents,
                  "events": seq, "threat": level,
                  "probed": len(probed), "probe_open": len(open_tunnels), "probe_auth": len(auth_tunnels)},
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
            for k in CORE_MODULES + ("surface_scan",):
                STATE["modules"][k] = True
            # legacy_remote 保持用户自己的选择，不强制打开
        else:
            STATE["master"] = False
            for k in STATE["modules"]:
                STATE["modules"][k] = False
        snap_state = dict(STATE["modules"])
        _save_json(STATE_PATH, STATE)
    add_event("CRIT" if not on else "INFO", "总闸：" + ("防御协议已启动（含隧道体检 + 中转护栏）" if on else "防御已解除，全部模块关闭"))
    enforce_fw()
    ok, detail = apply_relay_guard(bool(snap_state.get("relay_guard")))
    add_event("INFO" if ok else "WARN", "relay 护栏：" + detail)
    refresh(force_scan=True)


def set_module(mid, on):
    if mid not in ALL_MODULES:
        return False, "未知模块"
    with LOCK:
        STATE["modules"][mid] = bool(on)
        # 手工关掉任一核心模块 -> 总闸不再算“全开”；核心全开 -> 总闸自动恢复
        if all(STATE["modules"].get(k) for k in CORE_MODULES):
            STATE["master"] = True
        elif STATE["master"]:
            STATE["master"] = False
        _save_json(STATE_PATH, STATE)
    add_event("INFO" if on else "WARN", "模块 %s → %s" % (mid, "开启" if on else "关闭"))
    enforce_fw()
    if mid == "relay_guard":
        ok, detail = apply_relay_guard(bool(on))
        add_event("INFO" if ok else "WARN", "relay 护栏：" + detail)
    if mid in ("tunnel_watch", "tunnel_probe") and on:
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

    # ---- 守卫：来源 / Host（防 DNS rebinding）/ 蜜罐路径 / 控制密钥
    def _guard(self, is_post):
        ra = self.client_address[0] if self.client_address else ""
        host = self.headers.get("Host", "")
        meta = {"peer": ra, "host": host, "path": self.path[:200],
                "method": "POST" if is_post else "GET",
                "ua": self.headers.get("User-Agent", "")[:200],
                "xff": self.headers.get("X-Forwarded-For", "")[:160],
                "xreal": self.headers.get("X-Real-IP", "")[:80]}
        # 蜜标凭证闸门：谁拿着靶子文件 ZOGOS.txt 里的假密钥来敲门 → 直接判入侵
        bait_blob = " ".join([self.headers.get("X-Aegis-Key", ""), self.headers.get("X-Aegis-Token", ""),
                              self.headers.get("User-Agent", ""), self.headers.get("Cookie", ""),
                              self.headers.get("Authorization", "")]).lower()
        for _bt in (_trace_cfg().get("bait_tokens") or []):
            if _bt and str(_bt).lower() in bait_blob:
                incident("使用蜜罐靶子文件 ZOGOS 里的假凭证（token=%s…）" % str(_bt)[:14], meta=meta, weight=85, force_block=True)
                self._json(403, {"ok": False, "error": "forbidden: bait credential"})
                return False
        if ra not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            incident("非回环来源 %s 访问 %s" % (ra, self.path), meta=meta, weight=50)
            self._json(403, {"ok": False, "error": "forbidden: non-loopback client"})
            return False
        if not _host_ok(host):
            incident("Host 伪造/外部域名 %r 访问 %s" % (host, self.path), meta=meta, weight=45)
            self._json(403, {"ok": False, "error": "forbidden: host not allowed"})
            return False
        path = self.path.split("?", 1)[0]
        traps = ("/__admin", "/api/disable", "/.env", "/wp-admin", "/actuator", "/admin",
                 "/api/shutdown", "/api/kill", "/api/off", "/api/auto-disable")
        traps += tuple(str(x) for x in (_trace_cfg().get("honeypot_paths") or []))
        for k in traps:
            if path.lower().startswith(k):
                # 蜜标/诱导关闭路径：正常用户绝不会访问 → 单次即视为入侵，直接标记 + 截断
                incident("蜜罐/诱导关闭路径命中 %s" % path, meta=meta, weight=70, force_block=True)
                self._json(403, {"ok": False, "error": "forbidden: honeypot"})
                return False
        # 控制密钥（v1.2）：只存在本地文件 aegis_control.key 与启动 URL 的 # 片段里，
        # 永远不由 HTTP 下发。隧道/本机 SSRF 即使伪造 Host + 偷到页面 token，也拿不到它。
        if path.startswith("/api/"):
            gotk = self.headers.get("X-Aegis-Key") or ""
            if not (CONTROL_KEY and secrets.compare_digest(gotk, CONTROL_KEY)):
                if is_post:
                    incident("状态变更缺少/错误控制密钥（Host=%r path=%s）" % (host, path), meta=meta, weight=50)
                    self._json(403, {"ok": False, "error": "forbidden: control key required"})
                else:
                    # GET 缺密钥只提示，不触发自锁（本地页面首次打开可从 127.0.0.1 的 JS 弹框输入）
                    self._json(403, {"ok": False, "error": "control key required", "need_key": True})
                return False
        if is_post:
            origin = self.headers.get("Origin", "")
            if origin:
                ok_origins = {"http://" + h for h in ALLOWED_HOSTS}
                if origin.rstrip("/").lower() not in ok_origins:
                    incident("跨源 POST（Origin=%s）" % origin[:80], meta=meta, weight=40)
                    self._json(403, {"ok": False, "error": "forbidden: cross-origin"})
                    return False
            sfs = (self.headers.get("Sec-Fetch-Site") or "").lower()
            if sfs and sfs not in ("same-origin", "none"):
                incident("Sec-Fetch-Site=%s 拒绝" % sfs, meta=meta, weight=40)
                self._json(403, {"ok": False, "error": "forbidden: fetch-site"})
                return False
            if (self.headers.get("X-Aegis-Token") or "") != TOKEN:
                incident("会话令牌缺失/错误（可能的外来诱导关闭尝试）", meta=meta, weight=45)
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
        if path == "/api/intel":
            self._json(200, {"ok": True, "data": trace_public()})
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
        if path == "/api/intel/block":
            rec, err = block_ip(str(body.get("ip", "")), "手动截断", minutes=int(body.get("minutes", 60)))
            self._json(200 if rec else 400, {"ok": bool(rec), "error": err, "data": trace_public()})
            return
        if path == "/api/intel/unblock":
            rec, err = unblock_ip(str(body.get("ip", "")))
            self._json(200 if rec else 400, {"ok": bool(rec), "error": err, "data": trace_public()})
            return
        if path == "/api/intel/mark":
            rec, err = mark_ip(str(body.get("ip", "")), str(body.get("tag", "重点观察")))
            self._json(200 if rec else 400, {"ok": bool(rec), "error": err, "data": trace_public()})
            return
        if path == "/api/intel/enrich":
            ip = _trim_ip(str(body.get("ip", "")))
            if ip:
                threading.Thread(target=_trace_enrich, args=(ip,), daemon=True).start()
            self._json(200, {"ok": True, "data": trace_public()})
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_PUT(self):
        self._json(405, {"ok": False, "error": "method not allowed"})

    do_DELETE = do_PUT
    do_PATCH = do_PUT


def main():
    global CFG, CONTROL_KEY
    CFG = _load_json(CFG_PATH, DEFAULT_CFG)
    for k, v in DEFAULT_CFG.items():
        CFG.setdefault(k, v)
    # 控制密钥：本地文件，仅主人可读（含 # 片段启动 URL 由启动脚本拼好）
    try:
        with open(KEY_PATH, "r", encoding="utf-8") as f:
            CONTROL_KEY = f.read().strip()
    except Exception:
        CONTROL_KEY = ""
    if len(CONTROL_KEY) < 16:
        CONTROL_KEY = secrets.token_urlsafe(24)
        with open(KEY_PATH, "w", encoding="utf-8") as f:
            f.write(CONTROL_KEY)
    st = _load_json(STATE_PATH, None)
    if isinstance(st, dict) and isinstance(st.get("modules"), dict):
        STATE.update(st)
        for k in ALL_MODULES:
            STATE["modules"].setdefault(k, False)
        if not is_admin():
            # 非管理员启动且重启前占着防御：保留已勾选状态，UI 会如实显示“待提权”
            pass
    ti = _load_json(TRACE_PATH, None)
    if isinstance(ti, dict) and isinstance(ti.get("ips"), dict):
        INTEL["ips"] = ti["ips"]
    trap_init()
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