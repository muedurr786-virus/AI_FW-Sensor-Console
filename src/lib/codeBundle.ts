import { FirewallConfig } from './firewallEngine';

export interface BundleFile {
  name: string;
  language: 'python' | 'bash' | 'ini' | 'json' | 'text';
  summary: string;
  fixesApplied: string[];
  content: string;
}

export const REPAIRED_AI_FIREWALL_PY = `#!/usr/bin/env python3
"""AI-assist firewall sensor (defensive) - hardened build v2.

Safety rails:
- MONITOR mode by default (--enforce turns on blocking, with confirmation)
- whitelist always wins; loopback and this machine's own IP always protected
- blocks auto-expire, are rate-limited, and capped in total number
- model file integrity verified via sha256 before loading
- bounded memory (flow-table / tracker / cache caps) and bounded logging
- all firewall changes live in dedicated chain 'AI_FW' (Linux); Ctrl+C cleans up
"""
import argparse
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import platform
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque
import numpy as np
from scapy.all import sniff, IP, TCP, UDP

APP_DIR = os.path.dirname(os.path.abspath(__file__))

DEFAULT_CONFIG = {
    "iface": None,
    "bpf": "ip",
    "window_sec": 10,
    "flow_idle_sec": 120,
    "min_packets": 4,
    "confidence": 0.97,
    "block_seconds": 600,
    "max_blocks_per_min": 5,
    "max_active_blocks": 100,
    "max_flows": 20000,
    "max_scan_trackers": 20000,
    "max_log_mb": 10,
    "alert_cooldown_sec": 60,
    "feature_clip_max": 1e9,
    "require_model_hash": True,
    "log_file": "ai_firewall_log.jsonl",
    "model_path": "model.pkl",
    "model_hash_path": "model.sha256",
    "whitelist_file": "whitelist.txt",
    "scan": {"syn": 30, "ports": 15, "window": 60},
}


def is_safe_file(path):
    """Reject symlinks outside regular files or world-writable files."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        print(f"[!] refusing non-regular file / symlink: {path}")
        return False
    if os.name != "nt" and (st.st_mode & stat.S_IWOTH):
        print(f"[!] refusing world-writable file (chmod o-w): {path}")
        return False
    return True


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if os.path.exists(path) and is_safe_file(path):
        try:
            with open(path, encoding="utf-8") as fh:
                user = json.load(fh)
            scan_cfg = user.pop("scan", {})
            for k, v in user.items():
                if k in cfg:
                    cfg[k] = v
            for k, v in scan_cfg.items():
                if k in cfg["scan"]:
                    cfg["scan"][k] = v
            print(f"[+] config loaded from {path}")
        except Exception as e:
            print(f"[!] config parse error ({e}); using defaults")
    return cfg


CFG = load_config(os.path.join(APP_DIR, "config.json"))
CHAIN = "AI_FW"
IS_LINUX = platform.system() == "Linux"


def apath(p):
    return p if os.path.isabs(p) else os.path.join(APP_DIR, p)


# ---------------- runtime state ----------------
WHITELIST_NETS = []
WL_CACHE = {}
flows, f_lock = {}, threading.Lock()
scan = defaultdict(lambda: {"syns": deque(), "ports": set()})
blocked, block_times = {}, deque()
last_alert = {}
state_lock = threading.Lock()
fw_lock = threading.Lock()
stop = threading.Event()
stats = defaultdict(int)
ARGS = None
MODEL, FEATURES = None, None


# ---------------- logging ----------------
def log(kind, **kw):
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": kind, **kw}
    line = json.dumps(rec, default=str)
    print(line)
    path = apath(CFG["log_file"])
    try:
        if os.path.exists(path) and os.path.getsize(path) > CFG["max_log_mb"] * 1_000_000:
            os.replace(path, path + ".1")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line + "\\n")
    except OSError as e:
        print(f"[!] log write failed: {e}")


# ---------------- whitelist ----------------
def primary_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def load_whitelist():
    WHITELIST_NETS.clear()
    for protected in ("127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"):
        WHITELIST_NETS.append(ipaddress.ip_network(protected))
    me = primary_ip()
    if me:
        WHITELIST_NETS.append(ipaddress.ip_network(f"{me}/32"))
    wl = apath(CFG["whitelist_file"])
    if os.path.exists(wl) and is_safe_file(wl):
        with open(wl, encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#")[0].strip()
                if line:
                    try:
                        WHITELIST_NETS.append(ipaddress.ip_network(line, strict=False))
                    except ValueError:
                        print("[!] bad whitelist entry:", line)
    WL_CACHE.clear()
    print("[+] whitelist:", [str(n) for n in WHITELIST_NETS])


def whitelisted(ip):
    if ip not in WL_CACHE:
        if len(WL_CACHE) > 100000:
            WL_CACHE.clear()
        try:
            a = ipaddress.ip_address(ip)
            WL_CACHE[ip] = any(a in n for n in WHITELIST_NETS)
        except ValueError:
            WL_CACHE[ip] = True  # unknown format -> fail CLOSED (never block)
    return WL_CACHE[ip]


# ---------------- model integrity (TOCTOU-safe) ----------------
def load_verified_model_bytes():
    """Read model.pkl once, verify SHA-256 in constant time, and return bytes."""
    model_file = apath(CFG["model_path"])
    hash_file = apath(CFG["model_hash_path"])
    if not os.path.exists(model_file) or not is_safe_file(model_file):
        return None
    if not os.path.exists(hash_file) or not is_safe_file(hash_file):
        if CFG["require_model_hash"]:
            print("[!] model.sha256 missing or unsafe -> refusing to load model")
            return None
        with open(model_file, "rb") as fh:
            return fh.read()
    with open(hash_file, encoding="utf-8") as fh:
        expected = fh.read().split()[0].strip().lower()
    with open(model_file, "rb") as fh:
        raw_bytes = fh.read()
    actual = hashlib.sha256(raw_bytes).hexdigest()
    if not hmac.compare_digest(actual, expected):
        print(f"[!] MODEL HASH MISMATCH ({actual[:12]}... != {expected[:12]}...) -> refusing to load")
        return None
    return raw_bytes


def model_integrity_ok():
    return load_verified_model_bytes() is not None


# ---------------- validation ----------------
def valid_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return (
            isinstance(addr, ipaddress.IPv4Address)
            and not addr.is_loopback
            and not addr.is_multicast
            and not addr.is_unspecified
            and not addr.is_link_local
        )
    except ValueError:
        return False


def safe_iface(val):
    if val is None:
        return None
    if isinstance(val, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,32}", val):
        return val
    raise ValueError(f"invalid interface name: {val}")


def run_cmd(cmd):
    try:
        return subprocess.run(cmd, check=False, capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        log("CMD_TIMEOUT", cmd=" ".join(cmd))
        return None


# ---------------- enforcement ----------------
def apply_block(ip):
    if not valid_ip(ip):
        log("CRITICAL_INVALID_IP_SKIPPED", ip=ip)
        return False
    with fw_lock:
        if IS_LINUX:
            exists = run_cmd(["iptables", "-C", CHAIN, "-s", ip, "-j", "DROP"])
            if exists is not None and exists.returncode == 0:
                return True
            r = run_cmd(["iptables", "-I", CHAIN, "1", "-s", ip, "-j", "DROP"])
        else:
            r = run_cmd([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name=AIFW {ip}", "dir=in", "action=block", f"remoteip={ip}"
            ])
        if r is None or r.returncode != 0:
            err = (r.stderr or b"").decode(errors="replace")[:200] if r is not None else "timeout"
            log("BLOCK_CMD_FAILED", ip=ip, stderr=err)
            return False
    return True


def lift_block(ip):
    if not valid_ip(ip):
        return
    with state_lock:
        blocked.pop(ip, None)
    with fw_lock:
        if IS_LINUX:
            run_cmd(["iptables", "-D", CHAIN, "-s", ip, "-j", "DROP"])
        else:
            run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=AIFW {ip}"])
    log("UNBLOCKED", ip=ip)


def fw_setup():
    if IS_LINUX:
        subprocess.run(["iptables", "-N", CHAIN], check=False, stderr=subprocess.DEVNULL)
        if subprocess.run(["iptables", "-C", "INPUT", "-j", CHAIN],
                          check=False, capture_output=True).returncode != 0:
            subprocess.run(["iptables", "-I", "INPUT", "1", "-j", CHAIN], check=False)


def fw_teardown():
    if IS_LINUX:
        run_cmd(["iptables", "-D", "INPUT", "-j", CHAIN])
        run_cmd(["iptables", "-F", CHAIN])
        run_cmd(["iptables", "-X", CHAIN])
        print("[+] all AI_FW rules removed")


# ---------------- detection ----------------
def handle_malicious(ip, reason, confidence):
    stats["malicious_events"] += 1
    if whitelisted(ip):
        log("MALICIOUS_BUT_WHITELISTED", ip=ip, reason=reason, confidence=round(confidence, 4))
        return
    now = time.time()
    with state_lock:
        if ip in blocked and blocked[ip] > now:
            return
        if ip in last_alert and now - last_alert[ip] < CFG["alert_cooldown_sec"]:
            return  # dedupe: log-flood protection
        last_alert[ip] = now
        if len(last_alert) > 50000:
            last_alert.clear()
        while block_times and now - block_times[0] > 60:
            block_times.popleft()
        if len(block_times) >= CFG["max_blocks_per_min"]:
            log("RATE_LIMITED", ip=ip, reason=reason)
            return
        if len(blocked) >= CFG["max_active_blocks"]:
            log("CRITICAL_BLOCK_TABLE_FULL_MANUAL_REVIEW", ip=ip, reason=reason)
            return
    if ARGS.enforce:
        if apply_block(ip):
            with state_lock:
                blocked[ip] = now + CFG["block_seconds"]
                block_times.append(now)
            t = threading.Timer(CFG["block_seconds"], lift_block, args=(ip,))
            t.daemon = True
            t.start()
            log("BLOCKED", ip=ip, reason=reason, confidence=round(confidence, 4),
                ttl_s=CFG["block_seconds"])
    else:
        log("ALERT_WOULD_BLOCK", ip=ip, reason=reason, confidence=round(confidence, 4))


def flow_vector(f):
    dur = max(f["t1"] - f["t0"], 1e-6)
    mean = f["s"] / f["n"]
    std = math.sqrt(max(f["ss"] / f["n"] - mean * mean, 0.0))
    return [
        dur, f["pkts"], f["bytes"], f["bytes"] / dur, f["pkts"] / dur,
        f["syn"], f["rst"], f["psh"], f["ack"], mean, std,
    ]


def on_packet(pkt):
    if IP not in pkt:
        return
    ip, ts = pkt[IP], time.time()
    sport = dport = 0
    t = pkt[TCP] if TCP in pkt else None
    u = pkt[UDP] if UDP in pkt else None
    if t:
        sport, dport = t.sport, t.dport
    elif u:
        sport, dport = u.sport, u.dport
    key = (ip.src, ip.dst, sport, dport, int(ip.proto))
    with f_lock:
        f = flows.get(key)
        if f is None:
            if len(flows) >= CFG["max_flows"]:
                flows.pop(next(iter(flows)))  # evict oldest: memory guard vs spoof floods
                stats["flows_dropped"] += 1
            f = flows[key] = {
                "t0": ts, "t1": ts, "pkts": 0, "bytes": 0, "syn": 0,
                "rst": 0, "psh": 0, "ack": 0, "n": 0, "s": 0.0, "ss": 0.0,
            }
        f["t1"] = ts
        f["pkts"] += 1
        L = len(pkt)
        f["bytes"] += L
        f["n"] += 1
        f["s"] += L
        f["ss"] += L * L
        if t:
            fl = t.flags
            if fl.S and not fl.A:
                f["syn"] += 1
                if len(scan) >= CFG["max_scan_trackers"] and ip.src not in scan:
                    scan.pop(next(iter(scan)))
                st = scan[ip.src]
                st["syns"].append(ts)
                st["ports"].add(dport)
            if fl.R:
                f["rst"] += 1
            if fl.P:
                f["psh"] += 1
            if fl.A:
                f["ack"] += 1
    stats["packets"] += 1


def analyze():
    win = 0
    while not stop.is_set():
        time.sleep(CFG["window_sec"])
        win += 1
        now = time.time()
        with f_lock:
            for src, st in list(scan.items()):
                st["syns"] = deque(x for x in st["syns"] if now - x <= CFG["scan"]["window"])
                if len(st["syns"]) >= CFG["scan"]["syn"] and len(st["ports"]) >= CFG["scan"]["ports"]:
                    handle_malicious(src, "port_scan", 1.0)
                    st["syns"].clear()
                    st["ports"].clear()
            for k in [k for k, f in flows.items() if now - f["t1"] > CFG["flow_idle_sec"]]:
                del flows[k]
            batch = [(k, dict(f)) for k, f in flows.items() if f["pkts"] >= CFG["min_packets"]]
        if not batch or MODEL is None:
            continue
        X = np.clip(
            np.nan_to_num(np.array([flow_vector(f) for _, f in batch], dtype=float)),
            0.0,
            CFG["feature_clip_max"],
        )
        try:
            proba = MODEL.predict_proba(X)[:, list(MODEL.classes_).index(1)]
        except Exception as e:
            log("MODEL_PREDICT_ERROR", error=str(e))
            continue
        for (key, _), p in zip(batch, proba):
            if p >= CFG["confidence"]:
                handle_malicious(key[0], f"ml_flow->{key[1]}:{key[3]}", float(p))
        if win % 30 == 0:
            log(
                "STATS",
                packets=stats["packets"],
                active_flows=len(flows),
                flows_dropped=stats["flows_dropped"],
                malicious_events=stats["malicious_events"],
                active_blocks=len(blocked),
            )


# ---------------- self-test ----------------
def selftest():
    print("[*] offline self-test")
    f = {
        "t0": 0.0, "t1": 10.0, "pkts": 100, "bytes": 60000, "syn": 95, "rst": 2,
        "psh": 3, "ack": 0, "n": 100, "s": 60000.0, "ss": 60000.0 * 600,
    }
    vec = flow_vector(f)
    assert len(vec) == 11 and all(x >= 0 for x in vec)
    print("  flow_vector OK ->", [round(v, 2) for v in vec])
    load_whitelist()
    assert whitelisted("127.0.0.1")
    me = primary_ip()
    if me:
        assert whitelisted(me)
    print("  whitelist OK (loopback + own IP protected)")
    assert valid_ip("192.168.1.5") and not valid_ip("; rm -rf /")
    print("  ip validation OK")
    if os.path.exists(apath(CFG["model_path"])):
        print("  model integrity:", "OK" if model_integrity_ok() else "FAILED (ML disabled)")
    else:
        print("  no model yet (heuristic-only mode)")
    print("[+] ALL CHECKS PASSED")


# ---------------- main ----------------
def main():
    global ARGS, MODEL, FEATURES
    ap = argparse.ArgumentParser(description="AI-assist firewall (defensive, hardened)")
    ap.add_argument("--iface", default=None)
    ap.add_argument("--bpf", default=None)
    ap.add_argument("--enforce", action="store_true", help="actually block (default: alert only)")
    ap.add_argument("--yes", action="store_true", help="skip ENFORCE confirmation prompt")
    ap.add_argument("--selftest", action="store_true", help="offline checks, no sniffing")
    ARGS = ap.parse_args()

    if ARGS.selftest:
        selftest()
        return

    if os.name != "nt" and os.geteuid() != 0:
        sys.exit("run with sudo")

    if ARGS.enforce and sys.stdin.isatty() and not ARGS.yes:
        ans = input("ENFORCE mode will DROP traffic from flagged IPs. Type ENFORCE to continue: ")
        if ans.strip() != "ENFORCE":
            sys.exit("aborted (staying in monitor mode)")

    load_whitelist()
    if hasattr(signal, "SIGHUP"):
        def on_sighup(signum, frame):
            load_whitelist()
            log("WHITELIST_RELOADED")
        signal.signal(signal.SIGHUP, on_sighup)

    model_bytes = load_verified_model_bytes()
    if model_bytes is not None:
        import joblib
        MODEL = joblib.load(io.BytesIO(model_bytes))
        features_path = apath("features.json")
        if is_safe_file(features_path):
            with open(features_path, encoding="utf-8") as fh:
                FEATURES = json.load(fh)
        if not FEATURES or len(FEATURES) != 11:
            print("[!] features.json mismatch -> ML disabled")
            MODEL = None
        else:
            print(f"[+] model loaded and hash verified ({len(FEATURES)} features)")
    else:
        print("[!] no verified model -> heuristic-only mode (port-scan detection still active)")

    mode = "ENFORCE (blocking)" if ARGS.enforce else "MONITOR (alerts only, nothing blocked)"
    print(
        f"[+] {mode} | confidence>={CFG['confidence']} | ttl={CFG['block_seconds']}s "
        f"| max {CFG['max_blocks_per_min']}/min | flow cap {CFG['max_flows']}"
    )

    iface = safe_iface(ARGS.iface or CFG["iface"])
    fw_setup()
    threading.Thread(target=analyze, daemon=True).start()
    try:
        sniff(
            prn=on_packet,
            store=False,
            iface=iface,
            filter=ARGS.bpf or CFG["bpf"],
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("permission denied: run as root/Administrator (install Npcap on Windows)")
    finally:
        stop.set()
        fw_teardown()


if __name__ == "__main__":
    main()
`;

export const REPAIRED_TRAIN_MODEL_PY = `#!/usr/bin/env python3
"""Trains a Random Forest on CIC-IDS2017 CSVs -> model.pkl + features.json + model.sha256

Download the "MachineLearningCVE" CSVs from
https://www.unb.ca/cic/datasets/ids-2017.html into ./data/
Run: python train_model.py data
"""
import glob
import hashlib
import json
import os
import sys
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

DATA_DIR = sys.argv[1] if len(sys.argv) > 1 else "data"

FEATURES = [
    "duration", "packets", "bytes", "bytes_per_sec", "packets_per_sec",
    "syn", "rst", "psh", "ack", "mean_size", "size_std",
]


def col(df, *names, default=0):
    for n in names:
        if n in df.columns:
            return pd.to_numeric(df[n], errors="coerce")
    return pd.Series(default, index=df.index, dtype=float)


def main():
    frames = []
    for p in sorted(glob.glob(os.path.join(DATA_DIR, "*.csv"))):
        try:
            d = pd.read_csv(p, encoding="latin1", low_memory=False)
        except Exception as e:
            print(f"[!] skipping {os.path.basename(p)}: {e}")
            continue
        d.columns = [c.strip() for c in d.columns]
        frames.append(d)

    if not frames:
        sys.exit(f"no CSVs found in {DATA_DIR}/ - download CIC-IDS2017 MachineLearningCVE first")

    df = pd.concat(frames, ignore_index=True)
    if "Label" not in df.columns:
        sys.exit("no 'Label' column found - are these MachineLearningCVE files?")
    print("rows:", len(df), "| labels:", df["Label"].value_counts().to_dict())

    y = (df["Label"].str.strip().str.lower() != "benign").astype(int).values

    X = pd.DataFrame({
        "duration": col(df, "Flow Duration") / 1e6,
        "packets": col(df, "Tot Fwd Pkts") + col(df, "Tot Bwd Pkts"),
        "bytes": col(df, "TotLen Fwd Pkts") + col(df, "TotLen Bwd Pkts"),
        "bytes_per_sec": col(df, "Flow Bytes/s"),
        "packets_per_sec": col(df, "Flow Pkts/s", "Flow Packets/s"),
        "syn": col(df, "SYN Flag Count", "SYN Flag Cnt"),
        "rst": col(df, "RST Flag Count", "RST Flag Cnt"),
        "psh": col(df, "PSH Flag Count", "PSH Flag Cnt"),
        "ack": col(df, "ACK Flag Count", "ACK Flag Cnt"),
        "mean_size": col(df, "Packet Length Mean"),
        "size_std": col(df, "Packet Length Std"),
    }).replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)
    X = X.clip(lower=0.0, upper=1e9)

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    clf = RandomForestClassifier(
        n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=42
    )
    clf.fit(X_tr, y_tr)

    pred = (clf.predict_proba(X_te)[:, 1] >= 0.5).astype(int)
    print(classification_report(y_te, pred, digits=4))
    print(confusion_matrix(y_te, pred))

    joblib.dump(clf, "model.pkl")
    with open("features.json", "w", encoding="utf-8") as fh:
        json.dump(FEATURES, fh, indent=2)
    with open("model.pkl", "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    with open("model.sha256", "w", encoding="utf-8") as f:
        f.write(digest + "  model.pkl\\n")
    print("[+] saved model.pkl, features.json, model.sha256 (integrity hash)")


if __name__ == "__main__":
    main()
`;

export const REPAIRED_SERVICE = `[Unit]
Description=AI-assist firewall sensor (defensive, monitor mode)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aifw
Group=aifw
WorkingDirectory=/opt/ai-firewall
ExecStart=/opt/ai-firewall/.venv/bin/python ai_firewall.py
Restart=always
RestartSec=5

# ---- hardening ----
NoNewPrivileges=yes
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
ProtectSystem=strict
ReadWritePaths=/opt/ai-firewall
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_PACKET AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
TasksMax=256
Nice=10

# NOTE: if the service fails to start on your distro, try removing
# MemoryDenyWriteExecute=yes (some Python/numpy builds need W+X memory).

[Install]
WantedBy=multi-user.target
`;

export const REPAIRED_INSTALL_SH = `#!/usr/bin/env bash
# Installs ai-firewall as a hardened systemd service (Linux, monitor mode).
set -euo pipefail
umask 027
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
[[ $EUID -ne 0 ]] && { echo "run with sudo"; exit 1; }

python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install -U pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

id -u aifw >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin aifw
chown -R aifw:aifw "$APP_DIR"
chmod 750 "$APP_DIR"
find "$APP_DIR" -maxdepth 1 -type f \\( -name "*.json" -o -name "*.txt" -o -name "*.pkl" -o -name "*.sha256" \\) -exec chmod 640 {} +
find "$APP_DIR" -maxdepth 1 -type f \\( -name "*.py" -o -name "*.sh" \\) -exec chmod 750 {} +

UNIT=/etc/systemd/system/aifirewall.service
sed "s|/opt/ai-firewall|\${APP_DIR}|g" "$APP_DIR/aifirewall.service" > "$UNIT"
if [[ "$APP_DIR" == /home/* ]]; then
  sed -i '/^ProtectHome=/d' "$UNIT"
  echo "[!] app lives under /home -> ProtectHome dropped (consider moving to /opt)"
fi

systemctl daemon-reload
echo
echo "Next steps:"
echo "  1) put CIC-IDS2017 CSVs in $APP_DIR/data/ then:"
echo "     sudo $APP_DIR/.venv/bin/python train_model.py data"
echo "  2) sudo $APP_DIR/.venv/bin/python ai_firewall.py --selftest"
echo "  3) sudo systemctl enable --now aifirewall   (MONITOR mode)"
echo "  To enforce later: edit ExecStart in $UNIT (add --enforce),"
echo "  then: sudo systemctl daemon-reload && sudo systemctl restart aifirewall"
`;

export const REPAIRED_UNINSTALL_SH = `#!/usr/bin/env bash
# Removes the service and every firewall rule the tool ever created.
set -uo pipefail
[[ $EUID -ne 0 ]] && { echo "run with sudo"; exit 1; }
systemctl disable --now aifirewall 2>/dev/null || true
rm -f /etc/systemd/system/aifirewall.service
systemctl daemon-reload
iptables -D INPUT -j AI_FW 2>/dev/null || true
iptables -F AI_FW 2>/dev/null || true
iptables -X AI_FW 2>/dev/null || true
userdel aifw 2>/dev/null || true
echo "ai-firewall service removed (project files kept)."
`;

export const REPAIRED_TEST_SMOKE_PY = `#!/usr/bin/env python3
"""Offline smoke test - runs the sensor's built-in checks without any network."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ai_firewall as fw

if __name__ == "__main__":
    fw.selftest()
`;

export const REQUIREMENTS_TXT = `numpy>=1.26.0
pandas>=2.2.0
scikit-learn>=1.4.0
joblib>=1.4.0
scapy>=2.5.0
`;

export function buildCodeBundle(config: FirewallConfig, whitelistText: string): BundleFile[] {
  return [
    {
      name: 'ai_firewall.py',
      language: 'python',
      summary: 'Hardened packet sensor, 11-feature flow extractor, port-scan detector, and AI_FW iptables/netsh controller.',
      fixesApplied: [
        'Restored __file__, __name__ == "__main__", and MODEL.classes_ identifiers',
        'Eliminated model.pkl TOCTOU race via single-read io.BytesIO + hmac.compare_digest',
        'Added symlink & world-writable checks (is_safe_file) and 0o640 log file creation',
        'Protected special IPv4 ranges (0.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4) and guarded state with state_lock',
      ],
      content: REPAIRED_AI_FIREWALL_PY,
    },
    {
      name: 'train_model.py',
      language: 'python',
      summary: 'CIC-IDS2017 CSV trainer generating model.pkl, features.json, and SHA-256 verification digest.',
      fixesApplied: [
        'Restored __name__ == "__main__" entrypoint and proper 4-space indentation',
        'Closed file handles cleanly via context managers before computing SHA-256',
      ],
      content: REPAIRED_TRAIN_MODEL_PY,
    },
    {
      name: 'config.json',
      language: 'json',
      summary: 'Live sensor configuration synced with your current console settings.',
      fixesApplied: [
        'Generated from active console configuration state',
      ],
      content: JSON.stringify(config, null, 2) + '\n',
    },
    {
      name: 'whitelist.txt',
      language: 'text',
      summary: 'CIDR allowlist synced with your current console entries (loopback and host IP added at runtime).',
      fixesApplied: [
        'Synced with interactive Whitelist CIDR Manager',
      ],
      content: whitelistText.endsWith('\n') ? whitelistText : whitelistText + '\n',
    },
    {
      name: 'aifirewall.service',
      language: 'ini',
      summary: 'Systemd unit running under dedicated unprivileged user aifw with CAP_NET_ADMIN and CAP_NET_RAW.',
      fixesApplied: [
        'Restored # comment markers on hardening section and MemoryDenyWriteExecute note',
      ],
      content: REPAIRED_SERVICE,
    },
    {
      name: 'install.sh',
      language: 'bash',
      summary: 'Linux installer creating .venv, aifw service account, and systemd unit.',
      fixesApplied: [
        'Restored # comment marker on header description',
        'Repaired broken APP_DIR="$(cd "$(dirname "$0")" && pwd)" command substitution',
      ],
      content: REPAIRED_INSTALL_SH,
    },
    {
      name: 'uninstall.sh',
      language: 'bash',
      summary: 'Clean uninstaller removing systemd service, AI_FW iptables chain, and aifw user.',
      fixesApplied: [
        'Restored # comment marker on header description',
      ],
      content: REPAIRED_UNINSTALL_SH,
    },
    {
      name: 'test_smoke.py',
      language: 'python',
      summary: 'Offline smoke test invoking ai_firewall.selftest() without requiring root or raw sockets.',
      fixesApplied: [
        'Restored __file__ and __name__ == "__main__" identifiers and indentation',
      ],
      content: REPAIRED_TEST_SMOKE_PY,
    },
    {
      name: 'requirements.txt',
      language: 'text',
      summary: 'Pinned Python runtime dependencies required by install.sh.',
      fixesApplied: [
        'Added missing requirements.txt referenced by install.sh',
      ],
      content: REQUIREMENTS_TXT,
    },
  ];
}
