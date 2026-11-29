"""Generate realistic raw logs (sshd auth.log + nginx access.log) with injected attacks.

Ground truth (attacker IP -> attack type) is written to logs/truth.json so the
detection pipeline can be evaluated honestly.
"""
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

START = datetime(2026, 11, 29, 10, 0, 0)
WINDOW_MIN = 120
USERS = ["alice", "bob", "carol", "dave", "erin"]
INTERNAL = [f"10.0.1.{i}" for i in range(10, 40)]
WEB_IPS = [f"203.0.113.{i}" for i in range(1, 60)]
PATHS = ["/", "/login", "/products", "/products/1", "/products/2", "/cart", "/about",
         "/api/items", "/static/app.js", "/static/style.css", "/contact"]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/118.0",
       "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1",
       "Mozilla/5.0 (X11; Linux x86_64) Firefox/119.0"]
SCAN_PATHS = ["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/.git/config", "/backup.sql",
              "/server-status", "/config.php", "/api/v1/users", "/console", "/login.php", "/debug"]


def ssh_line(ts, host, ok, user, ip, invalid=False):
    stamp = ts.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if ts.day < 10 else ts.strftime("%b %d %H:%M:%S")
    pid = random.randint(1000, 60000)
    port = random.randint(30000, 65000)
    if ok:
        msg = f"Accepted password for {user} from {ip} port {port} ssh2"
    else:
        who = f"invalid user {user}" if invalid else user
        msg = f"Failed password for {who} from {ip} port {port} ssh2"
    return f"{stamp} {host} sshd[{pid}]: {msg}"


def web_line(ts, ip, path, status, size, ua, method="GET"):
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def generate(seed=11, out_dir="logs"):
    random.seed(seed)
    ssh, web, truth = [], [], {}
    at = lambda m, s=0: START + timedelta(minutes=m, seconds=s)

    # ---- normal traffic ----
    for _ in range(1500):
        ts = at(random.uniform(0, WINDOW_MIN))
        path = random.choice(PATHS)
        status = random.choices([200, 304, 404, 302, 500], [80, 10, 5, 4, 1])[0]
        web.append((ts, web_line(ts, random.choice(WEB_IPS), path, status,
                                 random.randint(200, 40000), random.choice(UAS))))
    for _ in range(60):
        ts = at(random.uniform(0, WINDOW_MIN))
        ssh.append((ts, ssh_line(ts, "srv01", True, random.choice(USERS), random.choice(INTERNAL))))
    for _ in range(10):  # typo then success
        ts = at(random.uniform(0, WINDOW_MIN)); ip = random.choice(INTERNAL); u = random.choice(USERS)
        ssh.append((ts, ssh_line(ts, "srv01", False, u, ip)))
        ts2 = ts + timedelta(seconds=8)
        ssh.append((ts2, ssh_line(ts2, "srv01", True, u, ip)))

    # ---- attacks ----
    # 1. SSH brute force: 80 attempts in ~70s
    ip = "198.51.100.10"; truth[ip] = "ssh_brute_force"
    for i in range(80):
        ts = at(20, i * 0.9); u = random.choice(["root", "admin", "ubuntu", "test", "oracle"])
        ssh.append((ts, ssh_line(ts, "srv01", False, u, ip, invalid=u != "root")))
    # 2. password spraying: 1 attempt per user, spread over ~6 min (stays under brute-force rate)
    ip = "198.51.100.20"; truth[ip] = "password_spraying"
    names = ["alice", "bob", "carol", "dave", "erin", "root", "admin", "guest", "john", "mary",
             "svc_backup", "deploy", "jenkins", "git", "postgres", "mysql", "ftp", "www", "test", "demo",
             "ubuntu", "oracle", "user", "support", "info"]
    for i, u in enumerate(names):
        ts = at(45, i * 15)
        ssh.append((ts, ssh_line(ts, "srv01", False, u, ip, invalid=u not in USERS + ["root"])))
    # 3. successful compromise after brute force
    ip = "198.51.100.30"; truth[ip] = "ssh_compromise"
    for i in range(12):
        ts = at(70, i * 3.5)
        ssh.append((ts, ssh_line(ts, "srv01", False, "bob", ip)))
    ts = at(70, 45)
    ssh.append((ts, ssh_line(ts, "srv01", True, "bob", ip)))
    # 4. SQL injection
    ip = "198.51.100.40"; truth[ip] = "sql_injection"
    payloads = ["/products?id=1%27%20OR%20%271%27=%271", "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
                "/login?user=admin%27--", "/products?id=1;%20SELECT%20sleep(5)", "/api/items?q=%27%20OR%201=1--"]
    for i in range(15):
        ts = at(30, i * 6)
        web.append((ts, web_line(ts, ip, random.choice(payloads), random.choice([200, 500]),
                                 random.randint(300, 5000), "sqlmap/1.7")))
    # 5. directory / vulnerability scanner
    ip = "198.51.100.50"; truth[ip] = "web_scanner"
    for i in range(120):
        ts = at(55, i * 0.25)
        web.append((ts, web_line(ts, ip, random.choice(SCAN_PATHS) + (str(i) if i % 3 == 0 else ""),
                                 404, 162, "Nikto/2.5")))
    # 6. path traversal
    ip = "198.51.100.60"; truth[ip] = "path_traversal"
    for i, p in enumerate(["/../../etc/passwd", "/static/..%2f..%2fetc/shadow", "/download?f=../../../etc/hosts",
                           "/%2e%2e/%2e%2e/windows/win.ini", "/files/../../../proc/self/environ"]):
        ts = at(100, i * 20)
        web.append((ts, web_line(ts, ip, p, 403, 199, random.choice(UAS))))
    # 7. data exfiltration: normal-looking requests, abnormal volume (rules do NOT cover this -> ML target)
    ip = "198.51.100.70"; truth[ip] = "data_exfiltration"
    for i in range(40):
        ts = at(85, i * 15)
        web.append((ts, web_line(ts, ip, "/export/customers.csv", 200,
                                 random.randint(8_000_000, 20_000_000), random.choice(UAS))))
    # 8. low-and-slow brute force: 1 attempt / 5 min, one user (designed to evade; expected miss)
    ip = "198.51.100.80"; truth[ip] = "low_and_slow_brute_force"
    for i in range(24):
        ts = at(i * 5, 7)
        ssh.append((ts, ssh_line(ts, "srv01", False, "root", ip)))

    out = Path(out_dir); out.mkdir(exist_ok=True)
    (out / "auth.log").write_text("\n".join(l for _, l in sorted(ssh, key=lambda x: x[0])) + "\n")
    (out / "access.log").write_text("\n".join(l for _, l in sorted(web, key=lambda x: x[0])) + "\n")
    (out / "truth.json").write_text(json.dumps(truth, indent=2))
    # a few corrupt lines, because real logs always have some
    with open(out / "access.log", "a") as f:
        f.write("garbage line that is not a log\n")
    return len(ssh), len(web), truth


if __name__ == "__main__":
    s, w, t = generate()
    print(f"auth.log: {s} lines, access.log: {w} lines, {len(t)} attackers")
