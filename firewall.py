"""firewall.py - validated IP blocking (Phase 2).
SAFETY RULES (fixes the command-injection / self-lockout risks of the original prototype):
  * the address is parsed with `ipaddress` - anything else is rejected
  * commands run with an argument LIST, never through a shell
  * loopback / private / link-local / multicast / reserved / own addresses are refused
    (RFC 5737 documentation ranges are allowed for lab tests: SOAR_ALLOW_DOC_NETS=true)
  * FIREWALL_MODE=simulate (default) changes nothing on the machine; =real needs Administrator/root
"""
import ipaddress, os, shutil, socket, subprocess, sys, time

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _env_bool(name, default):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def mode():
    return os.getenv("FIREWALL_MODE", "simulate").strip().lower()


def is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def own_addresses():
    addrs = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addrs.add(info[4][0])
    except Exception:
        pass
    return addrs


def _never_block_nets():
    nets = []
    for part in os.getenv("SOAR_NEVER_BLOCK", "").split(","):
        part = part.strip()
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass
    return nets


def parse_ip(value):
    """Return an ipaddress object or None. Rejects anything that is not a plain IP literal."""
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def check_blockable(value):
    """(ok, reason). Policy gate used before ANY block is proposed or executed."""
    ip = parse_ip(value)
    if ip is None:
        return False, "not a valid IP address"
    if ip.is_loopback:
        return False, "loopback address (this machine)"
    if ip.is_unspecified or ip.is_multicast:
        return False, "unspecified or multicast address"
    if ip.is_link_local:
        return False, "link-local address"
    if str(ip) in own_addresses():
        return False, "address belongs to this host"
    if any(ip in n for n in _never_block_nets()):
        return False, "address is on the SOAR_NEVER_BLOCK allow-list"
    in_doc = any(ip in n for n in DOC_NETS)
    if in_doc:
        if _env_bool("SOAR_ALLOW_DOC_NETS", True):
            return True, "documentation range (lab test)"
        return False, "documentation range not allowed"
    if ip.is_private and not _env_bool("SOAR_ALLOW_PRIVATE", False):
        return False, "private/LAN address (set SOAR_ALLOW_PRIVATE=true to allow)"
    if ip.is_reserved:
        return False, "reserved address"
    return True, "public address"


def rule_name(ip, suffix=""):
    return "WAZUH_BLOCK_" + str(parse_ip(ip)).replace(":", "_") + suffix


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, shell=False)


def _result(ok, t0, detail, m):
    return {"ok": ok, "ms": round((time.time() - t0) * 1000), "mode": m, "detail": detail}


def block(value):
    ok, why = check_blockable(value)
    t0, m = time.time(), mode()
    if not ok:
        return _result(False, t0, f"refused: {why}", m)
    ip = str(parse_ip(value))
    if m != "real":
        return _result(True, t0, f"SIMULATED block of {ip} (FIREWALL_MODE=simulate; no firewall change made)", m)
    if not is_admin():
        return _result(False, t0, "real mode needs Administrator (Windows) / root (Linux)", m)
    try:
        if sys.platform.startswith("win") and shutil.which("netsh"):
            _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name(ip)}"])
            _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name(ip, '_OUT')}"])
            r1 = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name(ip)}", "dir=in",
                       "action=block", f"remoteip={ip}", "enable=yes"])
            r2 = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name(ip, '_OUT')}", "dir=out",
                       "action=block", f"remoteip={ip}", "enable=yes"])
            good = r1.returncode == 0 and r2.returncode == 0
            return _result(good, t0, (f"Windows Firewall rules added: {rule_name(ip)} (in/out)" if good
                                      else (r1.stderr or r1.stdout or r2.stderr or "netsh failed").strip()[:160]), m)
        if shutil.which("iptables"):
            if _run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"]).returncode != 0:
                r = _run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])
            else:
                r = _run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"])
            return _result(r.returncode == 0, t0, f"iptables DROP for {ip}" if r.returncode == 0 else (r.stderr or "iptables failed").strip()[:160], m)
        return _result(False, t0, "no supported firewall tool found (netsh / iptables)", m)
    except Exception as e:
        return _result(False, t0, f"error: {str(e)[:140]}", m)


def unblock(value):
    t0, m = time.time(), mode()
    ip = parse_ip(value)
    if ip is None:
        return _result(False, t0, "refused: not a valid IP address", m)
    ip = str(ip)
    if m != "real":
        return _result(True, t0, f"SIMULATED unblock of {ip}", m)
    if not is_admin():
        return _result(False, t0, "real mode needs Administrator (Windows) / root (Linux)", m)
    try:
        if sys.platform.startswith("win") and shutil.which("netsh"):
            r1 = _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name(ip)}"])
            _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name(ip, '_OUT')}"])
            return _result(r1.returncode == 0, t0, f"rules for {ip} removed" if r1.returncode == 0 else "no matching rule", m)
        if shutil.which("iptables"):
            r = _run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
            return _result(r.returncode == 0, t0, f"iptables rule for {ip} removed" if r.returncode == 0 else "no matching rule", m)
        return _result(False, t0, "no supported firewall tool found", m)
    except Exception as e:
        return _result(False, t0, f"error: {str(e)[:140]}", m)
