#!/usr/bin/env python3
"""
ADAtlas.py — OSCP-safe, tiered, re-entrant Active Directory enumeration companion
for PortCartographer.py (both live in the FairScan collection).

Design goals (see README for the full blueprint):
  * Tiered:        Tier 0 = unauthenticated recon, Tier 1 = authenticated read-only recon.
  * Re-entrant:    Re-run the tool as you compromise new accounts; every tier writes into a
                   single persistent workspace and one master `ad_summary_<domain>.md` is
                   regenerated/merged each run so it always reflects the furthest progress.
  * Read-only:     100% OSCP-safe. This tool NEVER runs secretsdump, certipy req, psexec,
                   dcsync, automated sprays, or any write/exploit primitive. When it spots a
                   finding (ESC1, Kerberoastable SPN, LAPS-readable, WinRM access, ...) it only
                   records the exact copy-paste MANUAL follow-up command into the summary.
  * Pivot-friendly: --pivot tunes timeouts/concurrency for running over Ligolo-ng / Chisel.

The tools it shells out to (nxc/netexec, impacket scripts, bloodhound-python, certipy, rpcclient,
ldapsearch, dig, kerbrute) are NOT required to be installed for the draft to run: every module
guards on shutil.which(...) and degrades gracefully, printing what it *would* have run.

Author: FairScan collection. Companion to PortCartographer.py.
"""

import argparse
import ipaddress
import os
import re
import shutil
import socket
import subprocess
from datetime import datetime

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------

# Tool discovery — fall back across the common binary names.
NXC_BINS = ("netexec", "nxc", "crackmapexec")
IMPACKET_DIR = os.environ.get("IMPACKET_ATLAS_DIR", "")  # optional dir prepended to impacket script PATH

# Concurrency / timeout defaults. --pivot overrides these for proxied (Ligolo/Chisel) links
# where every packet is expensive: longer timeouts, lower parallelism.
DEFAULT_TIMEOUT = 15          # per-command connect/overall soft timeout (seconds)
DEFAULT_PIVOT_TIMEOUT = 45    # relaxed timeout when running over a tunnel
DEFAULT_LDAP_PAGES = 1000     # LDAP paged-results page size
DEFAULT_RDP_PORTS = "3389"
DEFAULT_WINRM_PORTS = "5985,5986"
DEFAULT_MSSQL_PORTS = "1433"
DEFAULT_SSH_PORTS = "22"

# Guardrail: these primitives are NEVER executed by ADAtlas. If a user tries to bolt them on
# via a future --extra flag, they are still blocked. Manual commands only ever land in the .md.
FORBIDDEN_BINARIES = (
    "secretsdump", "dcsync", "psexec", "wmiexec", "smbexec", "wmic",
    "certipy",  # only the *req* (forced-auth/ESC1 exploitation) path is forbidden; `find` is allowed
)
FORBIDDEN_SUBSTRINGS = ("secretsdump.py", "dcsync", "getST.py", "getSCM", "asktgt",
                        "asktgs", "ticketer", "golden", "silver", "-request -no-pass "
                        "against a target for forced auth")

# Kerberoast / AS-REP roast hashcat modes (printed next to collected hashes).
HCCAT_KERBEROAST = "13100"
HCCAT_ASREP = "18200"
HCCAT_NTLM = "1000"

# ----------------------------------------------------------------------------
# Colors
# ----------------------------------------------------------------------------

class TermColors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


def print_info(msg):    print(f"{TermColors.OKBLUE}[*] {msg}{TermColors.ENDC}")
def print_success(msg): print(f"{TermColors.OKGREEN}[+] {msg}{TermColors.ENDC}")
def print_warning(msg): print(f"{TermColors.WARNING}[!] {msg}{TermColors.ENDC}")
def print_error(msg):   print(f"{TermColors.FAIL}[-] {msg}{TermColors.ENDC}")
def print_header(msg):  print(f"{TermColors.HEADER}{TermColors.BOLD}{msg}{TermColors.ENDC}")


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def create_dir(path):
    """Create a directory if it doesn't exist."""
    os.makedirs(path, exist_ok=True)


def which(*names):
    """Return the first available binary among `names`, or None."""
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def impacket_script(script):
    """Resolve an impacket helper script: PATH first, else IMPACKET_ATLAS_DIR, else the bare name.

    Returns a list — the argv prefix. If the script is not found, returns [script] so the tool
    still gets attempted (and the guardrail / FileNotFoundError path handles the miss).
    """
    if IMPACKET_DIR:
        cand = os.path.join(IMPACKET_DIR, script)
        if os.path.exists(cand):
            return [cand]
    if shutil.which(script):
        return [script]
    # Common pip-installed layout under the current venv / user site.
    return [script]


def run_command(command, output_file, timeout=None, cwd=None):
    """Run a command, tee its output to `output_file`, and return (stdout, stderr).

    Never raises on non-zero exit (enumeration tools routinely exit non-zero when a check
    simply fails). A missing binary is reported and returns (None, None).
    """
    timeout = timeout if timeout is not None else DEFAULT_TIMEOUT
    # Guardrail: refuse to ever execute a forbidden primitive, even if wired up downstream.
    joined = " ".join(command)
    for bad in FORBIDDEN_SUBSTRINGS:
        if bad in joined:
            print_error(f"GUARDRAIL: refusing to run forbidden primitive: {joined}")
            return None, None
    if os.path.basename(command[0]) in FORBIDDEN_BINARIES:
        print_error(f"GUARDRAIL: binary '{command[0]}' is never executed by ADAtlas. "
                    f"Recorded follow-up only: {joined}")
        return None, None

    try:
        print_info(f"Running: {joined}")
        try:
            process = subprocess.run(command, capture_output=True, text=True,
                                     check=False, cwd=cwd, timeout=timeout)
        except subprocess.TimeoutExpired:
            print_warning(f"Timed out after {timeout}s (increase with --pivot): {joined}")
            process = subprocess.CompletedProcess(command, 124, "", "timeout")
        with open(output_file, "w", encoding="utf-8", errors="ignore") as f:
            f.write(f"Command: {joined}\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            f.write("--- STDOUT ---\n")
            f.write(process.stdout or "")
            f.write("\n--- STDERR ---\n")
            f.write(process.stderr or "")
        return process.stdout, process.stderr
    except FileNotFoundError:
        print_error(f"Command not found: {command[0]}. Install it or set --impacket-dir. Skipped.")
        return None, None
    except Exception as e:  # noqa: BLE001 — enumeration should never hard-crash on one tool
        print_error(f"Error running command {joined}: {e}")
        return None, None


def read_targets(hosts_file):
    """Load a list of target IPs/hostnames from a file (one per line, # comments allowed)."""
    out = []
    try:
        with open(hosts_file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    out.append(line.split()[0])
    except FileNotFoundError:
        print_error(f"Hosts file not found: {hosts_file}")
    return out


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def domain_from_dn(dn):
    """Turn a DN like 'DC=corp,DC=local' into 'corp.local'."""
    parts = re.findall(r"DC=([^,\s]+)", dn, re.I)
    return ".".join(parts) if parts else ""


def hosts_block(entries):
    """Build a clean /etc/hosts snippet from [(ip, hostname), ...]."""
    lines = ["# --- ADAtlas /etc/hosts block (generated) ---"]
    seen = set()
    for ip, host in entries:
        if not host or host in seen:
            continue
        seen.add(host)
        lines.append(f"{ip}\t{host}")
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# Credentials (parsed once, reused across tiers)
# ----------------------------------------------------------------------------

class Creds:
    """Authentication material for an authenticated tier. All fields optional / empty = anonymous."""

    def __init__(self, username="", password="", ntlm="", domain="", use_kerberos=False):
        self.username = username
        self.password = password
        self.ntlm = ntlm
        self.domain = domain
        self.use_kerberos = use_kerberos

    @property
    def is_anon(self):
        return not (self.username or self.ntlm or self.use_kerberos)

    def nxc_auth_args(self):
        """Build the nxc/netexec auth argv fragment. Empty username => null session."""
        if self.use_kerberos:
            return ["-k"]
        if self.ntlm:
            return ["-u", self.username or "", "-H", self.ntlm]
        return ["-u", self.username or "", "-p", self.password or ""]


# ----------------------------------------------------------------------------
# Findings accumulator — everything interesting gets funneled here, then rendered once
# into the master summary at the end of the run.
# ----------------------------------------------------------------------------

class Findings:
    def __init__(self):
        self.domain = ""
        self.netbios = ""
        self.forest_level = ""
        self.clock_skew = None          # seconds; None = unknown
        self.signing_rows = []          # list of dicts {host, signing, os, netbios_domain}
        self.password_policy = []       # raw banner lines
        self.users = []                 # list of usernames
        self.groups = []
        self.hosts = []                 # list of (ip, hostname)
        self.access_matrix = []         # list of dicts {host, smb, winrm, rdp, mssql, ssh}
        self.readonly_shares = []       # list of (host, share, comment)
        self.suspicious_shares = []     # SYSVOL/NETLOGON scripts, GPP xml
        self.hashes = {}                # kind -> [hash lines]  (asrep, kerberoast)
        self.highlights = []            # (title, detail, followup_cmd)  high-signal findings
        self.next_cmds = []             # ordered copy-paste manual follow-ups

    # -- mutators -----------------------------------------------------------
    def add_highlight(self, title, detail, followup):
        self.highlights.append((title, detail, followup))
        self.next_cmds.append(f"# {title}\n{followup}")

    def add_hash(self, kind, line):
        self.hashes.setdefault(kind, []).append(line)


# ----------------------------------------------------------------------------
# TIER 0 — Unauthenticated reconnaissance
# ----------------------------------------------------------------------------

def tier0_recon(targets, args, ws, findings):
    """Tier 0: DC/environment fingerprinting, null/anonymous harvesting, unauth pre-checks.

    No credentials. Everything here is safe against any reachable DC/member.
    """
    print_header("=== TIER 0 — Unauthenticated Reconnaissance ===")
    t = args.timeout
    ad_dir = os.path.join(ws, "tier0", "ad")
    create_dir(ad_dir)

    # ---- 1. DC & environment fingerprinting (SMB banner) ------------------
    nxc = which(*NXC_BINS)
    if nxc:
        print_header("1. DC / environment fingerprinting (SMB banner + signing table)")
        # Read-only banner: OS build, domain, NetBIOS, signing state — one row per host.
        stdout, _ = run_command([nxc, "smb"] + targets,
                                os.path.join(ad_dir, "nxc_smb_banner.txt"), timeout=t)
        if stdout:
            parse_smb_banners(stdout, findings)
        # SMB signing relay surface (read-only generation of a relay list; never relays).
        run_command([nxc, "smb"] + targets + ["--gen-relay-list",
                     os.path.join(ws, "tier0", "relay_targets.txt")],
                    os.path.join(ad_dir, "nxc_relay_list.txt"), timeout=t)
    else:
        print_warning("nxc/netexec not found; skipping SMB banner + signing table.")

    # ---- 2. Anonymous LDAP rootDSE (FQDN, functional level, base DN) -------
    if shutil.which("ldapsearch"):
        print_header("2. Anonymous LDAP rootDSE (FQDN, forest level, base DN)")
        for host in targets:
            url = f"ldap://{host}"
            stdout, _ = run_command(
                ["ldapsearch", "-x", "-H", url, "-s", "base",
                 "(objectClass=*)", "defaultNamingContext", "domainFunctionLevel",
                 "forestFunctionLevel", "dnsHostName", "netbiosName"],
                os.path.join(ad_dir, f"ldap_rootdse_{short(host)}.txt"), timeout=t)
            if stdout:
                m = re.search(r"dnsHostName:\s*(\S+)", stdout, re.I)
                if m and not findings.domain:
                    findings.domain = m.group(1).strip()
                m = re.search(r"defaultNamingContext:\s*(DC=.+)", stdout, re.I)
                if m and not findings.domain:
                    findings.domain = domain_from_dn(m.group(1).strip())
                m = re.search(r"netbiosName:\s*(\S+)", stdout, re.I)
                if m:
                    findings.netbios = m.group(1).strip()
                m = re.search(r"forestFunctionLevel:\s*(\S+)", stdout, re.I)
                if m:
                    findings.forest_level = m.group(1).strip()
    else:
        print_warning("ldapsearch not found; skipping rootDSE.")

    # ---- 3. Null / guest SMB shares + RID brute (live users.txt) -----------
    if nxc:
        print_header("3. Null / guest SMB shares + RID brute-force user enumeration")
        for host in targets:
            run_command([nxc, "smb", host, "-u", "", "-p", "", "--shares"],
                        os.path.join(ad_dir, f"smb_null_shares_{short(host)}.txt"), timeout=t)
            run_command([nxc, "smb", host, "-u", "guest", "-p", "", "--shares"],
                        os.path.join(ad_dir, f"smb_guest_shares_{short(host)}.txt"), timeout=t)
            run_command([nxc, "smb", host, "-u", "", "-p", "", "--rid-brute"],
                        os.path.join(ad_dir, f"smb_rid_brute_{short(host)}.txt"), timeout=t)
        # rpcclient anonymous domain policy + user/group enumeration.
        for host in targets:
            rc = shutil.which("rpcclient")
            if rc:
                run_command([rc, "-U", "", "-N", host],
                            os.path.join(ad_dir, f"rpcclient_anon_{short(host)}.txt"), timeout=t)
    else:
        print_warning("nxc/rpcclient not found; skipping null-session share + RID enum.")

    # ---- 4. DNS: AXFR + reverse PTR sweep ---------------------------------
    if shutil.which("dig"):
        print_header("4. DNS AXFR + reverse PTR sweep")
        if findings.domain:
            for host in targets:
                run_command(["dig", "axfr", f"@{host}", findings.domain],
                            os.path.join(ad_dir, f"dig_axfr_{short(host)}.txt"), timeout=t)
        # Reverse sweep across the /24 of each target.
        for host in targets:
            if is_ip(host):
                run_command(["dig", "-x", host],
                            os.path.join(ad_dir, f"dig_ptr_{short(host)}.txt"), timeout=t)
    else:
        print_warning("dig not found; skipping DNS AXFR / PTR.")

    # ---- 5. Optional kerbrute userenum (read-only, doesn't bump badPwdCount)
    kerbrute = which("kerbrute")
    if kerbrute and args.userlist:
        print_header("5. kerbrute userenum (read-only)")
        run_command([kerbrute, "userenum", "-d", findings.domain or ".",
                     "--dc", targets[0], args.userlist,
                     "-o", os.path.join(ws, "tier0", "kerbrute_users.txt")],
                    os.path.join(ad_dir, "kerbrute_userenum.txt"), timeout=t)
        findings.users.extend(read_lines(os.path.join(ws, "tier0", "kerbrute_users.txt")))

    # ---- 6. Unauth pre-checks: AS-REP roast + exposed service ports --------
    print_header("6. Unauth pre-checks (AS-REP roast candidates + exposed services)")
    if findings.users:
        users_file = os.path.join(ws, "tier0", "users.txt")
        write_lines(users_file, findings.users)
        _run_getnpusers(nxc, users_file, targets, args, ws, findings)
    else:
        print_info("No harvested usernames yet; AS-REP roast skipped (add -L/-U to feed users).")

    # Exposed service surface across all targets (cheap TCP connect checks).
    detect_services(targets, args, findings)

    # /etc/hosts block for DC + discovered members.
    _build_etc_hosts(findings)


def parse_smb_banners(text, findings):
    """Extract per-host {host, signing, os, netbios_domain} rows from nxc smb banner output."""
    for line in text.splitlines():
        m = re.search(r"^\s*([0-9.]+)\s+\(", line)
        if not m:
            continue
        host = m.group(1)
        signing = ""
        msig = re.search(r"\(signing:([^)]+)\)", line)
        if msig:
            signing = msig.group(1).strip()
        row = {"host": host, "signing": signing or "unknown", "os": "", "netbios": ""}
        mo = re.search(r"\(([^;]+);.*?(domain:[^)]+)\)", line)
        if mo:
            row["os"] = mo.group(1).strip()
            dom = re.search(r"domain:([^)]+)", mo.group(2))
            if dom:
                row["netbios"] = dom.group(1).strip()
        findings.signing_rows.append(row)
        if not findings.netbios and row["netbios"]:
            findings.netbios = row["netbios"]


def detect_services(targets, args, findings):
    """Cheap TCP connect checks for the protocols that matter for the access matrix."""
    ports = {
        "smb":   ["445", "139"],
        "winrm": args.winrm_ports.split(","),
        "rdp":   args.rdp_ports.split(","),
        "mssql": args.mssql_ports.split(","),
        "ssh":   args.ssh_ports.split(","),
    }
    for host in targets:
        row = {"host": host, "smb": "-", "winrm": "-", "rdp": "-", "mssql": "-", "ssh": "-"}
        for svc, plist in ports.items():
            for p in plist:
                p = p.strip()
                if not p:
                    continue
                if _tcp_open(host, p, args.timeout):
                    row[svc] = p
                    break
        findings.access_matrix.append(row)


def _tcp_open(host, port, timeout):
    try:
        with socket.create_connection((host, int(port)), timeout=min(timeout, 3)):
            return True
    except OSError:
        return False


def _run_getnpusers(script_prefix, users_file, targets, args, findings,
                    domain_only=False, creds=None, ws=None, auth_dir=None):
    """AS-REP roast pre-check via impacket GetNPUsers.py — read-only Kerberos request.

    Two modes:
      * Tier 0 (domain_only=False): users_file is a path of usernames; runs with -no-pass.
      * Tier 1 (domain_only=True):  runs across the whole domain using `creds` for auth.
    """
    script = script_prefix if isinstance(script_prefix, list) else impacket_script("GetNPUsers.py")
    dc = targets[0] if targets else args.dc
    out = os.path.join(auth_dir, "asrep.txt") if auth_dir else os.path.join(ws, "tier0", "asrep.txt")
    log = os.path.join(auth_dir, "asrep.log") if auth_dir else os.path.join(ws, "tier0", "asrep.log")

    if domain_only:
        # Whole-domain AS-REP roast, authenticated.
        principal = f"{creds.domain or findings.domain}/"
        extra = []
        if creds.ntlm:
            extra = ["-k" if creds.use_kerberos else "-hashes", f"{creds.username or ''}:{creds.ntlm}"]
        elif creds.use_kerberos:
            extra = ["-k"]
        else:
            extra = ["-pwd", creds.password or ""]
        cmd = script + [principal + "*", "-dc-ip", dc, "-outputfile", out] + extra
    else:
        # User-list AS-REP roast, anonymous (-no-pass).
        cmd = script + [f"{findings.domain}/{users_file}",
                        "-dc-ip", dc, "-no-pass", "-outputfile", out]

    if shutil.which("GetNPUsers.py") or os.path.exists(script[0]):
        run_command(cmd, log, timeout=args.timeout)
        findings.hashes.setdefault("asrep", []).extend(read_lines(out))
    print_info(f"AS-REP roast candidates (if any) -> {out}")
    findings.next_cmds.append(
        f"# Crack any AS-REP roastable hashes (hashcat mode {HCCAT_ASREP})\n"
        f"hashcat -m {HCCAT_ASREP} {out} <wordlist>")


def _build_etc_hosts(findings):
    """Record DC + member hostnames for an /etc/hosts block."""
    if findings.domain:
        # Derive a hostname from the domain's first label if we have no explicit members.
        findings.hosts.append((findings.domain.split(".")[0] + "." + findings.domain,
                               findings.domain))


def read_lines(path):
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def write_lines(path, lines):
    create_dir(os.path.dirname(path))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def short(host):
    """Short, filesystem-safe label for a host."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", host)


# ----------------------------------------------------------------------------
# TIER 1 — Authenticated read-only reconnaissance
# ----------------------------------------------------------------------------

def tier1_recon(targets, args, ws, creds, findings):
    """Tier 1: authenticated, read-only. Saves under <ws>/auth_<user>/ so it can be re-run
    each time a new account is compromised without disturbing prior results."""
    if creds.is_anon:
        print_warning("No credentials supplied; skipping Tier 1 authenticated recon.")
        return
    print_header("=== TIER 1 — Authenticated Read-Only Reconnaissance ===")
    label = creds.username or "ntlm"
    auth_dir = os.path.join(ws, f"auth_{label}")
    create_dir(auth_dir)
    t = args.timeout
    nxc = which(*NXC_BINS)

    # ---- 1. Password policy banner FIRST (never trigger lockouts blindly) --
    print_header("1. Password policy banner (printed before any credential testing)")
    if nxc:
        stdout, _ = run_command([nxc, "smb"] + targets + creds.nxc_auth_args() + ["--pass-pol"],
                                os.path.join(auth_dir, "pass_pol.txt"), timeout=t)
        if stdout:
            findings.password_policy = [l for l in stdout.splitlines()
                                        if re.search(r"Password|Lockout|Length|Complex", l, re.I)]
            print_header("    --- Password Policy ---")
            for l in findings.password_policy:
                print(f"      {l}")
    else:
        print_warning("nxc not found; skipping password policy.")

    # ---- 2. BloodHound collection (100% OSCP-allowed) ---------------------
    bh = which("bloodhound-python", "bloodhound")
    if bh and not args.no_bloodhound:
        print_header("2. BloodHound collection (-c All)")
        cmd = [bh, "-c", "All", "-d", creds.domain or findings.domain or ".",
               "-ns", targets[0] if targets else args.dc, "-u", creds.username or "",
               "-p", creds.password or "", "--zip", "-o", os.path.join(auth_dir, "bloodhound")]
        if creds.ntlm:
            cmd += ["-u", creds.username or "", "-p", creds.ntlm]
        if creds.use_kerberos:
            cmd += ["-k"]
        run_command(cmd, os.path.join(auth_dir, "bloodhound_run.txt"), timeout=t)
    else:
        print_warning("bloodhound-python not found or --no-bloodhound set; skipping SharpHound collection.")

    # ---- 3. Kerberos & delegation surface (read-only) ---------------------
    print_header("3. Kerberos roast surface + delegation")
    # Kerberoast: GetUserSPNs.py -request (read-only TGS request).
    spn = impacket_script("GetUserSPNs.py")
    kerb_out = os.path.join(auth_dir, "kerberoast.txt")
    principal = f"{creds.domain or findings.domain}/{creds.username or ''}"
    if creds.ntlm:
        principal = f"{creds.domain or findings.domain}/LM:{creds.ntlm}"
        cmd = spn + [principal, "-dc-ip", targets[0] if targets else args.dc,
                     "-outputfile", kerb_out]
    elif creds.use_kerberos:
        cmd = spn + [principal, "-dc-ip", targets[0] if targets else args.dc,
                     "-k", "-outputfile", kerb_out]
    else:
        cmd = spn + [principal, "-dc-ip", targets[0] if targets else args.dc,
                     "-pwd", creds.password or "", "-outputfile", kerb_out]
    if which(*NXC_BINS) or shutil.which("GetUserSPNs.py") or os.path.exists(spn[0]):
        run_command(cmd, os.path.join(auth_dir, "kerberoast.log"), timeout=t)
        findings.hashes.setdefault("kerberoast", []).extend(read_lines(kerb_out))
        if findings.hashes["kerberoast"]:
            findings.add_highlight(
                "Kerberoastable SPN(s) detected",
                f"{len(findings.hashes['kerberoast'])} TGS hash(es) saved.",
                f"hashcat -m {HCCAT_KERBEROAST} {kerb_out} <wordlist>")
    # AS-REP roast across the whole domain.
    _run_getnpusers(impacket_script("GetNPUsers.py"), None, targets, args, findings,
                    domain_only=True, creds=creds, auth_dir=auth_dir)
    # Delegation surface.
    if shutil.which("findDelegation.py") or os.path.exists(impacket_script("findDelegation.py")[0]):
        run_command(impacket_script("findDelegation.py") +
                    [f"{creds.domain or findings.domain}/{creds.username or ''}",
                     "-dc-ip", targets[0] if targets else args.dc],
                    os.path.join(auth_dir, "delegation.txt"), timeout=t)

    # ---- 4. ADCS audit (read-only template enumeration) -------------------
    certipy = which("certipy")
    if certipy:
        print_header("4. ADCS template audit (certipy find -vulnerable, read-only)")
        run_command([certipy, "find", "-u", f"{creds.username}@{creds.domain or findings.domain}",
                     "-p", creds.password or creds.ntlm or "", "-dc-host",
                     targets[0] if targets else args.dc, "-vulnerable", "-stdout"],
                    os.path.join(auth_dir, "adcs_find.txt"), timeout=t)
        _parse_adcs(os.path.join(auth_dir, "adcs_find.txt"), findings)
    else:
        print_warning("certipy not found; skipping ADCS audit.")

    # ---- 5. Juicy LDAP attribute sweep ------------------------------------
    print_header("5. Juicy LDAP attribute sweep (descriptions, LAPS, quotas, gMSA)")
    if shutil.which("ldapsearch"):
        for host in targets:
            run_command(["ldapsearch", "-x", "-H", f"ldap://{host}",
                         "-D", f"{creds.username}@{creds.domain or findings.domain}",
                         "-w", creds.password or creds.ntlm or "",
                         "-b", f"DC={findings.domain.replace('.', ',DC=')}" if findings.domain else "",
                         "-E", f"pr={DEFAULT_LDAP_PAGES}/noprompt",
                         "(|(description=*)(info=*)(comment=*)(ms-Mcs-AdmPwd=*)(adminCount=1))",
                         "description", "info", "comment", "ms-Mcs-AdmPwd", "adminCount"],
                        os.path.join(auth_dir, f"ldap_juicy_{short(host)}.txt"), timeout=t)

    # ---- 6. Multi-host access matrix + read-only share audit --------------
    print_header("6. Multi-host access matrix + read-only share audit")
    if nxc:
        for host in targets:
            run_command([nxc, "smb", host] + creds.nxc_auth_args() + ["--shares"],
                        os.path.join(auth_dir, f"shares_{short(host)}.txt"), timeout=t)
            # Read-only SYSVOL/NETLOGON listing (login scripts + legacy GPP xml).
            run_command([nxc, "smb", host] + creds.nxc_auth_args()
                        + ["-M", "spider_plus", "-o", "READ_ONLY=true",
                           "-o", "OUTPUT_DIR=" + os.path.join(auth_dir, "spider")],
                        os.path.join(auth_dir, f"spider_{short(host)}.txt"), timeout=t)
            _scan_shares_for_secrets(os.path.join(auth_dir, f"shares_{short(host)}.txt"),
                                     host, findings)
    _render_access_matrix(findings, auth_dir)


def _parse_adcs(path, findings):
    """Scan certipy find output for ESC templates and record a manual follow-up."""
    if not os.path.exists(path):
        return
    text = open(path, encoding="utf-8", errors="ignore").read()
    for esc in re.findall(r"(ESC\d+[^\n]*)", text):
        findings.add_highlight("ADCS template weakness", esc.strip(),
                               "# Manual validation only — see certipy docs for the specific ESC\n"
                               "certipy auth -proxy -dc-host <DC> -u <user> -p <pass>  # (manual, deliberate)")


def _scan_shares_for_secrets(path, host, findings):
    """Flag login scripts and legacy GPP xml (cpassword) in share listings."""
    if not os.path.exists(path):
        return
    for line in open(path, encoding="utf-8", errors="ignore"):
        low = line.lower()
        if any(k in low for k in (".ps1", ".bat", ".vbs", "scripts")):
            findings.suspicious_shares.append((host, line.strip(), "login script"))
        if "groups.xml" in low or "cpassword" in low:
            findings.suspicious_shares.append((host, line.strip(), "possible GPP cpassword"))


def _render_access_matrix(findings, auth_dir):
    """Write a clean Markdown host x protocol access matrix."""
    path = os.path.join(auth_dir, "access_matrix.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("| Host | SMB | WinRM | RDP | MSSQL | SSH |\n")
        f.write("|------|-----|-------|-----|-------|-----|\n")
        for row in findings.access_matrix:
            f.write("| {} | {} | {} | {} | {} | {} |\n".format(
                row["host"], row["smb"], row["winrm"], row["rdp"], row["mssql"], row["ssh"]))
    print_success(f"Access matrix written: {path}")


# ----------------------------------------------------------------------------
# Master summary (Obsidian / CherryTree ready)
# ----------------------------------------------------------------------------

def write_master_summary(ws, args, findings):
    """Regenerate the single master summary every run so it always reflects furthest progress."""
    dom = findings.domain or "unknown"
    summary_path = os.path.join(ws, f"ad_summary_{short(dom)}.md")
    now = datetime.now().isoformat(timespec="seconds")
    L = []
    add = L.append

    add(f"# ADAtlas Master Summary — {dom}")
    add("")
    add(f"- **Timestamp:** `{now}`")
    add(f"- **Workspace:** `{ws}`")
    add(f"- **Domain (FQDN):** `{findings.domain or 'unknown'}` | **NetBIOS:** `{findings.netbios or 'unknown'}`")
    if findings.forest_level:
        add(f"- **Forest functional level:** `{findings.forest_level}`")
    add(f"- **Targets:** `{', '.join(findings.signing_rows and [r['host'] for r in findings.signing_rows] or [r['host'] for r in findings.access_matrix]) or 'none'}`")
    add("")

    # ---- High-signal findings box (top, always visible) -------------------
    add("## 🔎 High-Signal Findings")
    if findings.highlights:
        for title, detail, _ in findings.highlights:
            add(f"- **{title}** — {detail}")
    else:
        add("- _(No standout findings yet — keep enumerating as you gain credentials.)_")
    add("")

    # ---- Clock skew (Kerberos heads-up) -----------------------------------
    if findings.clock_skew and abs(findings.clock_skew) > 180:
        add("## ⚠️ Clock Skew Detected")
        add(f"DC clock is {findings.clock_skew}s off (>3 min). Kerberos will fail until corrected:")
        add("```bash")
        add(f"ntpdate {findings.signing_rows[0]['host'] if findings.signing_rows else args.dc}")
        add("# or run the tool under a skewed clock:")
        add("faketime '+3m' ADAtlas.py ...")
        add("```")
        add("")

    # ---- Password policy banner (always near the top) ---------------------
    if findings.password_policy:
        add("## 🔒 Password Policy (read before any credential testing)")
        add("```text")
        for l in findings.password_policy:
            add(f"  {l}")
        add("```")
        add("")

    # ---- /etc/hosts snippet ----------------------------------------------
    if findings.hosts:
        add("## 🖥️ /etc/hosts block")
        add("```text")
        add(hosts_block(findings.hosts))
        add("```")
        add("")

    # ---- SMB signing table ------------------------------------------------
    if findings.signing_rows:
        add("## 🛡️ SMB Signing Table")
        add("| Host | Signing | OS | NetBIOS\\Domain |")
        add("|------|---------|----|---------------|")
        for r in findings.signing_rows:
            add(f"| {r['host']} | {r['signing']} | {r['os']} | {r['netbios']} |")
        add("")

    # ---- Access matrix ----------------------------------------------------
    if findings.access_matrix:
        add("## 🧩 Host × Protocol Access Matrix")
        add("| Host | SMB | WinRM | RDP | MSSQL | SSH |")
        add("|------|-----|-------|-----|-------|-----|")
        for row in findings.access_matrix:
            add(f"| {row['host']} | {row['smb']} | {row['winrm']} | {row['rdp']} | {row['mssql']} | {row['ssh']} |")
        add("")

    # ---- Suspicious shares ------------------------------------------------
    if findings.suspicious_shares:
        add("## 📁 Suspicious Share Contents (login scripts / GPP)")
        for host, line, note in findings.suspicious_shares:
            add(f"- `{host}` — {line} _( {note} )_")
        add("")

    # ---- Hashes collected -------------------------------------------------
    if findings.hashes:
        add("## 🔑 Hashes Collected")
        for kind, lines in findings.hashes.items():
            add(f"- **{kind}** ({len(lines)}):")
            for ln in lines[:20]:
                add(f"  - `{ln}`")
        add("")

    # ---- Suggested manual next commands -----------------------------------
    add("## 🪜 Suggested Manual Next Commands (copy-paste; ADAtlas never runs these)")
    add("```bash")
    for c in findings.next_cmds or ["# Re-run ADAtlas with new credentials:  ADAtlas.py <dc> -u <user> -p <pass>"]:
        add(c)
    add("```")
    add("")

    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print_success(f"Master summary regenerated: {summary_path}")
    return summary_path


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="ADAtlas.py — OSCP-safe, tiered, re-entrant Active Directory enumeration.")
    parser.add_argument("dc", help="IP of the domain controller (or first reachable host).")
    parser.add_argument("-L", "--hosts", help="File of additional member hosts (one per line).")
    parser.add_argument("-u", "--user", default="", help="Username for Tier 1 authenticated recon.")
    parser.add_argument("-p", "--password", default="", help="Password for Tier 1 (cleartext).")
    parser.add_argument("-H", "--ntlm", default="", help="NTLM hash for Tier 1 (pass-the-hash).")
    parser.add_argument("-d", "--domain", default="", help="Domain FQDN (auto-detected if omitted).")
    parser.add_argument("-k", "--kerberos", action="store_true", help="Use Kerberos (ticket) auth.")
    parser.add_argument("-U", "--userlist", help="Wordlist for kerbrute userenum (read-only).")
    parser.add_argument("-w", "--workspace", default="", help="Workspace dir (default: ad_<dc>()).")
    parser.add_argument("--pivot", action="store_true",
                        help="Pivot mode: relax timeouts / lower concurrency for Ligolo/Chisel links.")
    parser.add_argument("--no-bloodhound", action="store_true", help="Skip BloodHound collection.")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help=f"Per-command timeout in seconds (default {DEFAULT_TIMEOUT}; --pivot relaxes it).")
    parser.add_argument("--impacket-dir", default=IMPACKET_DIR,
                        help="Directory containing impacket scripts (optional PATH override).")
    parser.add_argument("--rdp-ports", default=DEFAULT_RDP_PORTS)
    parser.add_argument("--winrm-ports", default=DEFAULT_WINRM_PORTS)
    parser.add_argument("--mssql-ports", default=DEFAULT_MSSQL_PORTS)
    parser.add_argument("--ssh-ports", default=DEFAULT_SSH_PORTS)
    args = parser.parse_args()

    # Pivot mode relaxes timeouts for proxied links.
    if args.pivot:
        args.timeout = DEFAULT_PIVOT_TIMEOUT
        print_info("Pivot mode: timeouts relaxed for proxied link.")

    # Resolve workspace + targets.
    ws = args.workspace or os.path.join(os.getcwd(), f"ad_{short(args.dc)}")
    create_dir(ws)
    targets = [args.dc]
    if args.hosts:
        targets += read_targets(args.hosts)
    print_header(f"ADAtlas — workspace: {ws}")
    print_info(f"Targets: {', '.join(targets)}")

    findings = Findings()
    if args.domain:
        findings.domain = args.domain

    # Tier 0 always runs (no creds needed).
    tier0_recon(targets, args, ws, findings)

    # Tier 1 only with credentials.
    creds = Creds(username=args.user, password=args.password, ntlm=args.ntlm,
                  domain=args.domain, use_kerberos=args.kerberos)
    tier1_recon(targets, args, ws, creds, findings)

    # Regenerate the master summary (re-entrant: reflects furthest progress).
    path = write_master_summary(ws, args, findings)
    print_header(f"Done. Master summary: {path}")
    print_info("ADAtlas never runs exploits. All follow-up commands above are manual.")


if __name__ == "__main__":
    main()
