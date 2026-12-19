#!/usr/bin/env python3

import subprocess
import os
import re
import argparse
import shutil
import time
from datetime import datetime
from urllib.parse import urlparse

# --- Configuration ---
# Nmap — OSCP-safe, read-only service-targeted NSE scripts (no invasive/exploit scripts)
NMAP_NSE_BY_SERVICE = {
    "http": [
        "http-title", "http-headers", "http-methods", "http-server-header",
        "http-generator", "http-robots.txt", "http-git", "http-svn-info",
        "http-backup-finder", "http-config-backup", "http-apache-server-status",
        "http-apache-negotiation", "http-cookie-flags", "http-security-headers",
        "http-ntlm-info", "http-php-version", "http-devframework", "http-favicon",
        "http-userdir-enum", "http-webdav-scan", "http-iis-webdav-vuln",
        "http-internal-ip-disclosure", "http-wordpress-enum", "http-wordpress-users",
        "https-redirect", "http-enum",
    ],
    "ssl": ["ssl-cert", "ssl-enum-ciphers", "ssl-date", "ssl-heartbleed", "ssl-poodle", "ssl-ccs-injection"],
    "smb": [
        "smb-os-discovery", "smb-protocols", "smb-security-mode", "smb2-security-mode",
        "smb2-capabilities", "smb-enum-shares", "smb-enum-users", "smb-enum-domains",
        "smb-enum-groups", "smb-enum-sessions", "smb-mbenum",
        "smb-vuln-ms17-010", "smb-vuln-cve-2017-7494",
    ],
    "ftp": ["ftp-anon", "ftp-syst", "ftp-bounce"],
    "ssh": ["ssh-auth-methods", "ssh2-enum-algos", "sshv1"],
    "dns": ["dns-nsid", "dns-recursion", "dns-service-discovery", "dns-srv-enum", "dns-nsec-enum"],
    "smtp": ["smtp-commands", "smtp-ntlm-info", "smtp-open-relay"],
    "ldap": ["ldap-rootdse", "ldap-search"],
    "rdp": ["rdp-ntlm-info", "rdp-enum-encryption"],
    "mysql": ["mysql-info", "mysql-empty-password", "mysql-databases", "mysql-users", "mysql-variables"],
    "mssql": ["ms-sql-info", "ms-sql-empty-password", "ms-sql-ntlm-info", "ms-sql-tables"],
    "nfs": ["nfs-showmount", "nfs-ls", "nfs-statfs", "rpcinfo"],
    "rpc": ["rpcinfo", "msrpc-enum"],
    "snmp": ["snmp-info", "snmp-interfaces", "snmp-processes", "snmp-win32-services"],
    "imap": ["imap-capabilities", "imap-ntlm-info"],
    "pop3": ["pop3-capabilities", "pop3-ntlm-info"],
    "vnc": ["vnc-info", "vnc-title"],
    "telnet": ["telnet-encryption", "telnet-ntlm-info"],
    "tftp": ["tftp-enum"],
}
# Flat fallback list (only used if deep-scan output wasn't available to match services)
NMAP_NSE_SCRIPTS = ",".join(dict.fromkeys(s for group in NMAP_NSE_BY_SERVICE.values() for s in group))
NMAP_TOP_UDP_PORTS = "20"
NMAP_QUICK_SCAN_PORTS_ARG = "-p-" # Default for the --nmap-ports argument and the prompt

# RustScan (replaces the initial nmap TCP quick scan)
RUSTSCAN_TIMEOUT_MS = "1500" # Per-port timeout before a port is assumed closed
RUSTSCAN_BATCH_SIZE = "4500" # Parallel connection batch size (default)
RUSTSCAN_GREPPABLE_RE = re.compile(r"\->\s*\[([0-9,\s]*)\]")

# Nikto
NIKTO_MAXTIME = "3m"

# Feroxbuster (sensible defaults, assuming Seclists installation)
# SECLISTS_ROOT is the base directory of the SecLists repo; the CLI flag --seclists-root
# overrides it at runtime. Wordlist filenames below are relative to SECLISTS_ROOT and
# must match your local SecLists checkout (Kali ships them unprefixed; other installs
# may use the DirBuster-2007_ prefixed names).
SECLISTS_ROOT = "/usr/share/seclists"
FEROXBUSTER_WORDLIST_LINUX = os.path.join(SECLISTS_ROOT, "Discovery/Web-Content/directory-list-2.3-small.txt")
FEROXBUSTER_EXTENSIONS_LINUX = "php,html,txt,pdf,sh"
FEROXBUSTER_WORDLIST_WINDOWS = os.path.join(SECLISTS_ROOT, "Discovery/Web-Content/raft-small-words-lowercase.txt")
FEROXBUSTER_EXTENSIONS_WINDOWS = "php,html,asp,aspx,jsp,pdf,wsdl"
FEROXBUSTER_WORDLIST_UNKNOWN = os.path.join(SECLISTS_ROOT, "Discovery/Web-Content/directory-list-2.3-medium.txt") # Using medium for unknown
FEROXBUSTER_EXTENSIONS_UNKNOWN = "php,html,txt,asp,aspx,jsp,pdf,wsdl,asmx"
FEROXBUSTER_THREADS = "50" # Adjusted from 100 to be slightly less aggressive by default

def resolve_wordlist(seclists_root, filename, alt_filenames=None):
    """Resolve a SecLists wordlist path, tolerating different install naming.

    SecLists ships directory lists either unprefixed (Kali: 'directory-list-2.3-small.txt')
    or with a 'DirBuster-2007_' prefix (some other installs). This checks the primary
    filename first, then any alternates, and returns the first that exists. Returns the
    requested path unchanged if none are found (caller reports the missing file).
    """
    candidates = [filename] + (alt_filenames or [])
    for name in candidates:
        candidate = os.path.join(seclists_root, name)
        if os.path.exists(candidate):
            return candidate
    return filename

def feroxbuster_wordlist(seclists_root, os_type):
    """Return (wordlist_path, extensions) for the chosen OS, resolving SecLists naming."""
    if os_type == "Linux":
        path = resolve_wordlist(
            seclists_root,
            "Discovery/Web-Content/directory-list-2.3-small.txt",
            ["Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt"],
        )
        return path, FEROXBUSTER_EXTENSIONS_LINUX
    elif os_type == "Windows":
        path = resolve_wordlist(
            seclists_root,
            "Discovery/Web-Content/raft-small-words-lowercase.txt",
            ["Discovery/Web-Content/DirBuster-2007_directory-list-lowercase-2.3-small.txt"],
        )
        return path, FEROXBUSTER_EXTENSIONS_WINDOWS
    else:
        path = resolve_wordlist(
            seclists_root,
            "Discovery/Web-Content/directory-list-2.3-medium.txt",
            ["Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt"],
        )
        return path, FEROXBUSTER_EXTENSIONS_UNKNOWN

# WhatWeb
WHATWEB_AGGRESSION = "3"

# WPProbe (fast WP plugin/theme/vulnerability scanner via REST API enumeration)
WPPROBE_MODE = "stealthy" # stealthy | bruteforce | hybrid (default stealthy = low noise, 5000+ plugins)

# WPScan
WPSCAN_API_TOKEN = "" # Add your wpscan.com API token here for full vulnerability data

# --- Color Definitions ---
class TermColors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def print_info(msg): print(f"{TermColors.OKBLUE}[*] {msg}{TermColors.ENDC}")
def print_success(msg): print(f"{TermColors.OKGREEN}[+] {msg}{TermColors.ENDC}")
def print_warning(msg): print(f"{TermColors.WARNING}[!] {msg}{TermColors.ENDC}")
def print_error(msg): print(f"{TermColors.FAIL}[-] {msg}{TermColors.ENDC}")
def print_header(msg): print(f"{TermColors.HEADER}{TermColors.BOLD}{msg}{TermColors.ENDC}")

# --- Helper Functions ---
def run_command(command, output_file, cwd=None):
    """Runs a shell command and saves its output to a file."""
    try:
        print_info(f"Running: {' '.join(command)}")
        process = subprocess.run(command, capture_output=True, text=True, check=False, cwd=cwd)
        # For Nmap -oA, Nmap handles file creation. We still log stdout to the .txt file.
        # For other commands, output_file is the primary destination.
        with open(output_file, "w") as f:
            f.write(f"Command: {' '.join(command)}\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            f.write("--- STDOUT ---\n")
            f.write(process.stdout)
            f.write("\n--- STDERR ---\n")
            f.write(process.stderr)
        
        if process.returncode != 0:
            is_wpscan_command = "wpscan" in command[0]
            is_nmap_command = "nmap" in command[0]

            if is_nmap_command and process.returncode != 0 :
                 print_warning(f"Nmap command {' '.join(command)} finished with exit code {process.returncode}. Check logs and Nmap files.")
                 if process.stderr: print_warning(f"Nmap Stderr: {process.stderr[:200]}...")

            elif not is_wpscan_command or (is_wpscan_command and process.returncode in [1, 2]):
                print_warning(f"Command {' '.join(command)} finished with exit code {process.returncode}")
                print_warning(f"Stderr: {process.stderr[:200]}...") 
            elif is_wpscan_command and process.returncode == 4:
                print_error(f"WPScan found vulnerabilities for {' '.join(command)}. Output: {output_file}")
            elif is_wpscan_command and process.returncode == 5:
                 print_warning(f"WPScan reported an insecure WordPress instance for {' '.join(command)}. Output: {output_file}")
            else: 
                print_success(f"Finished: {' '.join(command)} (exit code {process.returncode}). Output saved to {output_file}")
        else: 
            print_success(f"Finished: {' '.join(command)}. Output saved to {output_file}")
        return process.stdout, process.stderr
    except FileNotFoundError:
        print_error(f"Command not found: {command[0]}. Please ensure it's installed and in PATH.")
        return None, None
    except Exception as e:
        print_error(f"Error running command {' '.join(command)}: {e}")
        return None, None

def create_dir(path):
    """Creates a directory if it doesn't exist."""
    os.makedirs(path, exist_ok=True)

# --- Scan Functions ---

def rustscan_parse_ports_arg(nmap_ports_arg_to_use):
    """Translate an nmap-style port argument into rustscan CLI flags.

    Handles the common nmap forms the user can pass to --nmap-ports:
      "-p-" / "--top-ports 100" -> -r 1-65535 (full range)
      "-p80,443" / "-p 80,443"  -> -p 80,443 (explicit list)
      "-p1-1000" / "-p 1-1000"  -> -p 1,2,...,1000 (expanded range)
    Returns a list of rustscan argv tokens (excluding the address).

    rustscan's --top is hardwired to the top 1000 ports and rejects a count, so it
    cannot express nmap's --top-ports N. The faithful equivalent of "-p-" and
    "--top-ports N" is a full port range (1-65535), which guarantees any
    requested top-N is included.
    """
    arg = nmap_ports_arg_to_use.strip()

    # Bare rustscan flag (e.g. "-p80,443", "-r1-1000") or bare "--top" -> use as-is.
    if arg == "--top":
        return ["--top"]
    if arg.startswith("-r"):
        # A leading -r range (e.g. "-r1-1000"); keep the range, let the loop below
        # expand it into a single --ports list.
        arg = arg[2:]
    elif arg.startswith("-p"):
        arg = arg[2:]
    elif arg.startswith("--ports"):
        arg = arg[len("--ports"):]
    arg = arg.strip()

    # nmap "-p-" (all ports) and "--top-ports N" -> full TCP range 1-65535.
    if re.match(r"^--top-ports\b", arg) or arg in ("-", "0"):
        return ["-r", "1-65535"]

    # RustScan's --ports and --range flags are mutually exclusive, so expand every
    # specifier (single port or range) into one comma-separated --ports list.
    ports = []
    for spec in arg.split(","):
        spec = spec.strip()
        if not spec:
            continue
        if "-" in spec:
            start, _, end = spec.partition("-")
            try:
                ports.extend(range(int(start), int(end) + 1))
                continue
            except ValueError:
                # Malformed range -> fall back to treating it as a literal token.
                ports.append(spec)
                continue
        ports.append(spec)

    if ports:
        return ["-p", ",".join(str(p) for p in ports)]
    return []

def rustscan_quick_scan(target_ip, target_name, scans_dir, nmap_ports_arg_to_use):
    """Runs RustScan to find open TCP ports (replaces the initial nmap quick scan).

    Returns a list of open TCP port strings, matching the previous nmap_quick_scan
    return format so the downstream nmap deep/scripts/UDP scans are unaffected.
    """
    print_header(f"Starting RustScan Quick Scan on {target_ip} with ports: {nmap_ports_arg_to_use}")
    nmap_dir = os.path.join(scans_dir, "nmap")
    create_dir(nmap_dir)
    base_oA_path = os.path.join(nmap_dir, f"quickNmap_{target_name}")
    log_output_file = base_oA_path + ".txt"

    rustscan_args = rustscan_parse_ports_arg(nmap_ports_arg_to_use)
    command = (
        ["rustscan", "-a", target_ip, "-t", RUSTSCAN_TIMEOUT_MS, "-b", RUSTSCAN_BATCH_SIZE,
         "--greppable", "--no-banner"] + rustscan_args
    )
    stdout, _ = run_command(command, log_output_file)

    open_ports = []
    if stdout:
        for line in stdout.splitlines():
            match = RUSTSCAN_GREPPABLE_RE.search(line)
            if match:
                for port in match.group(1).split(","):
                    port = port.strip()
                    if port:
                        open_ports.append(port)
    # De-duplicate while preserving order.
    open_ports = list(dict.fromkeys(open_ports))
    if open_ports:
        print_success(f"Open TCP ports found: {', '.join(open_ports)}")
    else:
        print_warning("No open TCP ports found in quick scan.")
    return open_ports

def nmap_deep_scan(target_ip, target_name, open_ports_str, scans_dir):
    """Runs Nmap deep scan (-A) on specified ports."""
    if not open_ports_str:
        print_warning("No open ports to run Nmap deep scan on.")
        return None
    print_header(f"Starting Nmap Deep Scan on {target_ip} (Ports: {open_ports_str})")
    nmap_dir = os.path.join(scans_dir, "nmap")
    base_oA_path = os.path.join(nmap_dir, f"deepNmap_{target_name}")
    log_output_file = base_oA_path + ".txt"
    
    command = ["nmap", "-sS", "-A", "-Pn", "-p", open_ports_str, "-oA", base_oA_path, target_ip]
    stdout, _ = run_command(command, log_output_file)
    return stdout 

def select_oscp_nse_scripts(nmap_deep_scan_output, open_ports):
    """Select only the OSCP-safe NSE scripts relevant to discovered open ports/services
    (avoids running ~100 irrelevant scripts against every port)."""
    selected = []
    seen = set()

    def _add(category):
        for s in NMAP_NSE_BY_SERVICE.get(category, []):
            if s not in seen:
                seen.add(s)
                selected.append(s)

    port_set = {str(p) for p in (open_ports or [])}
    service_tokens = set()
    for line in (nmap_deep_scan_output or "").splitlines():
        m = re.match(r"^\d+/(?:tcp|udp)\s+open\s+(\S+)", line)
        if m:
            service_tokens.add(m.group(1).lower())
    svc_blob = " ".join(service_tokens)

    if any(p in port_set for p in ("80", "443", "8000", "8080", "8443", "8888")) or "http" in svc_blob:
        _add("http")
    if any(p in port_set for p in ("443", "8443", "636", "993", "995")) or "ssl/" in svc_blob or "https" in svc_blob:
        _add("ssl")
    if "139" in port_set or "445" in port_set or "microsoft-ds" in svc_blob or "netbios-ssn" in svc_blob:
        _add("smb")
    if "21" in port_set or "ftp" in svc_blob:
        _add("ftp")
    if "22" in port_set or "ssh" in svc_blob:
        _add("ssh")
    if "53" in port_set or "domain" in service_tokens:
        _add("dns")
    if any(p in port_set for p in ("25", "465", "587")) or "smtp" in svc_blob:
        _add("smtp")
    if any(p in port_set for p in ("389", "636", "3268", "3269")) or "ldap" in svc_blob:
        _add("ldap")
    if "3389" in port_set or "ms-wbt-server" in svc_blob:
        _add("rdp")
    if "3306" in port_set or "mysql" in svc_blob:
        _add("mysql")
    if "1433" in port_set or "ms-sql" in svc_blob:
        _add("mssql")
    if "2049" in port_set or "nfs" in svc_blob:
        _add("nfs")
    if "111" in port_set or "135" in port_set or "msrpc" in svc_blob or "rpcbind" in svc_blob:
        _add("rpc")
    if "143" in port_set or "993" in port_set or "imap" in svc_blob:
        _add("imap")
    if "110" in port_set or "995" in port_set or "pop3" in svc_blob:
        _add("pop3")
    if "5900" in port_set or "5901" in port_set or "vnc" in svc_blob:
        _add("vnc")
    if "23" in port_set or "telnet" in svc_blob:
        _add("telnet")

    return ",".join(selected) if selected else NMAP_NSE_SCRIPTS


def infer_os_from_nmap(nmap_deep_scan_output, open_ports):
    """Auto-infer 'Windows' vs 'Linux' from Nmap -A output + open ports when -O is Auto."""
    blob = (nmap_deep_scan_output or "").lower()
    ports = {str(p) for p in (open_ports or [])}

    win_score = 0
    lin_score = 0

    if any(tok in blob for tok in ("microsoft windows", "windows server", "microsoft-iis", "msrpc", "winrm", "active directory")):
        win_score += 3
    if any(p in ports for p in ("135", "445", "3389", "5985", "5986", "88", "389")):
        win_score += 2
    if any(tok in blob for tok in ("os details: linux", "running: linux", "ubuntu", "debian", "centos", "red hat", "freebsd", "openssh", "apache httpd", "nginx")):
        lin_score += 3
    if "22" in ports and "135" not in ports and "3389" not in ports:
        lin_score += 1

    if win_score > lin_score and win_score >= 2:
        return "Windows"
    if lin_score > win_score and lin_score >= 2:
        return "Linux"
    return "Unknown"


def nmap_scripts_scan(target_ip, target_name, open_ports_str, scans_dir, nmap_deep_scan_output=None, open_ports=None):
    """Runs service-targeted OSCP-safe Nmap NSE scripts (without redundant -sV/-O already run in deep scan)."""
    if not open_ports_str:
        print_warning("No open ports to run Nmap scripts scan on.")
        return
    scripts_to_run = select_oscp_nse_scripts(nmap_deep_scan_output, open_ports)
    script_count = len(scripts_to_run.split(","))
    print_header(f"Starting Nmap Targeted NSE Scan on {target_ip} ({script_count} scripts on ports: {open_ports_str})")
    nmap_dir = os.path.join(scans_dir, "nmap")
    base_oA_path = os.path.join(nmap_dir, f"nse_{target_name}")
    log_output_file = base_oA_path + ".txt"

    command = ["nmap", "-Pn", "-n", "--script", scripts_to_run, "-p", open_ports_str, "-oA", base_oA_path, target_ip]
    run_command(command, log_output_file)


def nmap_udp_scan(target_ip, target_name, scans_dir):
    """Two-stage fast OSCP UDP scan: fast top-20 discovery first (avoids 30m --version-all stalls),
    then targeted -sV ONLY on confirmed open UDP ports. Returns list of confirmed open UDP port strings."""
    print_header(f"Starting Fast Nmap UDP Scan on {target_ip} (Top {NMAP_TOP_UDP_PORTS} ports)")
    nmap_dir = os.path.join(scans_dir, "nmap")
    create_dir(nmap_dir)
    base_oA_path = os.path.join(nmap_dir, f"udpNmap_{target_name}")
    log_output_file = base_oA_path + ".txt"

    command = [
        "nmap", "-sU", "-Pn", "-n",
        f"--top-ports={NMAP_TOP_UDP_PORTS}",
        "--max-retries", "1",
        "--min-rate", "500",
        "-oA", base_oA_path, target_ip,
    ]
    stdout, _ = run_command(command, log_output_file)

    open_udp_ports = []
    if stdout:
        for line in stdout.splitlines():
            m = re.match(r"^(\d+)/udp\s+open\s+", line)
            if m:
                open_udp_ports.append(m.group(1))
    open_udp_ports = list(dict.fromkeys(open_udp_ports))

    if open_udp_ports:
        udp_ports_str = ",".join(open_udp_ports)
        print_success(f"Confirmed open UDP port(s): {udp_ports_str} — running targeted UDP version/script scan.")
        ver_base = os.path.join(nmap_dir, f"udpDeepNmap_{target_name}")
        ver_cmd = [
            "nmap", "-sU", "-sV", "-sC", "-Pn", "-n",
            "--version-intensity", "3",
            "-p", udp_ports_str,
            "-oA", ver_base, target_ip,
        ]
        run_command(ver_cmd, ver_base + ".txt")
    else:
        print_info("No confirmed open UDP ports found in fast top-20 sweep.")
    return open_udp_ports

def identify_web_services(nmap_deep_scan_output):
    """Parses Nmap deep scan output to identify HTTP/HTTPS services."""
    web_services = {} 
    if not nmap_deep_scan_output:
        return web_services
    for line in nmap_deep_scan_output.splitlines():
        match = re.match(r"(\d+)/tcp\s+open\s+(\S+)", line)
        if match:
            port, service_field = match.groups()
            service_name_match = re.search(r"(\S+)\s+(.+)", line[match.end():]) 
            service_details = service_name_match.group(2) if service_name_match else "Unknown Web Service"
            if "http" in service_field and "ssl" not in service_field and "https" not in service_field:
                web_services[port] = {"protocol": "http", "service_details": service_details}
            elif "ssl/http" in service_field or "https" in service_field:
                web_services[port] = {"protocol": "https", "service_details": service_details}
    if web_services:
        print_success(f"Identified web services: {web_services}")
    else:
        print_warning("No specific HTTP/HTTPS services identified from Nmap deep scan. Web scans might be less targeted.")
    return web_services

def hakrawler_scan(protocol, host, port, target_name, web_scans_dir):
    """Runs Hakrawler."""
    print_info(f"Running Hakrawler on {protocol}://{host}:{port}")
    output_file = os.path.join(web_scans_dir, f"hakrawler_{protocol}_{port}_{target_name}.txt")
    url_to_crawl = f"{protocol}://{host}:{port}"
    try:
        hakrawler_command = ["hakrawler", "-insecure", "-d", "0", "-u"] 
        process = subprocess.Popen(['echo', url_to_crawl], stdout=subprocess.PIPE)
        hakrawler_process = subprocess.run(hakrawler_command, stdin=process.stdout, capture_output=True, text=True, check=False)
        process.wait()
        with open(output_file, "w") as f:
            f.write(f"Command: echo \"{url_to_crawl}\" | {' '.join(hakrawler_command)}\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            f.write("--- STDOUT ---\n")
            f.write(hakrawler_process.stdout)
            f.write("\n--- STDERR ---\n")
            f.write(hakrawler_process.stderr)
        if hakrawler_process.returncode != 0:
            print_warning(f"Hakrawler on {url_to_crawl} finished with exit code {hakrawler_process.returncode}")
        else:
            print_success(f"Hakrawler on {url_to_crawl} done. Output: {output_file}")
    except FileNotFoundError:
        print_error("Hakrawler not found. Please ensure it's installed and in PATH.")
    except Exception as e:
        print_error(f"Error running Hakrawler on {url_to_crawl}: {e}")

def nikto_scan(protocol, host, port, target_name, web_scans_dir):
    """Runs Nikto scan.

    Nikto uses long flag names (-host, -port, -output, -maxtime, -ask, -Format, -ssl);
    the short -h/-p/-o forms are not recognised and cause the scan to silently do nothing.
    """
    print_info(f"Running Nikto on {protocol}://{host}:{port}")
    output_file = os.path.join(web_scans_dir, f"nikto_{protocol}_{port}_{target_name}.txt")
    command = ["nikto", "-host", host, "-port", port, "-maxtime", NIKTO_MAXTIME,
               "-ask", "no", "-Format", "txt", "-output", output_file]
    if protocol == "https":
        command.append("-ssl")
    try:
        print_info(f"Running: {' '.join(command)}")
        process = subprocess.run(command, capture_output=True, text=True, check=False)
        with open(output_file, "a") as f:
            f.write(f"\nCommand: {' '.join(command)}\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            if process.stderr:
                f.write("--- STDERR ---\n")
                f.write(process.stderr)
        if "0 host(s) tested" in process.stdout or process.returncode != 0:
            print_warning(f"Nikto on {protocol}://{host}:{port} reported no hosts tested or an error. Check {output_file}.")
        else:
            print_success(f"Nikto on {protocol}://{host}:{port} done. Output: {output_file}")
    except FileNotFoundError:
        print_error("Nikto not found. Please ensure it's installed and in PATH.")
    except Exception as e:
        print_error(f"Error running Nikto: {e}")

def robots_txt_scan(protocol, host, port, target_name, web_scans_dir):
    """Downloads robots.txt and determines its status."""
    url = f"{protocol}://{host}:{port}/robots.txt"
    print_info(f"Fetching robots.txt from {url}")
    output_file = os.path.join(web_scans_dir, f"robots_{protocol}_{port}_{target_name}.txt")
    curl_log_file = output_file + ".curl_log"
    command = ["curl", "-sSikL", "-m", "10", url] 
    try:
        print_info(f"Running: {' '.join(command)}")
        process = subprocess.run(command, capture_output=True, text=True, check=False)
        with open(curl_log_file, "w") as f_log:
            f_log.write(f"Command: {' '.join(command)}\n")
            f_log.write(f"Timestamp: {datetime.now().isoformat()}\n")
            f_log.write(f"Return Code: {process.returncode}\n")
            f_log.write("--- STDOUT ---\n")
            f_log.write(process.stdout)
            f_log.write("\n--- STDERR ---\n")
            f_log.write(process.stderr)
        if process.returncode == 0:  
            is_404 = False
            if process.stdout:
                header_part = process.stdout.split('\r\n\r\n', 1)[0]
                if re.search(r"^HTTP/\d(\.\d)?\s+404", header_part, re.IGNORECASE | re.MULTILINE):
                    is_404 = True
            if is_404:
                message = f"robots.txt NOT found (HTTP 404 status received) at {url}."
                print_warning(message)
                with open(output_file, "w") as f:
                    f.write(f"# {message}\n")
                    f.write(f"# Full curl output (including 404 page headers/body) in {curl_log_file}\n")
            elif not process.stdout.strip():  
                message = f"robots.txt seems BLANK or EMPTY (curl success, non-404, but empty response) at {url}."
                print_warning(message)
                with open(output_file, "w") as f:
                    f.write(f"# {message}\n")
                    f.write(f"# Full curl output in {curl_log_file}\n")
            else:  
                print_success(f"robots.txt FOUND at {url}.")
                with open(output_file, "w") as f:
                    f.write(process.stdout)
        else:  
            message = f"robots.txt NOT found (curl command failed with exit code {process.returncode}) at {url}."
            print_error(message)
            if process.stderr.strip():
                print_error(f"Curl stderr: {process.stderr.strip()[:200]}...")
            with open(output_file, "w") as f:
                f.write(f"# {message}\n")
                f.write(f"# Exit code: {process.returncode}\n")
                if process.stderr.strip():
                    f.write(f"# Curl stderr: {process.stderr.strip()}\n")
                f.write(f"# Full curl execution details in {curl_log_file}\n")
    except FileNotFoundError: 
        message = f"curl command not found. Please ensure it's installed and in PATH. Cannot fetch robots.txt for {url}"
        print_error(message)
        with open(output_file, "w") as f:
            f.write(f"# {message}\n")
    except Exception as e: 
        message = f"An unexpected error occurred while trying to fetch robots.txt from {url}: {e}"
        print_error(message)
        with open(output_file, "w") as f:
            f.write(f"# {message}\n")
            f.write(f"# Details logged in {curl_log_file} if curl execution started.\n")

def whatweb_scan(protocol, host, port, target_name, web_scans_dir):
    """Runs WhatWeb scan."""
    url = f"{protocol}://{host}:{port}"
    print_info(f"Running WhatWeb on {url}")
    output_file = os.path.join(web_scans_dir, f"whatweb_{protocol}_{port}_{target_name}.txt")
    command = ["whatweb", "-a", WHATWEB_AGGRESSION, "-v", "--color=never", "--no-error", url]
    run_command(command, output_file)
    return output_file 

def wpprobe_scan(protocol, host, port, target_name, web_scans_dir):
    """Runs WPProbe WordPress plugin/theme/vulnerability scan.

    Logs stdout/stderr to a separate .log file so run_command does not overwrite the -o JSON output.
    """
    url = f"{protocol}://{host}:{port}"
    print_info(f"Running WPProbe on {url}")
    output_file = os.path.join(web_scans_dir, f"wpprobe_{protocol}_{port}_{target_name}.json")
    log_file = output_file + ".log"
    command = ["wpprobe", "scan", "-u", url, "--mode", WPPROBE_MODE, "-o", output_file]
    run_command(command, log_file)
    return output_file

def wpscan_scan(protocol, host, port, target_name, web_scans_dir, api_token):
    """Runs WPScan (logs stdout/stderr separately so -o report is never overwritten)."""
    url = f"{protocol}://{host}:{port}"
    print_info(f"Running WPScan on {url}")
    output_file = os.path.join(web_scans_dir, f"wpscan_{protocol}_{port}_{target_name}.txt")
    log_file = output_file + ".log"
    command = [
        "wpscan", "--url", url,
        "--enumerate", "vp,vt,u1-100", 
        "--random-user-agent",
        "--disable-tls-checks", 
        "--force", 
        "-f", "cli-no-color", 
        "-o", output_file
    ]
    if api_token:
        command.extend(["--api-token", api_token])
    else:
        print_warning("No WPScan API token provided. Vulnerability data will be limited. Get one from wpscan.com.")
    run_command(command, log_file)

def check_wordpress_and_run_wpscan(whatweb_output_file, protocol, host, port, target_name, web_scans_dir, wpscan_api_token):
    """Checks WhatWeb output for WordPress and runs WPScan + WPProbe only if WordPress is detected."""
    if not os.path.exists(whatweb_output_file):
        print_warning(f"WhatWeb output file not found: {whatweb_output_file}. Skipping WP checks for {protocol}://{host}:{port}")
        return
    try:
        with open(whatweb_output_file, "r") as f:
            whatweb_content = f.read()
        if re.search(r"WordPress", whatweb_content, re.IGNORECASE):
            print_success(f"WordPress detected by WhatWeb on {protocol}://{host}:{port}. Running WPScan & WPProbe.")
            wpscan_scan(protocol, host, port, target_name, web_scans_dir, wpscan_api_token)
            wpprobe_scan(protocol, host, port, target_name, web_scans_dir)
        else:
            print_info(f"WordPress not detected by WhatWeb on {protocol}://{host}:{port}. Skipping WPScan/WPProbe.")
    except Exception as e:
        print_error(f"Error reading or parsing WhatWeb output {whatweb_output_file} for WordPress check: {e}")

def tmux_available():
    """Returns True if the tmux binary is on PATH."""
    try:
        subprocess.run(["tmux", "-V"], capture_output=True, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False

def tmux_cmd(*args):
    """Builds a tmux argv, pinning it to the socket of the session we're running in.

    When the script runs INSIDE a tmux session, $TMUX is set to "<socket>,<pane>,<win>".
    If we omit -S, tmux talks to the default socket and silently creates a SECOND
    server the user can't see or attach to. Pinning -S to $TMUX's socket keeps every
    command on the user's server. Outside tmux, $TMUX is unset and -S is omitted.
    """
    tmux_env = os.environ.get("TMUX")
    if tmux_env:
        socket = tmux_env.split(",", 1)[0]
        return ["tmux", "-S", socket, *args]
    return ["tmux", *args]

def run_feroxbuster_tasks_in_tmux(tasks, target_name):
    """Launches queued Feroxbuster commands automatically in a tmux session.

    Creates a dedicated session (one window per task) so all scans run in parallel
    and can be watched by attaching. Returns the session name, or None if tmux is
    unavailable (caller falls back to the manual print-and-prompt path).
    """
    if not tmux_available():
        print_warning("tmux not found. Falling back to manual Feroxbuster launch.")
        return None

    # tmux session names must be unique per target; sanitize the name.
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", target_name)[:40]
    session = f"ferox_{safe_name}"

    print_header(f"Launching {len(tasks)} Feroxbuster task(s) in tmux session '{session}'")
    # Start a fresh session with the first window; kill any stale session of the same name.
    subprocess.run(tmux_cmd("kill-session", "-t", session), capture_output=True)
    subprocess.run(tmux_cmd("new-session", "-d", "-s", session, "-n", "f0"), check=True)

    for index, task in enumerate(tasks):
        cmd = task['command_str']
        window = f"{session}:f{index}"
        # Create additional windows (the first already exists); then send the command.
        # new-window's -t must target the SESSION (trailing colon), not the not-yet-existing window.
        if index > 0:
            subprocess.run(tmux_cmd("new-window", "-t", f"{session}:", "-n", f"f{index}"), check=True)
        subprocess.run(tmux_cmd("send-keys", "-t", window, cmd, "Enter"), check=True)

    print_success("All Feroxbuster tasks launched. Attach with: sudo tmux attach -t " + session)
    # Useful tmux shortcuts once attached (prefix is Ctrl-b):
    print_info("  Ctrl-b w : window list (pick a feroxbuster task)\n"
               "  Ctrl-b n : next window\n"
               "  Ctrl-b p : previous window\n"
               "  Ctrl-b d : detach (leave the session running)")
    return session

def _pane_is_idle(pane_pid):
    """Returns True if the pane's shell has no foreground child process (idle).

    Uses `pgrep -P <pane_pid>`: while a command runs in the pane, it is a child of
    the pane's shell; when it exits, the child list empties and the pane is idle.
    """
    try:
        children = subprocess.run(
            ["pgrep", "-P", str(pane_pid)], capture_output=True, text=True, check=False
        )
        return children.stdout.strip() == ""
    except (FileNotFoundError, Exception):
        return False

def wait_for_tmux_session(session, poll_interval=5, timeout=3600):
    """Waits until every window in the tmux session is idle.

    Returns True when all windows are idle, False on timeout.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        windows = subprocess.run(
            tmux_cmd("list-windows", "-t", session, "-F", "#{window_index}"),
            capture_output=True, text=True, check=False
        )
        all_idle = True
        for line in windows.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            window_index = line.split()[0]
            pane_pid = subprocess.run(
                tmux_cmd("list-panes", "-t", f"{session}:{window_index}", "-F", "#{pane_pid}"),
                capture_output=True, text=True, check=False
            )
            pane_pid = pane_pid.stdout.strip()
            if not pane_pid:
                continue
            if not _pane_is_idle(int(pane_pid)):
                all_idle = False
                break
        if all_idle:
            return True
        time.sleep(poll_interval)
    return False

def process_feroxbuster_output_and_verb_enum(protocol, host, port, target_name, scans_dir, ferox_output_filepath):
    """Reads Feroxbuster output, performs verb enumeration, and saves summaries."""
    print_header(f"Processing Feroxbuster Output & Verb Enumeration for {protocol}://{host}:{port}")
    web_scans_dir = os.path.join(scans_dir, protocol) 
    create_dir(web_scans_dir) 

    if not os.path.exists(ferox_output_filepath) or os.path.getsize(ferox_output_filepath) == 0:
        print_error(f"Feroxbuster output file not found or empty: {ferox_output_filepath}")
        print_warning("Skipping verb enumeration and summary for this target.")
        return

    verb_enum_output_file = os.path.join(web_scans_dir, f"verbs_{protocol}_{port}_{target_name}.txt")
    ferox_url_status_summary_file = os.path.join(web_scans_dir, f"ferox_url_status_summary_{protocol}_{port}_{target_name}.txt")
    
    unique_urls_for_verb_enum = set()
    ferox_findings_for_summary = [] 

    try:
        with open(ferox_output_filepath, "r") as f_ferox:
            for line in f_ferox:
                line = line.strip()
                if not line or line.startswith("#") or \
                   line.startswith("---") or \
                   "Configuration {" in line or \
                   line.strip() == "}" or \
                   line.startswith("MSG") or \
                   "finished scanning" in line.lower() or \
                   "Starting feroxbuster" in line or \
                   "Using wordlist" in line or \
                   "Target URL" in line or \
                   "Threads" in line or \
                   "Status Codes" in line or \
                   "Timeout" in line or \
                   "User-Agent" in line or \
                   "Extensions" in line or \
                   "Could not connect" in line or \
                   "Errored" in line.lower() or \
                   "Press ENTER to continue..." in line:
                    continue
                
                match = re.match(r"^\s*(\d{3})\s+([A-Z]+)\s+.*? (https?://\S+)", line)
                if match:
                    status_code = match.group(1)
                    url_candidate = match.group(3)
                    target_base_url_for_check = f"{protocol}://{host}"
                    if not ((protocol == "http" and port == "80") or (protocol == "https" and port == "443")):
                        target_base_url_for_check += f":{port}"
                    if url_candidate.startswith(target_base_url_for_check):
                        ferox_findings_for_summary.append((url_candidate, status_code))
                        unique_urls_for_verb_enum.add(url_candidate)
    except Exception as e:
        print_error(f"Error reading Feroxbuster output file {ferox_output_filepath}: {e}")
        return 

    if not unique_urls_for_verb_enum and not ferox_findings_for_summary:
        print_warning(f"No suitable URLs/findings parsed from Feroxbuster output ({ferox_output_filepath}) for verb enumeration or summary.")
        return

    if unique_urls_for_verb_enum:
        print_info(f"Found {len(unique_urls_for_verb_enum)} unique URLs for verb enumeration from {ferox_output_filepath}.")
        with open(verb_enum_output_file, "w") as f_verb:
            f_verb.write(f"# HTTP Verb Enumeration for {protocol}://{host}:{port}\n")
            f_verb.write(f"# Based on Feroxbuster output: {ferox_output_filepath}\n")
            f_verb.write(f"# Timestamp: {datetime.now().isoformat()}\n\n")
            for url_to_check in sorted(list(unique_urls_for_verb_enum)):
                print_info(f"Verb check: {url_to_check}")
                f_verb.write(f"URL: {url_to_check}\n")
                try:
                    curl_cmd = ["curl", "-sSik", "-X", "OPTIONS", url_to_check, "--connect-timeout", "5"]
                    process = subprocess.run(curl_cmd, capture_output=True, text=True, check=False)
                    f_verb.write("--- Response Headers ---\n")
                    f_verb.write(process.stdout) 
                    f_verb.write("\n")
                    allow_header = None
                    for header_line in process.stdout.splitlines():
                        if header_line.lower().startswith("allow:"):
                            allow_header = header_line.split(":", 1)[1].strip()
                            break
                    if allow_header:
                        f_verb.write(f"Allowed Methods: {allow_header}\n")
                        print_success(f"  Allowed Methods for {url_to_check}: {allow_header}")
                    else:
                        f_verb.write("Allowed Methods: Not found or N/A\n")
                        print_warning(f"  Allowed Methods for {url_to_check}: Not found")
                    f_verb.write("------------------------\n\n")
                except Exception as e:
                    error_msg = f"Error during verb check for {url_to_check}: {e}\n"
                    print_error(error_msg)
                    f_verb.write(error_msg)
                    f_verb.write("------------------------\n\n")
        print_success(f"Verb enumeration complete. Results: {verb_enum_output_file}")
    else:
        print_warning(f"No unique URLs found for verb enumeration from {ferox_output_filepath}.")

    if ferox_findings_for_summary:
        print_info(f"Creating Feroxbuster URL-Status summary file for {len(ferox_findings_for_summary)} findings from {ferox_output_filepath}.")
        with open(ferox_url_status_summary_file, "w") as f_summary:
            f_summary.write(f"# Feroxbuster URL and Status Code Summary for {protocol}://{host}:{port}\n")
            f_summary.write(f"# Source Feroxbuster output: {ferox_output_filepath}\n")
            f_summary.write(f"# Timestamp: {datetime.now().isoformat()}\n\n")
            f_summary.write("URL Response_Code\n")
            f_summary.write("-------------------\n")
            for url_val, status_code in ferox_findings_for_summary: 
                f_summary.write(f"{url_val} {status_code}\n")
        print_success(f"Feroxbuster URL-Status summary created: {ferox_url_status_summary_file}")
    else:
        print_warning(f"No findings from Feroxbuster in {ferox_output_filepath} to create a summary file.")

def enum4linux_scan(target_ip, target_name, scans_dir):
    """Runs enum4linux-ng (preferred on modern AD/SMB) or falls back to classic enum4linux."""
    smb_dir = os.path.join(scans_dir, "smb")
    create_dir(smb_dir)
    if shutil.which("enum4linux-ng"):
        print_header(f"Starting enum4linux-ng on {target_ip}")
        out_prefix = os.path.join(smb_dir, f"enum4linux_ng_{target_name}")
        command = ["enum4linux-ng", "-A", target_ip, "-oA", out_prefix]
        run_command(command, out_prefix + ".log")
    else:
        print_header(f"Starting Enum4linux on {target_ip}")
        output_file = os.path.join(smb_dir, f"enum4linux_{target_name}.txt")
        command = ["enum4linux", "-a", "-M", "-l", "-d", target_ip]
        run_command(command, output_file)

def smbmap_scan(target_ip, target_name, scans_dir, port):
    """Runs read-only OSCP-safe SMBMap share & file-listing checks (no -x remote exec)."""
    print_header(f"Starting SMBMap read-only scans on {target_ip}:{port}")
    smb_dir = os.path.join(scans_dir, "smb")
    create_dir(smb_dir)

    commands_to_run = [
        {
            "cmd_args": ["smbmap", "-H", target_ip, "-P", str(port)],
            "outfile_suffix": f"share-permissions_guest_port{port}"
        },
        {
            "cmd_args": ["smbmap", "-u", "null", "-p", "", "-H", target_ip, "-P", str(port)],
            "outfile_suffix": f"share-permissions_null_session_port{port}"
        },
        {
            "cmd_args": ["smbmap", "-H", target_ip, "-P", str(port), "-r"],
            "outfile_suffix": f"list-contents_guest_port{port}"
        },
        {
            "cmd_args": ["smbmap", "-u", "null", "-p", "", "-H", target_ip, "-P", str(port), "-r"],
            "outfile_suffix": f"list-contents_null_session_port{port}"
        },
    ]

    for item in commands_to_run:
        output_file = os.path.join(smb_dir, f"smbmap_{item['outfile_suffix']}_{target_name}.txt")
        run_command(item["cmd_args"], output_file)
    print_success(f"SMBMap read-only scans on {target_ip}:{port} completed.")


def detect_vhosts(web_services, target_ip, hostname, nmap_deep_scan_output):
    """Detect virtual hostnames from HTTP Location redirects and TLS cert CN/SANs (OSCP goldmine)."""
    found = []
    seen = set()
    ip_re = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

    def _add(cand):
        c = (cand or "").strip().strip(".").lower()
        if c.startswith("*."):
            c = c[2:]
        if not c or "." not in c or ip_re.match(c) or c in (target_ip.lower(), hostname.lower(), "localhost"):
            return
        if re.match(r"^[a-z0-9.-]+$", c) and c not in seen:
            seen.add(c)
            found.append(c)

    # 1. Extract CN / Subject Alternative Name DNS entries from Nmap ssl-cert output
    if nmap_deep_scan_output:
        for m in re.finditer(r"commonName=([A-Za-z0-9.*-]+)", nmap_deep_scan_output):
            _add(m.group(1))
        for m in re.finditer(r"DNS:([A-Za-z0-9.*-]+)", nmap_deep_scan_output):
            _add(m.group(1))

    # 2. Probe HTTP/HTTPS headers for Location: redirect hostnames
    if shutil.which("curl"):
        for port, info in (web_services or {}).items():
            proto = info["protocol"]
            url = f"{proto}://{hostname}:{port}"
            try:
                proc = subprocess.run(
                    ["curl", "-sSik", "-I", "-m", "6", url],
                    capture_output=True, text=True, check=False,
                )
                for line in proc.stdout.splitlines():
                    if line.lower().startswith("location:"):
                        loc = line.split(":", 1)[1].strip()
                        parsed = urlparse(loc)
                        if parsed.hostname:
                            _add(parsed.hostname)
            except Exception:
                continue

    if found:
        print_warning(
            f"Virtual host / domain name(s) detected: {', '.join(found)}\n"
            f"    Add to /etc/hosts:  echo '{target_ip} {' '.join(found)}' | sudo tee -a /etc/hosts\n"
            f"    And consider re-running web enum with:  -H {found[0]}"
        )
    return found


def ad_enum_scan(target_ip, target_name, open_tcp_ports, scans_dir, detected_domains=None):
    """OSCP-safe read-only Active Directory / LDAP / DNS zone-transfer enumeration."""
    ad_dir = os.path.join(scans_dir, "ad")
    create_dir(ad_dir)
    port_set = {str(p) for p in open_tcp_ports}
    ad_summary = {"domain": "", "signing": ""}

    # 1. NetExec / CrackMapExec read-only SMB banner (OS build, domain name, SMB signing)
    nxc_bin = shutil.which("nxc") or shutil.which("netexec") or shutil.which("crackmapexec")
    if nxc_bin and ("445" in port_set or "139" in port_set):
        print_header(f"Starting Read-Only SMB Banner Check ({os.path.basename(nxc_bin)}) on {target_ip}")
        stdout, _ = run_command([nxc_bin, "smb", target_ip], os.path.join(ad_dir, f"nxc_smb_{target_name}.txt"))
        if stdout:
            m_dom = re.search(r"\(domain:([^)]+)\)", stdout)
            m_sig = re.search(r"\(signing:([^)]+)\)", stdout)
            if m_dom:
                ad_summary["domain"] = m_dom.group(1).strip()
            if m_sig:
                ad_summary["signing"] = m_sig.group(1).strip()

    # 2. Anonymous LDAP rootDSE + base namingContext query
    if any(p in port_set for p in ("389", "636", "3268")) and shutil.which("ldapsearch"):
        print_header(f"Starting Anonymous LDAP Enumeration on {target_ip}")
        ldap_url = f"ldap://{target_ip}" if "389" in port_set else f"ldaps://{target_ip}"
        root_out = os.path.join(ad_dir, f"ldap_rootdse_{target_name}.txt")
        stdout, _ = run_command(
            ["ldapsearch", "-x", "-H", ldap_url, "-s", "base", "namingcontexts"],
            root_out,
        )
        if stdout:
            m_dc = re.search(r"defaultNamingContext:\s*(.+)", stdout, re.I) or re.search(r"namingContexts:\s*(DC=.+)", stdout, re.I)
            if m_dc:
                base_dn = m_dc.group(1).strip()
                dom_from_dn = ".".join(re.findall(r"DC=([^,\s]+)", base_dn, re.I))
                if dom_from_dn and not ad_summary["domain"]:
                    ad_summary["domain"] = dom_from_dn
                run_command(
                    ["ldapsearch", "-x", "-H", ldap_url, "-b", base_dn],
                    os.path.join(ad_dir, f"ldap_base_{target_name}.txt"),
                )

    # 3. Read-only DNS AXFR zone transfer attempt if DNS (53) is open and a domain is known
    cand_domains = list(dict.fromkeys([d for d in ([ad_summary["domain"]] + list(detected_domains or [])) if d]))
    if "53" in port_set and cand_domains and shutil.which("dig"):
        print_header(f"Attempting Read-Only DNS Zone Transfer (AXFR) on {target_ip}")
        for dom in cand_domains[:3]:
            safe_dom = re.sub(r"[^A-Za-z0-9_.-]", "_", dom)
            run_command(["dig", "axfr", f"@{target_ip}", dom], os.path.join(ad_dir, f"dig_axfr_{safe_dom}_{target_name}.txt"))

    return ad_summary


def snmp_enum_scan(target_ip, target_name, scans_dir):
    """OSCP-safe read-only SNMP walk on port 161/udp (community 'public')."""
    if not shutil.which("snmpwalk"):
        print_warning("snmpwalk not found on PATH; skipping SNMP enumeration.")
        return
    print_header(f"Starting SNMPv2c Walk (public) on {target_ip}")
    snmp_dir = os.path.join(scans_dir, "snmp")
    create_dir(snmp_dir)
    out_file = os.path.join(snmp_dir, f"snmpwalk_public_{target_name}.txt")
    run_command(["snmpwalk", "-v2c", "-c", "public", target_ip], out_file)


def nfs_enum_scan(target_ip, target_name, scans_dir):
    """OSCP-safe read-only NFS export listing via showmount -e."""
    if not shutil.which("showmount"):
        print_warning("showmount not found on PATH; skipping NFS export check.")
        return
    print_header(f"Starting NFS Export Check (showmount -e) on {target_ip}")
    nfs_dir = os.path.join(scans_dir, "nfs")
    create_dir(nfs_dir)
    run_command(["showmount", "-e", target_ip], os.path.join(nfs_dir, f"showmount_{target_name}.txt"))


def write_markdown_summary(
    base_dir, target_ip, target_name, hostname, os_type,
    open_tcp_ports, open_udp_ports, nmap_deep_scan_output,
    web_services, detected_vhosts, ad_summary, ferox_tasks,
):
    """Generate an Obsidian/CherryTree-ready Markdown triage sheet (`summary_<target>.md`)."""
    summary_path = os.path.join(base_dir, f"summary_{target_name}.md")
    port_lines = []
    if nmap_deep_scan_output:
        for line in nmap_deep_scan_output.splitlines():
            if re.match(r"^\d+/(tcp|udp)\s+open", line):
                port_lines.append(line.strip())

    # Collect notable Feroxbuster URLs (200/301/302/401/403)
    ferox_highlights = []
    for task in ferox_tasks or []:
        sum_file = os.path.join(
            task["scans_dir"], task["protocol"],
            f"ferox_url_status_summary_{task['protocol']}_{task['port']}_{task['target_name']}.txt",
        )
        if os.path.isfile(sum_file):
            try:
                with open(sum_file, "r", encoding="utf-8", errors="ignore") as sf:
                    for line in sf:
                        m = re.match(r"^(https?://\S+)\s+(\d{3})$", line.strip())
                        if m and m.group(2) in ("200", "204", "301", "302", "307", "401", "403"):
                            ferox_highlights.append((m.group(2), m.group(1)))
            except Exception:
                pass

    lines = [
        f"# OSCP Enumeration Summary — {target_name} ({target_ip})",
        "",
        f"- **Timestamp:** `{datetime.now().isoformat(timespec='seconds')}`",
        f"- **Target IP:** `{target_ip}` | **Hostname:** `{hostname}` | **Inferred OS:** `{os_type}`",
        f"- **Open TCP Ports:** `{', '.join(open_tcp_ports) if open_tcp_ports else 'none'}`",
        f"- **Confirmed Open UDP Ports:** `{', '.join(open_udp_ports) if open_udp_ports else 'none'}`",
    ]
    if ad_summary and (ad_summary.get("domain") or ad_summary.get("signing")):
        lines.append(f"- **AD / SMB:** Domain=`{ad_summary.get('domain') or 'unknown'}` | Signing=`{ad_summary.get('signing') or 'unknown'}`")
    if detected_vhosts:
        lines.extend([
            "",
            "## Detected Virtual Hosts / Domains",
            "```bash",
            f"echo '{target_ip} {' '.join(detected_vhosts)}' | sudo tee -a /etc/hosts",
            "```",
        ])

    lines.extend(["", "## Open Services (Nmap Deep Scan)", "```text"])
    lines.extend(port_lines if port_lines else ["(No service lines captured)"])
    lines.append("```")

    if ferox_highlights:
        lines.extend(["", "## Feroxbuster Highlights (200 / 301 / 302 / 401 / 403)"])
        for code, url in ferox_highlights[:40]:
            lines.append(f"- `[{code}]` {url}")

    # Copy-paste OSCP next-step commands tailored to discovered services
    next_cmds = []
    port_set = {str(p) for p in open_tcp_ports}
    if web_services:
        first_port, first_info = next(iter(web_services.items()))
        vhost_host = detected_vhosts[0] if detected_vhosts else hostname
        next_cmds.append(f"# VHost fuzzing\nffuf -u {first_info['protocol']}://{target_ip}:{first_port} -H 'Host: FUZZ.{vhost_host}' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <BASELINE_SIZE>")
    if "445" in port_set or "139" in port_set:
        next_cmds.append(f"# Interactive SMB share check\nsmbclient -L //{target_ip} -N")
    if "5985" in port_set or "5986" in port_set:
        next_cmds.append(f"# WinRM shell (once credentials obtained)\nevil-winrm -i {target_ip} -u <USER> -p <PASS>")
    if "161" in {str(p) for p in (open_udp_ports or [])}:
        next_cmds.append(f"# Deeper SNMP MIB walk\nsnmpwalk -v2c -c public {target_ip} NET-SNMP-EXTEND-MIB::nsExtendOutputFull")
    if "2049" in port_set:
        next_cmds.append(f"# Mount exported NFS share (read-only)\nsudo mount -t nfs -o nolock,ro {target_ip}:<EXPORT> /mnt/nfs")
    next_cmds.append("# Local exploit search against discovered service versions\nsearchsploit <product> <version>")

    lines.extend(["", "## Suggested OSCP Follow-Up Commands", "```bash", "\n\n".join(next_cmds), "```", ""])
    with open(summary_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print_success(f"Markdown triage summary saved: {summary_path}")
    return summary_path


def clone_ftp_scan(target_ip, target_name, scans_dir):
    """Clones anonymous FTP using wget."""
    print_header(f"Attempting to clone anonymous FTP from {target_ip}")
    ftp_dir = os.path.join(scans_dir, "ftp", f"ftp_clone_{target_name}")
    create_dir(ftp_dir) 
    output_log_file = os.path.join(scans_dir, "ftp", f"wget_ftp_log_{target_name}.txt")
    command = ["wget", "-m", f"ftp://anonymous@{target_ip}", "-P", ftp_dir, "--passive-ftp", "-nv"] 
    print_info(f"Running: {' '.join(command)}")
    print_info(f"FTP files will be downloaded to: {ftp_dir}")
    print_info(f"Wget logs will be saved to: {output_log_file}")
    try:
        process = subprocess.run(command, capture_output=True, text=True, check=False) 
        with open(output_log_file, "w") as f:
            f.write(f"Command: {' '.join(command)}\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            f.write("--- WGET LOG (STDOUT) ---\n")
            f.write(process.stdout)
            f.write("\n--- WGET LOG (STDERR) ---\n")
            f.write(process.stderr) 
        if process.returncode != 0 and "ERROR 550" not in process.stderr and "Login failed" not in process.stderr : 
            print_warning(f"wget command finished with exit code {process.returncode}. Check logs: {output_log_file}")
            print_warning(f"Stderr snippet: {process.stderr[:200]}...")
        else:
            if any(os.scandir(ftp_dir)):
                 print_success(f"FTP clone attempt done. Files in {ftp_dir}. Log: {output_log_file}")
            else:
                 print_warning(f"FTP clone attempt done, but {ftp_dir} appears empty or login failed. Log: {output_log_file}")
    except FileNotFoundError:
        print_error("wget not found. Please ensure it's installed and in PATH.")
    except Exception as e:
        print_error(f"Error running wget for FTP clone: {e}")

# --- Main Function ---
def main():
    parser = argparse.ArgumentParser(description="OSCP-Safe Python Enumeration Script (PortCartographer).")
    parser.add_argument("target_ip", help="IP address of the target.")
    parser.add_argument("target_name", help="Target name, a directory will be created using this.")
    parser.add_argument("-H", "--hostname", help="Specify hostname (FQDN). If not provided, target_ip is used as hostname.", default=None)
    parser.add_argument("-O", "--os", choices=["Auto", "Linux", "Windows", "Unknown"], default="Auto", help="Specify OS type for Feroxbuster wordlists (Auto infers Linux/Windows from Nmap -A).")
    parser.add_argument("--nmap-ports", default=None, help=f"Port argument for initial RustScan quick scan (e.g., '-p80,443', '-r1-1000', '--top'). Default: '{NMAP_QUICK_SCAN_PORTS_ARG}'. Providing this flag skips the interactive prompt.")
    parser.add_argument("-y", "--non-interactive", action="store_true", help="Skip interactive prompts (ideal for launching multiple targets in parallel).")
    parser.add_argument("--wpscan-api-token", default=WPSCAN_API_TOKEN, help="WPScan API token from wpscan.com for vulnerability data.")
    parser.add_argument("--seclists-root", default=SECLISTS_ROOT, help=f"Base directory of the SecLists repo (wordlist filenames are relative to this). Default: '{SECLISTS_ROOT}'")

    args = parser.parse_args()

    target_ip = args.target_ip
    target_name = args.target_name
    args.seclists_root = os.path.abspath(args.seclists_root)
    hostname = args.hostname if args.hostname else target_ip
    os_type = args.os
    wpscan_api_token = args.wpscan_api_token

    print_header(f"Starting Enumeration for Target: {target_ip} (Name: {target_name}, Hostname: {hostname})")

    base_dir = target_name
    scans_dir = os.path.join(base_dir, "Scans")
    if os.path.exists(base_dir):
        print_warning(f"Directory '{base_dir}' already exists. Results may be overwritten or appended.")
    create_dir(base_dir)
    create_dir(scans_dir)

    with open(os.path.join(base_dir, f"notes_{target_name}.txt"), "a") as f:
        f.write(f"Enumeration started: {datetime.now().isoformat()}\n")
        f.write(f"Target IP: {target_ip}\n")
        f.write(f"Target Name: {target_name}\n")
        f.write(f"Hostname: {hostname}\n")
        f.write(f"Requested OS for Feroxbuster: {os_type}\n\n")

    # Determine ports for the initial RustScan quick scan (skip prompt if --nmap-ports or -y was given)
    if args.nmap_ports is not None:
        final_nmap_ports_to_use = args.nmap_ports
    elif args.non_interactive:
        final_nmap_ports_to_use = NMAP_QUICK_SCAN_PORTS_ARG
    else:
        prompt_message = (
            f"Enter port argument for initial RustScan quick scan (e.g., '-p80,443', '-r1-1000', '--top' for top 1000 ports).\n"
            f"Default: [{NMAP_QUICK_SCAN_PORTS_ARG}]: "
        )
        user_input_nmap_ports = input(prompt_message).strip()
        final_nmap_ports_to_use = user_input_nmap_ports if user_input_nmap_ports else NMAP_QUICK_SCAN_PORTS_ARG

    open_tcp_ports = rustscan_quick_scan(target_ip, target_name, scans_dir, final_nmap_ports_to_use)

    if not open_tcp_ports:
        print_error("No open TCP ports found by RustScan quick scan. Running fast UDP sweep anyway.")
        open_udp_ports = nmap_udp_scan(target_ip, target_name, scans_dir)
        if "161" in open_udp_ports:
            snmp_enum_scan(target_ip, target_name, scans_dir)
        write_markdown_summary(
            base_dir, target_ip, target_name, hostname, os_type,
            [], open_udp_ports, "", {}, [], {}, [],
        )
        print_header("Enumeration finished due to no open TCP ports.")
        return

    open_ports_str = ",".join(open_tcp_ports)
    nmap_deep_scan_output = nmap_deep_scan(target_ip, target_name, open_ports_str, scans_dir)

    if os_type == "Auto":
        os_type = infer_os_from_nmap(nmap_deep_scan_output, open_tcp_ports)
        print_info(f"Auto-inferred target OS for wordlists: {os_type}")

    web_services_on_ports = identify_web_services(nmap_deep_scan_output)
    detected_vhosts = detect_vhosts(web_services_on_ports, target_ip, hostname, nmap_deep_scan_output)

    # Prepare & launch Feroxbuster in tmux IMMEDIATELY so it runs in parallel with NSE, Nikto, SMB/AD, and UDP!
    feroxbuster_tasks_to_prompt = []
    feroxbuster_session = None
    if web_services_on_ports:
        wordlist, extensions = feroxbuster_wordlist(args.seclists_root, os_type)
        for port, service_info in web_services_on_ports.items():
            protocol = service_info["protocol"]
            web_protocol_scans_dir = os.path.join(scans_dir, protocol)
            create_dir(web_protocol_scans_dir)
            if not os.path.exists(wordlist):
                print_error(f"Feroxbuster wordlist not found: {wordlist}. Skipping Feroxbuster for {protocol}://{hostname}:{port}.")
            else:
                ferox_output_filename = f"feroxbuster_dir_{protocol}_{port}_{target_name}.txt"
                ferox_output_filepath = os.path.join(web_protocol_scans_dir, ferox_output_filename)
                ferox_command_str = (
                    f"feroxbuster -u {protocol}://{hostname}:{port} -w {wordlist} -x {extensions} "
                    f"-t {FEROXBUSTER_THREADS} -k --dont-scan '/(js|css|images|img|icons)' "
                    f"--filter-status 404 --extract-links --scan-dir-listings -o {ferox_output_filepath}"
                )
                feroxbuster_tasks_to_prompt.append({
                    'command_str': ferox_command_str,
                    'output_filepath': ferox_output_filepath,
                    'protocol': protocol,
                    'host': hostname,
                    'port': port,
                    'target_name': target_name,
                    'scans_dir': scans_dir,
                })

    if feroxbuster_tasks_to_prompt:
        feroxbuster_session = run_feroxbuster_tasks_in_tmux(feroxbuster_tasks_to_prompt, target_name)

    # Run targeted OSCP-safe NSE scripts (runs while Feroxbuster is already in flight!)
    nmap_scripts_scan(
        target_ip, target_name, open_ports_str, scans_dir,
        nmap_deep_scan_output=nmap_deep_scan_output, open_ports=open_tcp_ports,
    )

    if web_services_on_ports:
        print_header("Starting Web Application Scans (running in parallel with tmux Feroxbuster)")
        for port, service_info in web_services_on_ports.items():
            protocol = service_info["protocol"]
            print_info(f"Targeting web service on port {port} ({protocol}) - {service_info['service_details']}")

            web_protocol_scans_dir = os.path.join(scans_dir, protocol)
            create_dir(web_protocol_scans_dir)

            hakrawler_scan(protocol, hostname, port, target_name, web_protocol_scans_dir)
            nikto_scan(protocol, hostname, port, target_name, web_protocol_scans_dir)
            robots_txt_scan(protocol, hostname, port, target_name, web_protocol_scans_dir)

            whatweb_output_file_path = whatweb_scan(protocol, hostname, port, target_name, web_protocol_scans_dir)
            if whatweb_output_file_path:
                check_wordpress_and_run_wpscan(whatweb_output_file_path, protocol, hostname, port, target_name, web_protocol_scans_dir, wpscan_api_token)
    else:
        print_warning("No specific web services identified by Nmap. Skipping web application scans.")

    # SMB / AD / LDAP / DNS enumeration
    smb_ports_to_scan = {'139', '445'}
    actual_smb_ports_found = [p for p in open_tcp_ports if p in smb_ports_to_scan]

    if actual_smb_ports_found:
        print_info(f"SMB port(s) found: {', '.join(actual_smb_ports_found)}. Running enum4linux-ng/enum4linux and read-only SMBMap.")
        enum4linux_scan(target_ip, target_name, scans_dir)
        for smb_port in actual_smb_ports_found:
            smbmap_scan(target_ip, target_name, scans_dir, smb_port)
    else:
        print_info("No common SMB ports (139, 445) found. Skipping SMB enumeration.")

    ad_trigger_ports = {'53', '88', '139', '389', '445', '636', '3268'}
    ad_summary = {}
    if any(p in ad_trigger_ports for p in open_tcp_ports):
        ad_summary = ad_enum_scan(target_ip, target_name, open_tcp_ports, scans_dir, detected_domains=detected_vhosts)

    if '2049' in open_tcp_ports or '111' in open_tcp_ports:
        nfs_enum_scan(target_ip, target_name, scans_dir)

    if '21' in open_tcp_ports:
        print_info("FTP port (21) found. Attempting anonymous FTP clone.")
        clone_ftp_scan(target_ip, target_name, scans_dir)
    else:
        print_info("FTP port (21) not found. Skipping FTP clone.")

    # Fast 2-stage UDP scan (runs while Feroxbuster finishes in tmux)
    open_udp_ports = nmap_udp_scan(target_ip, target_name, scans_dir)
    if "161" in open_udp_ports:
        snmp_enum_scan(target_ip, target_name, scans_dir)

    # Wait for Feroxbuster completion (or manual fallback if tmux unavailable) and process outputs
    if feroxbuster_tasks_to_prompt:
        if feroxbuster_session is None:
            print_warning("\n--- FEROXBUSTER ACTION REQUIRED (manual) ---")
            print_info("tmux not available. Run the following Feroxbuster command(s) in SEPARATE terminal(s) or use feroxBuilder.py later:")
            for task in feroxbuster_tasks_to_prompt:
                print(f"\n{TermColors.BOLD}{task['command_str']}{TermColors.ENDC}")
                print_info(f"Output file: {TermColors.UNDERLINE}{task['output_filepath']}{TermColors.ENDC}")
            if not args.non_interactive:
                input(f"\n{TermColors.WARNING}Press Enter here AFTER all Feroxbuster commands have finished and their output files are saved.{TermColors.ENDC}")
        else:
            print_info("Waiting for Feroxbuster tmux tasks to finish...")
            if wait_for_tmux_session(feroxbuster_session):
                print_success("All Feroxbuster tasks finished.")
            else:
                print_warning("Timed out waiting for Feroxbuster tasks; processing whatever output exists.")
        for task in feroxbuster_tasks_to_prompt:
            process_feroxbuster_output_and_verb_enum(
                task['protocol'], task['host'], task['port'], task['target_name'],
                task['scans_dir'], task['output_filepath']
            )

    write_markdown_summary(
        base_dir, target_ip, target_name, hostname, os_type,
        open_tcp_ports, open_udp_ports, nmap_deep_scan_output,
        web_services_on_ports, detected_vhosts, ad_summary, feroxbuster_tasks_to_prompt,
    )

    print_header(f"Enumeration for {target_name} completed!")
    print_info(f"All results saved in directory: {base_dir}")

if __name__ == "__main__":
    main()
