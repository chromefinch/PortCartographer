# ADAtlas — Theory of Operation

`ADAtlas.py` is the Active-Directory companion to `PortCartographer.py` in the FairScan
collection. Where PortCartographer maps a *single host's* open ports to read-only service
enumeration, ADAtlas maps the **credential ladder of a whole AD environment** to read-only
enumeration — and it does so in a way that stays safe for an OSCP-style engagement.

This document explains **why** it is built the way it is, and **what a tester does with each
piece of data it produces.** It is theory, not a runbook for the tool's flags (see `--help`).

---

## 1. The core idea: AD sets are credential-progressive, not single-host

A standalone box is a ladder with one rung: you find an opening, you exploit it, you're in.

An AD environment (a domain controller plus member servers/workstations) is different in two
ways that change how you should enumerate it:

1. **It is multi-host.** The DC, a few member servers, and a pile of workstations all matter.
   The interesting path to Domain Admin almost never lives on the box you first touch — it
   lives on *another* host, reachable only after you have *some* account.

2. **It is credential-progressive.** You almost never start with Domain Admin. You start with
   nothing (unauthenticated), then a low-privilege domain user, then maybe a service account
   or a pivoted host, and *then* — if the environment is misconfigured — Domain Admin. Each rung
   unlocks a different set of enumeration that the rung below could not see.

ADAtlas is built around that reality. It is **tiered** (Tier 0 = unauthenticated, Tier 1 =
authenticated) and **re-entrant** (you re-run it each time you gain a new account, and it
regenerates one master `ad_summary_<domain>.md` that always reflects how far you've gotten).

```mermaid
flowchart LR
    subgraph Tier0["Tier 0 — Unauthenticated (no creds)"]
      A1[DC fingerprint<br/>FQDN, forest level]
      A2[Null / guest<br/>SMB shares, RID brute]
      A3[Anonymous LDAP<br/>rootDSE, base DN]
      A4[DNS AXFR + PTR]
      A5[AS-REP roast<br/>pre-check]
    end
    subgraph Tier1["Tier 1 — Authenticated (one account)"]
      B1[Password policy<br/>banner first]
      B2[BloodHound<br/>-c All]
      B3[Kerberoast +<br/>AS-REP roast]
      B4[Delegation<br/>surface]
      B5[ADCS templates<br/>certipy find]
      B6[Juicy LDAP attrs<br/>LAPS, gMSA, quotas]
      B7[Access matrix<br/>+ SYSVOL/GPP]
    end
    C[Master summary<br/>ad_summary_.md]
    A5 -->|users found| B3
    B3 -. gain another account, re-run .-> B1
    A5 --> C
    B1 --> C
    B7 --> C
```

---

## 2. The safety contract: read-only, manual follow-up only

ADAtlas enforces one rule for its entire existence: **it enumerates, it never exploits.**

- It never runs `secretsdump`, `dcsync`, `psexec`, `wmiexec`, `smbexec`, `certipy -req`
  (forced auth), ticket minting (`getST`/`getTGS`/`ticketer`), or automated password sprays.
- When it *finds* something exploitable — an ESC1 template, a Kerberoastable SPN, LAPS credentials
  readable by your account, a writable share, WinRM access — it does **not** pull the trigger.
  It writes the exact copy-paste **manual** command into the summary, and stops.

Why? Because in an OSCP (and most real engagements) the line between "enumeration" and
"exploitation" is where scope, rules of engagement, and auditability live. Keeping ADAtlas on
the enumeration side means:

- the tool is safe to hand to a junior tester and trust,
- every action that touches the target is a deliberate, logged, human decision,
- and the evidence trail (what was found, what you chose to do about it) is explicit.

The tool's guardrail actively refuses to execute anything matching the forbidden-primitive
list, so even a future `--extra` hook can't turn it into an autopwn.

---

## 3. What the enumeration data *means*, and what a tester does with it

This is the heart of the document. Below, each category of output is paired with the manual
steps a tester would legitimately take with it. The commands are illustrative — adjust hosts,
accounts, and wordlists to your environment.

### 3.1 Domain / environment fingerprinting

**Data produced:** domain FQDN, NetBIOS name, forest functional level, clock skew, and an
`/etc/hosts` block for the DC and discovered members.

**Why it matters / what you do with it:**
- The FQDN and NetBIOS name let you build correct Kerberos principals (`user@FQDN`, `DOMAIN\user`)
  and set your local resolver so hosts resolve by name — essential once you're pivoting.
- Forest/domain functional level tells you which features are even available (e.g. AD CS,
  constrained delegation, LAPS v2) and shapes which attacks are possible.
- **Clock skew > 3 minutes** breaks Kerberos entirely. If flagged, correct your clock against the
  DC (`ntpdate <dc>`), or run Kerberos tooling under `faketime` to match the DC. This is a
  common, easy-to-miss cause of "Kerberos just doesn't work."

```bash
# Add the ADAtlas /etc/hosts block, then fix the clock if skew was reported
sudo tee -a /etc/hosts <<'EOF'
10.0.0.1	dc.corp.local
10.0.0.2	member01.corp.local
EOF
ntpdate 10.0.0.1
```

### 3.2 SMB signing table & relay surface

**Data produced:** per-host SMB signing state (on/off), OS build, and a relay target list.

**Why it matters / what you do with it:**
- **SMB signing disabled + NTLM** is the precondition for SMB relay attacks. A host with signing
  off is a relay candidate; a host with signing on is not (for that leg).
- The relay list is *informational* here — ADAtlas never relays. It tells you where a manual
  relay (e.g. `ntlmrelayx`) *could* land, and whether the target requires signing.
- Note the OS builds: old builds hint at unpatched SMB/RPC issues; a domain controller's build
  tells you its age.

```bash
# Manual, deliberate relay attempt against a signing-disabled target (your call, in scope):
#   ntlmrelayx.py -t smb://<target> --no-wda --escalate
# ADAtlas only ever *lists* the candidate; you decide and run it.
```

### 3.3 Null / guest sessions, RID brute, anonymous LDAP

**Data produced:** readable shares under null/guest, a live user list (RID brute / `enumdomusers`),
domain groups, and password policy from anonymous `rpcclient`/`ldapsearch`.

**Why it matters / what you do with it:**
- **Null-session readable shares** are a direct data-leak: sometimes configs, backups, or even
  `ASPX/shell` files live there. List them manually (`smbclient -L //host -N`) and pull anything
  readable.
- A **user list** is the raw material for everything credential-based: Kerberoast targets,
  AS-REP roast targets, password spraying (only if in scope and against policy), and Kerbrute
  for valid accounts.
- **Groups** reveal membership that matters: `Domain Admins`, `Enterprise Admins`,
  `Administrators`, `Account Operators`, and interesting nested groups.
- The **password policy** (min length, complexity, lockout threshold) tells you how hard a
  password guess is and how many tries you have before lockout.

```bash
# Enumerate shares anonymously (read-only)
smbclient -L //<dc> -N
# Pull a readable share's listing
smbclient //<dc>/SomeShare -N -c 'ls -laR'
```

> ADAtlas runs `kerbrute userenum` (not password spray) because userenum sends valid Kerberos
> pre-auth requests that **do not** increment `badPwdCount` — it cannot lock accounts out.

### 3.4 DNS AXFR & reverse PTR sweep

**Data produced:** a full zone transfer if allowed, plus reverse-DNS names for the subnet.

**Why it matters / what you do with it:**
- A successful **AXFR** hands you the entire DNS namespace — every host, service, and often
  internal naming conventions (`svc-`, `backup-`, `test-`). That's a map of the whole environment
  before you've authenticated.
- **PTR records** turn an IP range into hostnames, feeding the `/etc/hosts` block and revealing
  hosts you'd otherwise never scan.

```bash
# If AXFR succeeded, mine it for hosts and services
dig axfr @<dc> corp.local | grep -vE 'SOA|NS' | awk '{print $5}' | sort -u
```

### 3.5 AS-REP roast pre-check (Tier 0)

**Data produced:** any AS-REP-roastable accounts saved as hashes, plus the exact hashcat command.

**Why it matters / what you do with it:**
- Accounts with **"Do not require Kerberos preauthentication"** enabled can be roasted
  unauthenticated: request their AS-REP, crack the key offline. If cracked, you have a valid
  account — your next rung.
- ADAtlas saves the hash and prints the `hashcat -m 18200` command. You run hashcat yourself.

```bash
hashcat -m 18200 asrep.txt /usr/share/wordlists/rockyou.txt
```

### 3.6 Password policy banner (Tier 1, printed first)

**Data produced:** the full password/lockout policy, printed at the very top of the summary.

**Why it matters / what you do with it:**
- This is a **guard-rail for you.** Read it *before* you attempt any password guessing so you
  don't trip lockout on an account (or the whole domain) you need. Min length + complexity tell
  you whether a spray is even viable; lockout threshold tells you your budget.

### 3.7 BloodHound collection (Tier 1)

**Data produced:** a `-c All` SharpHound/ BloodHound zip for the current account.

**Why it matters / what you do with it:**
- BloodHound turns thousands of LDAP ACLs into a **graph of privilege paths**: who can write to
  whom, who has `GenericAll`/`GenericLinks`, short paths to `Domain Admins`, dangerous
  `DCLink`/`Object-Write` edges, and unconstrained-delegation traps.
- Load the zip into the BloodHound app and query for the shortest path from **your current
  account** to `Domain Admins`. That path *is* your plan.

```bash
# In the BloodHound app: shortest path from <your account> to Domain Admins.
# The edges it highlights (AddMember, GenericAll, DCLink, etc.) become your next manual steps.
```

### 3.8 Kerberoast & AS-REP roast (Tier 1)

**Data produced:** Kerberoastable TGS hashes (`hashcat -m 13100`) and whole-domain AS-REP hashes.

**Why it matters / what you do with it:**
- **Kerberoast:** any service account with an SPN and a weak password yields a crackable TGS.
  No special privileges needed to *request* the ticket — only to *crack* it offline. Cracking one
  gives you a (usually service) account, often with more access than your initial user.
- **AS-REP roast (auth):** same as 3.5 but across the whole domain with your account context.
- ADAtlas flags these as high-signal findings and writes the hashcat commands. You crack them.

```bash
hashcat -m 13100 kerberoast.txt /usr/share/wordlists/rockyou.txt
```

### 3.9 Delegation surface

**Data produced:** accounts/machines flagged for Unconstrained, Constrained (with/without protocol
transition), and RBCD delegation.

**Why it matters / what you do with it:**
- **Unconstrained delegation:** any service on that host trusts *any* incoming ticket — you can
  forge a TGT for a sensitive account (e.g. the DC admin) and have it relayed to the host.
- **Constrained delegation / protocol transition (S4U):** the account may impersonate *specific*
  users, or any user, to a specific target service — a classic path to a high-value account.
- **RBCD (Resource-Based Constrained Delegation):** if you can write the `msDS-AllowedToActOnBehalfOfOtherIdentity`
  ACL on a machine account you control, you can impersonate anyone *to* that machine — often a
  route to SYSTEM.
- These are powerful primitives. ADAtlas only *lists* the delegation targets; you validate and
  exploit them manually, deliberately.

### 3.10 ADCS template audit (Tier 1)

**Data produced:** `certipy find -vulnerable` output flagging ESC1–ESC11 misconfigurations.

**Why it matters / what you do with it:**
- Active Directory Certificate Services, when misconfigured, is one of the most common modern
  routes to Domain Admin. Templates with **enrollment + ESC1** (prayer/forced-auth, `ENROLL` +
  `EDITF_ATTRIBUTESUBJECTALTNAME2`) let you request a certificate as an arbitrary principal and
  authenticate as them.
- ADAtlas runs the **read-only** `find` and records the template names. You pick the specific ESC
  to exploit and run the corresponding manual `certipy auth` flow — never automatically.

```bash
# Illustrative manual, deliberate ESC1 exploitation (study the ESC first; do it by hand):
#   certipy template -u <user>@corp.local -p <pass> -template <VulnTemplate> -save-old
#   certipy auth -u <victim>@corp.local -dc-host dc.corp.local -template <VulnTemplate>
```

### 3.11 Juicy LDAP attribute sweep

**Data produced:** objects with populated `description`/`info`/`comment`, readable LAPS
(`ms-Mcs-AdmPwd`), `ms-DS-MachineAccountQuota`, and `adminCount=1` objects.

**Why it matters / what you do with it:**
- **Descriptions/comments** routinely leak passwords, service names, or "backup admin: svc_bak /
  P@ssw0rd!" — a direct credential drop.
- **LAPS readable by your account** means you can read the local Administrator password of a
  machine — often the key to that host, and possibly a reused password elsewhere.
- **`ms-DS-MachineAccountQuota`** (default 10) lets any authenticated user computer-join up to 10
  machines, enabling **RBCD** attacks from a low-privilege position.
- **`adminCount=1`** marks accounts that were (or are) part of a protected group — prime
  Kerberoast / ACL-abuse targets.

### 3.12 Multi-host access matrix & SYSVOL/GPP audit

**Data produced:** a Markdown matrix of where your account has SMB/WinRM/RDP/MSSQL/SSH access, and
flagged login scripts (`.ps1/.bat/.vbs`) and legacy GPP `groups.xml` (cpassword) in readable shares.

**Why it matters / what you do with it:**
- The **access matrix** shows you exactly which hosts your current account can touch. A host where
  you have **WRITE** on a share or admin via WinRM is a pivot/escalation point.
- **SYSVOL/NETLOGON login scripts** run as every user at logon — a writable script here is a
  persistence/escalation primitive. Read-only listing tells you what runs.
- **Legacy GPP `groups.xml`** with `cpassword` is a *known, published* AES key — any machine that
  processed that GPO has a recoverable local-admin password. This is one of the highest-value,
  easiest wins in AD.

```bash
# GPP cpassword: the AES key is fixed by Microsoft, so any groups.xml is trivially decoded.
#   certipy gppsmc   (or a gpp password decryptor) against the extracted groups.xml
# WinRM access found in the matrix? Use it manually once you have creds:
#   evil-winrm -i <host> -u <user> -p <pass>
```

---

## 4. The re-entrant loop: how a real engagement flows

ADAtlas is meant to be run repeatedly, not once. A typical credential-progressive flow:

```mermaid
flowchart TD
    S0[Run Tier 0<br/>ADAtlas &lt;dc&gt;] --> R0{Unauth findings?}
    R0 -->|AS-REP/creds leaked| G1[Gain first account]
    R0 -->|none| SPRAY[In-scope user enum / targeted guess]
    SPRAY --> G1
    G1 --> T1[Run Tier 1<br/>-u user -p pass]
    T1 --> MAP[Access matrix + BloodHound<br/>Kerberoast + ADCS + LAPS]
    MAP --> N1{New creds or<br/>higher-priv path?}
    N1 -->|yes: service acct / delegated acct| G1
    N1 -->|no| DA{Reached<br/>Domain Admin?}
    DA -->|no| PIVOT[pivot to another host,<br/>re-run from Tier 0 on it]
    PIVOT --> G1
    DA -->|yes| DONE[Post-exploitation,<br/>document &amp; report]
```

Each time you gain an account, you re-run ADAtlas with it. Because every Tier 1 run writes into
`<workspace>/auth_<user>/` and the master `ad_summary_<domain>.md` is **regenerated** each run,
your notes never fragment: the summary always reflects the furthest point you've reached, with
all prior findings still visible.

---

## 5. Pivot-friendly mode

After you pop the perimeter box in an AD set, you usually tunnel into the network over
**Ligolo-ng** or **Chisel/SOCKS**. Every packet then crosses that tunnel, so default timeouts and
concurrency are wrong. `--pivot` relaxes timeouts (and lowers concurrency) so enumeration stays
reliable over a slow, lossy proxied link instead of timing out mid-run.

---

## 6. What ADAtlas deliberately does *not* do

To keep the safety contract honest, the following are **out of scope by design** — ADAtlas will
not run them, and the summary instead hands you the manual command:

- secret dumping / DCSync (`secretsdump`, `dcsync`)
- remote code execution (`psexec`, `wmiexec`, `smbexec`)
- forced-auth / certificate abuse (`certipy -req`, `getST`/`getTGS`, `ticketer`)
- automated password spraying

The philosophy: **enumerate everything read-only, then let a human make each exploitation
decision** — deliberately, in scope, and logged. That is what makes the tool OSCP-exam-safe and
safe to trust in a real engagement.

---

*Companion to `PortCartographer.py`. FairScan collection. See `ADAtlas.py --help` for flags.*
