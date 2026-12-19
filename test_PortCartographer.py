#!/usr/bin/env python3
"""Offline unit tests for PortCartographer.py (OSCP-safe enumeration)."""

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import PortCartographer as pc


class TestOscpNseAndOsInference(unittest.TestCase):
    def test_removed_unsafe_scripts_absent_everywhere(self):
        all_scripts = set(pc.NMAP_NSE_SCRIPTS.split(","))
        for group in pc.NMAP_NSE_BY_SERVICE.values():
            all_scripts.update(group)
        for forbidden in ("smb-print-text", "realvnc-auth-bypass", "http-passwd"):
            self.assertNotIn(forbidden, all_scripts)

    def test_select_oscp_nse_scripts_targets_only_discovered_services(self):
        deep_out = (
            "22/tcp   open  ssh      OpenSSH 8.9p1 Ubuntu\n"
            "80/tcp   open  http     Apache httpd 2.4.52\n"
            "443/tcp  open  ssl/http Apache httpd 2.4.52\n"
            "| ssl-cert: Subject: commonName=portal.corp.local/domain=corp\n"
        )
        selected = pc.select_oscp_nse_scripts(deep_out, ["22", "80", "443"]).split(",")
        self.assertIn("http-title", selected)
        self.assertIn("ssl-cert", selected)
        self.assertIn("ssh-auth-methods", selected)
        # Must NOT include unrelated SMB, DNS, LDAP, or RDP scripts
        self.assertNotIn("smb-enum-shares", selected)
        self.assertNotIn("dns-nsid", selected)
        self.assertNotIn("ldap-rootdse", selected)
        self.assertNotIn("rdp-ntlm-info", selected)

    def test_select_oscp_nse_scripts_nonstandard_http_port(self):
        deep_out = "9443/tcp open ssl/http-proxy Jetty 9.4\n"
        selected = pc.select_oscp_nse_scripts(deep_out, ["9443"]).split(",")
        self.assertIn("http-title", selected)
        self.assertIn("ssl-cert", selected)
        self.assertNotIn("smb-os-discovery", selected)

    def test_infer_os_from_nmap(self):
        win_out = "135/tcp open msrpc Microsoft Windows RPC\n445/tcp open microsoft-ds\nOS details: Microsoft Windows Server 2019"
        lin_out = "22/tcp open ssh OpenSSH 8.9p1 Ubuntu\n80/tcp open http Apache httpd\nOS details: Linux 5.15"
        self.assertEqual(pc.infer_os_from_nmap(win_out, ["135", "445"]), "Windows")
        self.assertEqual(pc.infer_os_from_nmap(lin_out, ["22", "80"]), "Linux")
        self.assertEqual(pc.infer_os_from_nmap("9999/tcp open unknown", ["9999"]), "Unknown")


class TestWordPressAndSmbSafety(unittest.TestCase):
    def test_wpprobe_and_wpscan_do_not_clobber_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_run_cmd(cmd, log_file, cwd=None):
                out_idx = cmd.index("-o") + 1
                report_path = cmd[out_idx]
                self.assertNotEqual(report_path, log_file)
                self.assertTrue(log_file.endswith(".log"))
                with open(report_path, "w") as f:
                    f.write('{"tool_report": true}')
                with open(log_file, "w") as f:
                    f.write("stdout log")
                return "ok", ""

            with mock.patch.object(pc, "run_command", side_effect=fake_run_cmd):
                wp_json = pc.wpprobe_scan("http", "10.10.10.5", "80", "box", tmp)
                pc.wpscan_scan("http", "10.10.10.5", "80", "box", tmp, "tok123")

            with open(wp_json) as f:
                self.assertEqual(f.read(), '{"tool_report": true}')
            with open(os.path.join(tmp, "wpscan_http_80_box.txt")) as f:
                self.assertEqual(f.read(), '{"tool_report": true}')

    def test_check_wordpress_gates_both_wpscan_and_wpprobe(self):
        with tempfile.TemporaryDirectory() as tmp:
            ww_non_wp = os.path.join(tmp, "ww1.txt")
            with open(ww_non_wp, "w") as f:
                f.write("http://10.10.10.5 [200 OK] Apache[2.4.52], HTML5\n")

            with mock.patch.object(pc, "wpscan_scan") as m_wp, \
                 mock.patch.object(pc, "wpprobe_scan") as m_pr:
                pc.check_wordpress_and_run_wpscan(ww_non_wp, "http", "10.10.10.5", "80", "box", tmp, "")
                m_wp.assert_not_called()
                m_pr.assert_not_called()

            ww_wp = os.path.join(tmp, "ww2.txt")
            with open(ww_wp, "w") as f:
                f.write("http://10.10.10.5 [200 OK] WordPress[6.4.2], PHP[8.1]\n")

            with mock.patch.object(pc, "wpscan_scan") as m_wp, \
                 mock.patch.object(pc, "wpprobe_scan") as m_pr:
                pc.check_wordpress_and_run_wpscan(ww_wp, "http", "10.10.10.5", "80", "box", tmp, "tok")
                m_wp.assert_called_once()
                m_pr.assert_called_once()

    def test_smbmap_is_strictly_readonly_no_exec_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            captured_cmds = []
            with mock.patch.object(pc, "run_command", side_effect=lambda cmd, out, cwd=None: (captured_cmds.append(cmd) or ("", ""))):
                pc.smbmap_scan("10.10.10.5", "box", tmp, "445")
            self.assertEqual(len(captured_cmds), 4)
            for cmd in captured_cmds:
                self.assertNotIn("-x", cmd)
                self.assertNotIn("-X", cmd)


class TestTwoStageUdpAndNewEnumerators(unittest.TestCase):
    def test_nmap_udp_scan_two_stage_with_open_snmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            def fake_run(cmd, out, cwd=None):
                calls.append(cmd)
                if len(calls) == 1:
                    return (
                        "53/udp  open|filtered domain\n"
                        "161/udp open          snmp\n",
                        "",
                    )
                return ("161/udp open snmp SNMPv1 server\n", "")

            with mock.patch.object(pc, "run_command", side_effect=fake_run):
                open_udp = pc.nmap_udp_scan("10.10.10.5", "box", tmp)

            self.assertEqual(open_udp, ["161"])
            self.assertEqual(len(calls), 2)
            self.assertIn("--top-ports=20", calls[0])
            self.assertNotIn("--version-all", calls[0])
            self.assertIn("-sV", calls[1])
            self.assertIn("161", calls[1])

    def test_nmap_udp_scan_skips_stage2_when_only_open_filtered(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            with mock.patch.object(pc, "run_command", side_effect=lambda cmd, out, cwd=None: (calls.append(cmd), ("161/udp open|filtered snmp\n", ""))[1]):
                open_udp = pc.nmap_udp_scan("10.10.10.5", "box", tmp)
            self.assertEqual(open_udp, [])
            self.assertEqual(len(calls), 1)

    def test_detect_vhosts_extracts_cert_and_redirect_domains(self):
        deep_out = (
            "| ssl-cert: Subject: commonName=*.app.corp.htb\n"
            "| Subject Alternative Name: DNS:admin.corp.htb, DNS:10.10.10.5, DNS:localhost\n"
        )
        fake_curl = mock.Mock(stdout="HTTP/1.1 302 Found\r\nLocation: http://portal.corp.htb/login\r\n\r\n", returncode=0)
        with mock.patch.object(pc.shutil, "which", return_value="/usr/bin/curl"), \
             mock.patch.object(pc.subprocess, "run", return_value=fake_curl):
            vhosts = pc.detect_vhosts({"80": {"protocol": "http"}}, "10.10.10.5", "10.10.10.5", deep_out)
        self.assertEqual(vhosts, ["app.corp.htb", "admin.corp.htb", "portal.corp.htb"])

    def test_enum4linux_prefers_ng_then_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(pc.shutil, "which", return_value="/usr/bin/enum4linux-ng"), \
                 mock.patch.object(pc, "run_command") as m_run:
                pc.enum4linux_scan("10.10.10.5", "box", tmp)
                self.assertEqual(m_run.call_args[0][0][0], "enum4linux-ng")

            with mock.patch.object(pc.shutil, "which", return_value=None), \
                 mock.patch.object(pc, "run_command") as m_run:
                pc.enum4linux_scan("10.10.10.5", "box", tmp)
                self.assertEqual(m_run.call_args[0][0][0], "enum4linux")

    def test_ad_enum_scan_nxc_ldap_and_dig_axfr(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            def fake_which(bin_name):
                return f"/usr/bin/{bin_name}" if bin_name in ("nxc", "ldapsearch", "dig") else None

            def fake_run(cmd, out, cwd=None):
                calls.append(cmd)
                if cmd[0].endswith("nxc"):
                    return ("SMB 10.10.10.5 445 DC01 [*] Windows Server 2019 (name:DC01) (domain:corp.local) (signing:True)", "")
                if cmd[0] == "ldapsearch" and "namingcontexts" in cmd:
                    return ("defaultNamingContext: DC=corp,DC=local\n", "")
                return ("ok", "")

            with mock.patch.object(pc.shutil, "which", side_effect=fake_which), \
                 mock.patch.object(pc, "run_command", side_effect=fake_run):
                summary = pc.ad_enum_scan("10.10.10.5", "dc01", ["53", "88", "389", "445"], tmp)

            self.assertEqual(summary, {"domain": "corp.local", "signing": "True"})
            self.assertEqual(len(calls), 4)  # nxc, ldap rootDSE, ldap base DN, dig axfr
            self.assertEqual(calls[-1], ["dig", "axfr", "@10.10.10.5", "corp.local"])

    def test_snmp_and_nfs_enum_scans(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(pc.shutil, "which", return_value="/usr/bin/tool"), \
                 mock.patch.object(pc, "run_command") as m_run:
                pc.snmp_enum_scan("10.10.10.5", "box", tmp)
                pc.nfs_enum_scan("10.10.10.5", "box", tmp)
                cmds = [c[0][0] for c in m_run.call_args_list]
                self.assertEqual(cmds[0], ["snmpwalk", "-v2c", "-c", "public", "10.10.10.5"])
                self.assertEqual(cmds[1], ["showmount", "-e", "10.10.10.5"])


class TestMarkdownSummaryAndParallelFlow(unittest.TestCase):
    def test_write_markdown_summary_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            scans_dir = os.path.join(tmp, "Scans")
            http_dir = os.path.join(scans_dir, "http")
            os.makedirs(http_dir)
            with open(os.path.join(http_dir, "ferox_url_status_summary_http_80_box.txt"), "w") as f:
                f.write("http://10.10.10.5/admin 403\nhttp://10.10.10.5/login.php 200\nhttp://10.10.10.5/nope 404\n")

            summary_path = pc.write_markdown_summary(
                tmp, "10.10.10.5", "box", "10.10.10.5", "Windows",
                ["80", "445", "2049", "5985"], ["161"],
                "80/tcp open http Microsoft IIS\n445/tcp open microsoft-ds\n",
                {"80": {"protocol": "http", "service_details": "Microsoft IIS"}},
                ["portal.corp.htb"],
                {"domain": "corp.htb", "signing": "False"},
                [{"scans_dir": scans_dir, "protocol": "http", "port": "80", "target_name": "box"}],
            )
            with open(summary_path) as f:
                md = f.read()

            self.assertIn("portal.corp.htb", md)
            self.assertIn("sudo tee -a /etc/hosts", md)
            self.assertIn("Domain=`corp.htb` | Signing=`False`", md)
            self.assertIn("`[403]` http://10.10.10.5/admin", md)
            self.assertIn("`[200]` http://10.10.10.5/login.php", md)
            self.assertNotIn("/nope", md)
            self.assertIn("ffuf -u http://10.10.10.5:80", md)
            self.assertIn("smbclient -L //10.10.10.5 -N", md)
            self.assertIn("evil-winrm -i 10.10.10.5", md)
            self.assertIn("snmpwalk -v2c -c public 10.10.10.5", md)
            self.assertIn("mount -t nfs -o nolock,ro 10.10.10.5:<EXPORT>", md)

    def test_main_non_interactive_launches_ferox_before_nse_and_waits_after_udp(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                wl_dir = os.path.join(tmp, "seclists", "Discovery", "Web-Content")
                os.makedirs(wl_dir)
                open(os.path.join(wl_dir, "directory-list-2.3-small.txt"), "w").close()

                order = []
                argv = ["PortCartographer.py", "-y", "--seclists-root", os.path.join(tmp, "seclists"), "10.10.10.9", "target1"]

                with mock.patch.object(sys, "argv", argv), \
                     mock.patch("builtins.input", side_effect=AssertionError("input() should not be called with -y")), \
                     mock.patch.object(pc, "rustscan_quick_scan", return_value=["22", "80"]), \
                     mock.patch.object(pc, "nmap_deep_scan", return_value="22/tcp open ssh OpenSSH 8.9 Ubuntu\n80/tcp open http Apache httpd\n"), \
                     mock.patch.object(pc, "detect_vhosts", return_value=[]), \
                     mock.patch.object(pc, "run_feroxbuster_tasks_in_tmux", side_effect=lambda t, n: (order.append("ferox_start"), "ferox_target1")[1]), \
                     mock.patch.object(pc, "nmap_scripts_scan", side_effect=lambda *a, **kw: order.append("nse")), \
                     mock.patch.object(pc, "hakrawler_scan"), \
                     mock.patch.object(pc, "nikto_scan"), \
                     mock.patch.object(pc, "robots_txt_scan"), \
                     mock.patch.object(pc, "whatweb_scan", return_value=""), \
                     mock.patch.object(pc, "nmap_udp_scan", side_effect=lambda *a, **kw: (order.append("udp"), [])[1]), \
                     mock.patch.object(pc, "wait_for_tmux_session", side_effect=lambda s: (order.append("ferox_wait"), True)[1]), \
                     mock.patch.object(pc, "process_feroxbuster_output_and_verb_enum"):
                    pc.main()

                self.assertEqual(order, ["ferox_start", "nse", "udp", "ferox_wait"])
                self.assertTrue(os.path.isfile(os.path.join(tmp, "target1", "summary_target1.md")))
            finally:
                os.chdir(orig_cwd)


if __name__ == "__main__":
    unittest.main()
