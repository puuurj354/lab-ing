//! Lightweight Docker Container Runtime & Realistic Default Device Images for Lab-ing.
//!
//! Connects real Linux Docker containers (Printer, NAS, Server, PC, or custom images) directly
//! into the Lab-ing userspace L2 Ethernet Fabric (`VirtualFabric`) via rootless TAP <-> Unix
//! Domain Socket relays — enabling instant (<1s) boot, ~20-60 MB RAM per node, and full L2/L3
//! interoperability with QEMU VMs (MikroTik CHR, OpenWrt, OPNsense) and Built-in Office devices.

use crate::domain::model::{Lab, Node, NodeKind, NodeState};
use crate::infra::qemu_engine::{
    fabric_udp_port, find_binary, launch_terminal_emulator, sanitize_path_component,
    spawn_fabric_port_relay, strip_ansi_into_lines, vm_udp_port, AnsiStripState, FabricShared,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// =============================================================================
// 1. Built-in Realistic Default Docker Device Profiles & Templates
// =============================================================================

#[derive(Debug, Clone, Copy)]
pub struct DefaultDockerProfile {
    pub kind: NodeKind,
    pub role_slug: &'static str,
    pub image_tag: &'static str,
    pub display_name: &'static str,
    pub short_desc: &'static str,
    pub recommended_ram_mb: u32,
    pub recommended_cpus: u8,
    pub recommended_ports: usize,
}

const DEFAULT_PROFILES: &[DefaultDockerProfile] = &[
    DefaultDockerProfile {
        kind: NodeKind::Router,
        role_slug: "frr-router",
        image_tag: "labing/frr-router:latest",
        display_name: "Lab-ing FRR / Alpine Router (BGP + OSPF + IS-IS + vtysh)",
        short_desc: "Alpine Linux · Real FRRouting (zebra, bgpd, ospfd, isisd, vtysh), iptables NAT, dnsmasq, tcpdump, SSH (:22)",
        recommended_ram_mb: 128,
        recommended_cpus: 1,
        recommended_ports: 4,
    },
    DefaultDockerProfile {
        kind: NodeKind::Switch,
        role_slug: "alpine-switch",
        image_tag: "labing/alpine-switch:latest",
        display_name: "Lab-ing Alpine L2/L3 Switch (VLAN Bridge + FRR + LLDP)",
        short_desc: "Alpine Linux · VLAN-aware Linux Bridge (br0 + STP), lldpd, FRRouting vtysh, tcpdump, SSH (:22)",
        recommended_ram_mb: 128,
        recommended_cpus: 1,
        recommended_ports: 8,
    },
    DefaultDockerProfile {
        kind: NodeKind::Printer,
        role_slug: "printer",
        image_tag: "labing/printer:latest",
        display_name: "Lab-ing Network Printer (CUPS + JetDirect 9100)",
        short_desc: "Alpine Linux · Real CUPS/IPP (:631), JetDirect RAW (:9100), Web Spool UI (:80), SSH (:22)",
        recommended_ram_mb: 128,
        recommended_cpus: 1,
        recommended_ports: 1,
    },
    DefaultDockerProfile {
        kind: NodeKind::Nas,
        role_slug: "nas",
        image_tag: "labing/nas:latest",
        display_name: "Lab-ing NAS Storage (Samba SMB + HTTP Manager)",
        short_desc: "Alpine Linux · Real Samba SMB (:445), HTTP File Manager/Upload (:80), Persistent /srv/nas, SSH (:22)",
        recommended_ram_mb: 256,
        recommended_cpus: 1,
        recommended_ports: 2,
    },
    DefaultDockerProfile {
        kind: NodeKind::Server,
        role_slug: "server",
        image_tag: "labing/server:latest",
        display_name: "Lab-ing Linux Server (Nginx + SSH + NetTools)",
        short_desc: "Alpine Linux · Real Nginx (:80), OpenSSH (:22), dnsmasq, tcpdump, nmap, iperf3",
        recommended_ram_mb: 128,
        recommended_cpus: 1,
        recommended_ports: 2,
    },
    DefaultDockerProfile {
        kind: NodeKind::Pc,
        role_slug: "pc",
        image_tag: "labing/pc:latest",
        display_name: "Lab-ing Workstation PC (Full Network CLI)",
        short_desc: "Alpine Linux · udhcpc, ping, traceroute, dig, curl, nmap, smbclient, cups-client (lp), nc",
        recommended_ram_mb: 128,
        recommended_cpus: 1,
        recommended_ports: 1,
    },
];

pub fn default_docker_profiles() -> &'static [DefaultDockerProfile] {
    DEFAULT_PROFILES
}

pub fn default_docker_profile_for(kind: NodeKind) -> Option<&'static DefaultDockerProfile> {
    DEFAULT_PROFILES.iter().find(|p| p.kind == kind)
}

/// Curated lightweight upstream Docker Hub images users can pull directly if desired.
pub fn suggested_upstream_docker_images(kind: NodeKind) -> &'static [(&'static str, &'static str)] {
    match kind {
        NodeKind::Router => &[
            ("quay.io/frrouting/frr:latest", "Official FRRouting (BGP / OSPF / IS-IS)"),
            ("alpine:latest", "Minimal Alpine Linux Router (~8 MB)"),
        ],
        NodeKind::Switch => &[
            ("quay.io/frrouting/frr:latest", "FRRouting EVPN / L3 Switch"),
            ("alpine:latest", "Minimal Alpine Bridge/VLAN Switch (~8 MB)"),
        ],
        NodeKind::Printer => &[
            ("alpine:latest", "Minimal Alpine Linux (~8 MB)"),
            ("ubuntu:24.04", "Ubuntu 24.04 LTS Base (~78 MB)"),
        ],
        NodeKind::Nas => &[
            ("dperson/samba:latest", "Upstream Samba File Server"),
            ("alpine:latest", "Minimal Alpine Linux (~8 MB)"),
        ],
        NodeKind::Server => &[
            ("nginx:alpine", "Official Nginx Web Server (~43 MB)"),
            ("quay.io/frrouting/frr:latest", "Official FRRouting (OSPF / BGP / RIP)"),
            ("alpine:latest", "Minimal Alpine Linux (~8 MB)"),
            ("ubuntu:24.04", "Ubuntu 24.04 LTS Server"),
        ],
        NodeKind::Pc => &[
            ("alpine:latest", "Minimal Alpine Linux (~8 MB)"),
            ("nicolaka/netshoot:latest", "Netshoot Network Troubleshooting"),
            ("ubuntu:24.04", "Ubuntu 24.04 Workstation CLI"),
        ],
        _ => &[("alpine:latest", "Minimal Alpine Linux (~8 MB)")],
    }
}

/// Pure Python3 L2 TAP <-> Unix Domain Socket Ethernet bridge baked into every Lab-ing image
/// and bind-mounted into custom containers at `/run/labing/labing-tap-bridge.py`.
pub const LABING_TAP_BRIDGE_PY: &str = r#"#!/usr/bin/env python3
"""Lab-ing rootless L2 TAP <-> Unix Socket bridge (zero third-party dependencies)."""
import fcntl
import os
import selectors
import socket
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
SOCK_DIR = "/run/labing"


def open_tap(name: str, mac: str) -> int:
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    ifr = struct.pack("16sH", name.encode("ascii")[:15], IFF_TAP | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    if mac:
        subprocess.run(["ip", "link", "set", "dev", name, "address", mac], check=False)
    subprocess.run(["ip", "link", "set", "dev", name, "up"], check=False)
    return fd


class PortLink:
    def __init__(self, idx: int, name: str, mac: str):
        self.idx = idx
        self.name = name
        self.sock_path = os.path.join(SOCK_DIR, f"p{idx}.sock")
        self.tap_fd = open_tap(name, mac)
        self.sock = None
        self.rx_buf = bytearray()
        self.last_try = 0.0

    def ensure_connected(self, sel: selectors.BaseSelector):
        if self.sock is not None:
            return
        now = time.monotonic()
        if now - self.last_try < 0.5:
            return
        self.last_try = now
        if not os.path.exists(self.sock_path):
            return
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(self.sock_path)
            s.setblocking(False)
            self.sock = s
            self.rx_buf.clear()
            sel.register(s, selectors.EVENT_READ, ("sock", self))
        except OSError:
            try:
                s.close()
            except OSError:
                pass

    def close_sock(self, sel: selectors.BaseSelector):
        if self.sock is not None:
            try:
                sel.unregister(self.sock)
            except Exception:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
            self.rx_buf.clear()


def main():
    ports_raw = os.environ.get("LABING_PORTS", "eth1").strip()
    macs_raw = os.environ.get("LABING_MACS", "").strip()
    ports = [p.strip() for p in ports_raw.split(",") if p.strip()]
    macs = [m.strip() for m in macs_raw.split(",")] if macs_raw else []
    if not ports or not os.path.exists("/dev/net/tun"):
        sys.exit(0)

    sel = selectors.DefaultSelector()
    links = []
    for idx, pname in enumerate(ports):
        mac = macs[idx] if idx < len(macs) else ""
        try:
            pl = PortLink(idx, pname, mac)
            sel.register(pl.tap_fd, selectors.EVENT_READ, ("tap", pl))
            links.append(pl)
        except OSError as exc:
            sys.stderr.write(f"[labing-bridge] failed opening TAP {pname}: {exc}\n")

    if not links:
        sys.exit(0)

    while True:
        for pl in links:
            pl.ensure_connected(sel)

        for key, _ in sel.select(timeout=0.25):
            kind, pl = key.data
            if kind == "tap":
                try:
                    frame = os.read(pl.tap_fd, 9216)
                except BlockingIOError:
                    continue
                except OSError:
                    continue
                if frame and pl.sock is not None and len(frame) <= 9216:
                    try:
                        pl.sock.sendall(struct.pack("!H", len(frame)) + frame)
                    except OSError:
                        pl.close_sock(sel)
            else:
                try:
                    chunk = pl.sock.recv(16384)
                except BlockingIOError:
                    continue
                except OSError:
                    pl.close_sock(sel)
                    continue
                if not chunk:
                    pl.close_sock(sel)
                    continue
                pl.rx_buf.extend(chunk)
                while len(pl.rx_buf) >= 2:
                    flen = struct.unpack("!H", pl.rx_buf[:2])[0]
                    if flen == 0 or flen > 9216:
                        pl.close_sock(sel)
                        break
                    if len(pl.rx_buf) < 2 + flen:
                        break
                    frame = bytes(pl.rx_buf[2 : 2 + flen])
                    del pl.rx_buf[: 2 + flen]
                    try:
                        os.write(pl.tap_fd, frame)
                    except OSError:
                        pass


if __name__ == "__main__":
    main()
"#;

const PRINTER_WEB_PY: &str = r#"#!/usr/bin/env python3
"""Lightweight HTTP Printer Status & Spool Viewer on port 80."""
import glob
import html
import os
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

SPOOL_DIR = "/var/spool/lab-printer"
os.makedirs(SPOOL_DIR, exist_ok=True)


def iface_ip(dev: str) -> str:
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", dev], text=True)
        for tok in out.split():
            if "/" in tok and tok[0].isdigit():
                return tok
    except Exception:
        pass
    return "unassigned"


class PrinterHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        host = socket.gethostname()
        files = sorted(glob.glob(os.path.join(SPOOL_DIR, "*")), reverse=True)[:20]
        rows = []
        for fp in files:
            name = os.path.basename(fp)
            try:
                with open(fp, "r", errors="replace") as f:
                    preview = html.escape(f.read(400))
            except OSError:
                preview = "(binary)"
            rows.append(
                f"<tr><td><b>{html.escape(name)}</b></td><td>{os.path.getsize(fp)} B</td>"
                f"<td><pre style='margin:0;white-space:pre-wrap'>{preview}</pre></td></tr>"
            )
        table = "".join(rows) or "<tr><td colspan='3'>No print jobs yet. Send via: <code>echo Hello | nc &lt;ip&gt; 9100</code></td></tr>"
        body = f"""<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(host)} — Lab-ing Printer</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;max-width:900px;margin:auto}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:8px;border-bottom:1px solid #334155}}
code{{background:#0b1220;padding:2px 6px;border-radius:4px;color:#38bdf8}}</style></head>
<body><div class='card'><h2>Network Printer: {html.escape(host)}</h2>
<p>Lab NIC (eth1): <code>{html.escape(iface_ip('eth1'))}</code> &middot; Services: <code>CUPS :631</code> &middot; <code>JetDirect RAW :9100</code></p></div>
<div class='card'><h3>Recent Print Spool Jobs ({len(files)})</h3>
<table><tr><th>Job File</th><th>Size</th><th>Content Preview</th></tr>{table}</table></div></body></html>""".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 80), PrinterHandler).serve_forever()
"#;

const NAS_WEB_PY: &str = r#"#!/usr/bin/env python3
"""Lightweight HTTP NAS File Manager & Upload API on port 80."""
import html
import os
import shutil
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

NAS_ROOT = "/srv/nas"
PUBLIC_DIR = os.path.join(NAS_ROOT, "public")
os.makedirs(PUBLIC_DIR, exist_ok=True)


def safe_name(raw: str) -> str:
    clean = os.path.basename(unquote(raw)).strip()
    return "".join(c for c in clean if c.isalnum() or c in "._-") or "upload.bin"


def iface_ip(dev: str) -> str:
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", dev], text=True)
        for tok in out.split():
            if "/" in tok and tok[0].isdigit():
                return tok
    except Exception:
        pass
    return "unassigned"


class NasHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        # Zero-disk virtual file stream for real TCP download speed experiments:
        # e.g. curl --progress-bar http://<ip>/test-download?mb=500 -o /dev/null
        if self.path.startswith("/test-download"):
            mb = 100
            if "mb=" in self.path:
                try:
                    raw = self.path.split("mb=", 1)[1].split("&", 1)[0]
                    mb = max(1, min(4096, int(raw)))
                except Exception:
                    mb = 100
            total_bytes = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(total_bytes))
            self.send_header("Content-Disposition", f'attachment; filename="labing-virtual-{mb}MB.bin"')
            self.end_headers()
            chunk = b"\x00" * 65536
            remaining = total_bytes
            try:
                while remaining > 0:
                    n = min(remaining, len(chunk))
                    self.wfile.write(chunk[:n])
                    remaining -= n
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return

        if self.path.startswith("/file/"):
            fname = safe_name(self.path[len("/file/"):])
            fpath = os.path.join(PUBLIC_DIR, fname)
            if not os.path.isfile(fpath):
                self.send_error(404, "File not found")
                return
            with open(fpath, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        host = socket.gethostname()
        usage = shutil.disk_usage(NAS_ROOT)
        used_mb = usage.used // (1024 * 1024)
        total_mb = max(usage.total // (1024 * 1024), 1)
        rows = []
        for folder in ("public", "office-docs", "backups"):
            fdir = os.path.join(NAS_ROOT, folder)
            os.makedirs(fdir, exist_ok=True)
            for fn in sorted(os.listdir(fdir)):
                fp = os.path.join(fdir, fn)
                if os.path.isfile(fp):
                    link = f"<a href='/file/{html.escape(fn)}'>{html.escape(fn)}</a>" if folder == "public" else html.escape(fn)
                    rows.append(f"<tr><td>/{folder}</td><td>{link}</td><td>{os.path.getsize(fp)} B</td></tr>")
        table = "".join(rows) or "<tr><td colspan='3'>No files yet. Upload via <code>curl -X POST --data 'hello' http://&lt;ip&gt;/upload/note.txt</code></td></tr>"
        body = f"""<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(host)} — Lab-ing NAS</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;max-width:900px;margin:auto}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:8px;border-bottom:1px solid #334155}}
a{{color:#38bdf8}}code{{background:#0b1220;padding:2px 6px;border-radius:4px;color:#34d399}}</style></head>
<body><div class='card'><h2>NAS Storage Server: {html.escape(host)}</h2>
<p>Lab NIC (eth1): <code>{html.escape(iface_ip('eth1'))}</code> &middot; Storage: <code>{used_mb} MB / {total_mb} MB</code> &middot; Shares: <code>SMB :445 (/public, /office-docs, /backups)</code></p></div>
<div class='card'><h3>Shared Files</h3><table><tr><th>Share</th><th>Filename</th><th>Size</th></tr>{table}</table></div></body></html>""".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self.path.startswith("/upload/"):
            self.send_error(404, "Use POST /upload/<filename>")
            return
        fname = safe_name(self.path[len("/upload/"):])
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(min(length, 32 * 1024 * 1024))
        fpath = os.path.join(PUBLIC_DIR, fname)
        with open(fpath, "wb") as f:
            f.write(data)
        resp = f"Uploaded /public/{fname} ({len(data)} bytes)\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


if __name__ == "__main__":
    from http.server import ThreadingHTTPServer
    ThreadingHTTPServer(("0.0.0.0", 80), NasHandler).serve_forever()
"#;

/// Type alias for async `docker logs` result handoff between background worker and UI.
pub type DockerLogSlot = Arc<Mutex<Option<(u32, Result<String, String>)>>>;

type DockerContextBundle = (String, Vec<(&'static str, String)>);
type ImageOpHandles = (Arc<Mutex<VecDeque<String>>>, Arc<Mutex<Option<DockerImageOpResult>>>);

/// Returns `(dockerfile_content, extra_files)` for building a realistic Lab-ing default image.
pub fn build_default_docker_context_files(kind: NodeKind) -> Result<DockerContextBundle, String> {
    let mut extras: Vec<(&'static str, String)> = vec![("labing-tap-bridge.py", LABING_TAP_BRIDGE_PY.to_string())];
    match kind {
        NodeKind::Router => {
            extras.push((
                "entrypoint.sh",
                r#"#!/bin/sh
set -eu
mkdir -p /run/sshd /var/log/frr /run/frr
chown -R frr:frr /var/log/frr /run/frr /etc/frr 2>/dev/null || true
ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd || true

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

# Bring up L2 fabric TAP interfaces (ether1, ether2, ...)
python3 /usr/local/bin/labing-tap-bridge.py >/var/log/labing-bridge.log 2>&1 &
sleep 0.4

# Start real FRRouting daemons (zebra, bgpd, ospfd, isisd, staticd)
if [ -x /usr/lib/frr/frrinit.sh ]; then
    /usr/lib/frr/frrinit.sh start || true
else
    zebra -d -A 127.0.0.1 || true
    staticd -d -A 127.0.0.1 || true
    bgpd -d -A 127.0.0.1 || true
    ospfd -d -A 127.0.0.1 || true
fi

echo "[labing/frr-router] Ready — run 'vtysh' for Cisco-style BGP/OSPF/IS-IS CLI." >> /var/log/labing-bridge.log
exec tail -F /var/log/labing-bridge.log
"#
                .to_string(),
            ));
            let dockerfile = r#"FROM alpine:3.20
RUN apk add --no-cache \
      frr frr-pythontools iproute2 iptables ip6tables dnsmasq iputils \
      traceroute tcpdump iperf3 curl openssh-server python3 bash nano \
 && echo "root:frr" | chpasswd \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && sed -i 's/^bgpd=no/bgpd=yes/; s/^ospfd=no/ospfd=yes/; s/^ospf6d=no/ospf6d=yes/; s/^isisd=no/isisd=yes/; s/^ripd=no/ripd=yes/; s/^staticd=no/staticd=yes/' /etc/frr/daemons \
 && printf 'service integrated-vtysh-config\n' > /etc/frr/vtysh.conf \
 && printf 'export PS1="[frr@\\h \\W]\\$ "\n' > /etc/profile.d/labing.sh
COPY labing-tap-bridge.py /usr/local/bin/labing-tap-bridge.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/labing-tap-bridge.py /usr/local/bin/entrypoint.sh
EXPOSE 22 179
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
"#;
            Ok((dockerfile.to_string(), extras))
        }
        NodeKind::Switch => {
            extras.push((
                "entrypoint.sh",
                r#"#!/bin/sh
set -eu
mkdir -p /run/sshd /run/lldpd /var/log/frr /run/frr
ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd || true

# Bring up L2 fabric TAP interfaces (ether1..etherN)
python3 /usr/local/bin/labing-tap-bridge.py >/var/log/labing-bridge.log 2>&1 &
sleep 0.5

# Create VLAN-aware Linux bridge (br0) with STP and enslave all data ports
ip link add name br0 type bridge vlan_filtering 1 stp_state 1 2>/dev/null || true
OLD_IFS="$IFS"
IFS=","
for p in ${LABING_PORTS:-ether1}; do
    p_trim="$(echo "$p" | tr -d ' ')"
    if ip link show "$p_trim" >/dev/null 2>&1; then
        ip link set "$p_trim" master br0 2>/dev/null || true
        ip link set "$p_trim" up 2>/dev/null || true
    fi
done
IFS="$OLD_IFS"
ip link set br0 up 2>/dev/null || true

lldpd >/dev/null 2>&1 || true
echo "[labing/alpine-switch] Ready — VLAN-aware br0 active ('bridge vlan show', 'lldpctl', 'vtysh')." >> /var/log/labing-bridge.log
exec tail -F /var/log/labing-bridge.log
"#
                .to_string(),
            ));
            let dockerfile = r#"FROM alpine:3.20
RUN apk add --no-cache \
      iproute2 lldpd frr iputils tcpdump openssh-server python3 bash nano \
 && echo "root:switch" | chpasswd \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && printf 'export PS1="[sw@\\h \\W]\\$ "\n' > /etc/profile.d/labing.sh
COPY labing-tap-bridge.py /usr/local/bin/labing-tap-bridge.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/labing-tap-bridge.py /usr/local/bin/entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
"#;
            Ok((dockerfile.to_string(), extras))
        }
        NodeKind::Printer => {
            extras.push(("printer-web.py", PRINTER_WEB_PY.to_string()));
            extras.push((
                "entrypoint.sh",
                r#"#!/bin/sh
set -eu
mkdir -p /var/spool/lab-printer /run/sshd
ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd || true

# Bring up L2 fabric TAP interfaces (eth1, eth2, ...)
python3 /usr/local/bin/labing-tap-bridge.py >/var/log/labing-bridge.log 2>&1 &
sleep 0.4
if ip link show eth1 >/dev/null 2>&1; then
    udhcpc -i eth1 -b -q >/var/log/udhcpc-eth1.log 2>&1 || true
fi

# Start real CUPS/IPP daemon on :631
cupsd || true
sleep 0.5
lpadmin -p LabPrinter -E -v file:/var/spool/lab-printer/cups-output.prn 2>/dev/null || true
lpoptions -d LabPrinter 2>/dev/null || true

# Start real JetDirect TCP 9100 RAW spooler
socat -u TCP-LISTEN:9100,reuseaddr,fork SYSTEM:'cat > /var/spool/lab-printer/job-$(date +%Y%m%d-%H%M%S)-$$.txt' >/var/log/jetdirect9100.log 2>&1 &

# Start Printer Web Status UI on :80
exec python3 /usr/local/bin/printer-web.py
"#
                .to_string(),
            ));
            let dockerfile = r#"FROM alpine:3.20
RUN apk add --no-cache \
      cups cups-filters socat python3 iproute2 iputils curl netcat-openbsd \
      openssh-server bash \
 && echo "root:printer" | chpasswd \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && printf 'Listen 0.0.0.0:631\nBrowsing On\nWebInterface Yes\nFileDevice Yes\nDefaultAuthType Basic\n<Location />\n  Order allow,deny\n  Allow all\n</Location>\n<Location /admin>\n  Order allow,deny\n  Allow all\n</Location>\n' > /etc/cups/cupsd.conf \
 && mkdir -p /var/spool/lab-printer
COPY labing-tap-bridge.py /usr/local/bin/labing-tap-bridge.py
COPY printer-web.py /usr/local/bin/printer-web.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/labing-tap-bridge.py /usr/local/bin/printer-web.py /usr/local/bin/entrypoint.sh
EXPOSE 22 80 631 9100
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
"#;
            Ok((dockerfile.to_string(), extras))
        }
        NodeKind::Nas => {
            extras.push(("nas-web.py", NAS_WEB_PY.to_string()));
            extras.push((
                "smb.conf",
                r#"[global]
   workgroup = LABING
   server string = Lab-ing Docker NAS
   security = user
   map to guest = Bad User
   dns proxy = no
   server min protocol = SMB2

[public]
   path = /srv/nas/public
   browsable = yes
   writable = yes
   guest ok = yes
   read only = no
   force user = root

[office-docs]
   path = /srv/nas/office-docs
   browsable = yes
   writable = yes
   guest ok = yes
   read only = no
   force user = root

[backups]
   path = /srv/nas/backups
   browsable = yes
   writable = yes
   guest ok = yes
   read only = no
   force user = root
"#
                .to_string(),
            ));
            extras.push((
                "entrypoint.sh",
                r#"#!/bin/sh
set -eu
mkdir -p /srv/nas/public /srv/nas/office-docs /srv/nas/backups /run/sshd
chmod -R 0777 /srv/nas/public
if [ ! -f /srv/nas/public/README.txt ]; then
    printf "Lab-ing Docker NAS Ready\nShares: /public, /office-docs, /backups\nSMB Port: 445 | HTTP Upload: POST /upload/<filename>\n" > /srv/nas/public/README.txt
fi
ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd || true

python3 /usr/local/bin/labing-tap-bridge.py >/var/log/labing-bridge.log 2>&1 &
sleep 0.4
if ip link show eth1 >/dev/null 2>&1; then
    udhcpc -i eth1 -b -q >/var/log/udhcpc-eth1.log 2>&1 || true
fi

nmbd -D || true
smbd -D || true
exec python3 /usr/local/bin/nas-web.py
"#
                .to_string(),
            ));
            let dockerfile = r#"FROM alpine:3.20
RUN apk add --no-cache \
      samba samba-common-tools python3 iproute2 iputils curl openssh-server \
      rsync bash \
 && echo "root:nasadmin" | chpasswd \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && mkdir -p /srv/nas/public /srv/nas/office-docs /srv/nas/backups /etc/samba
COPY smb.conf /etc/samba/smb.conf
COPY labing-tap-bridge.py /usr/local/bin/labing-tap-bridge.py
COPY nas-web.py /usr/local/bin/nas-web.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/labing-tap-bridge.py /usr/local/bin/nas-web.py /usr/local/bin/entrypoint.sh
EXPOSE 22 80 445
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
"#;
            Ok((dockerfile.to_string(), extras))
        }
        NodeKind::Server => {
            extras.push((
                "stream-server.py",
                r#"#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class StreamHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def do_GET(self):
        mb = 100
        if "mb=" in self.path:
            try:
                raw = self.path.split("mb=", 1)[1].split("&", 1)[0]
                mb = max(1, min(4096, int(raw)))
            except Exception:
                mb = 100
        total = mb * 1024 * 1024
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(total))
        self.send_header("Content-Disposition", f'attachment; filename="labing-virtual-{mb}MB.bin"')
        self.end_headers()
        chunk = b"\x00" * 65536
        rem = total
        try:
            while rem > 0:
                n = min(rem, len(chunk))
                self.wfile.write(chunk[:n])
                rem -= n
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8081), StreamHandler).serve_forever()
"#
                .to_string(),
            ));
            extras.push((
                "entrypoint.sh",
                r#"#!/bin/sh
set -eu
mkdir -p /run/sshd /run/nginx /var/www/localhost/htdocs
ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd || true

python3 /usr/local/bin/labing-tap-bridge.py >/var/log/labing-bridge.log 2>&1 &
python3 /usr/local/bin/stream-server.py >/var/log/labing-stream.log 2>&1 &
sleep 0.4
if ip link show eth1 >/dev/null 2>&1; then
    udhcpc -i eth1 -b -q >/var/log/udhcpc-eth1.log 2>&1 || true
fi

HOST="$(hostname)"
cat > /var/www/localhost/htdocs/index.html <<EOF
<!doctype html><html><head><meta charset="utf-8"><title>${HOST} — Lab-ing Server</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:32px;max-width:760px;margin:auto}
.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px}code{color:#38bdf8}</style></head>
<body><div class="card"><h2>Lab-ing Docker Server: ${HOST}</h2>
<p>Nginx (:80), OpenSSH (:22), and Virtual Download Stream (<code>/test-download?mb=500</code>) are online. Lab interfaces (<code>eth1+</code>) are bridged to the Lab-ing L2 Fabric.</p></div></body></html>
EOF

exec nginx -g "daemon off;"
"#
                .to_string(),
            ));
            let dockerfile = r#"FROM alpine:3.20
RUN apk add --no-cache \
      nginx openssh-server dnsmasq python3 iproute2 iputils curl wget \
      tcpdump nmap iperf3 bind-tools netcat-openbsd bash \
 && echo "root:server" | chpasswd \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && printf 'server { listen 80 default_server; root /var/www/localhost/htdocs; index index.html; location /test-download { proxy_pass http://127.0.0.1:8081; proxy_buffering off; proxy_read_timeout 600s; } }\n' > /etc/nginx/http.d/default.conf
COPY labing-tap-bridge.py /usr/local/bin/labing-tap-bridge.py
COPY stream-server.py /usr/local/bin/stream-server.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/labing-tap-bridge.py /usr/local/bin/stream-server.py /usr/local/bin/entrypoint.sh
EXPOSE 22 80
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
"#;
            Ok((dockerfile.to_string(), extras))
        }
        NodeKind::Pc => {
            extras.push((
                "entrypoint.sh",
                r#"#!/bin/sh
set -eu
python3 /usr/local/bin/labing-tap-bridge.py >/var/log/labing-bridge.log 2>&1 &
sleep 0.4
if ip link show eth1 >/dev/null 2>&1; then
    udhcpc -i eth1 -b -q >/var/log/udhcpc-eth1.log 2>&1 || true
fi
exec tail -f /dev/null
"#
                .to_string(),
            ));
            let dockerfile = r#"FROM alpine:3.20
RUN apk add --no-cache \
      bash python3 iproute2 iputils traceroute mtr curl wget iperf3 \
      openssh-client bind-tools nmap tcpdump samba-client cups-client \
      netcat-openbsd nano jq \
 && echo "root:pc" | chpasswd \
 && printf 'export PS1="[\\u@\\h \\W]\\$ "\n' > /etc/profile.d/labing.sh
COPY labing-tap-bridge.py /usr/local/bin/labing-tap-bridge.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/labing-tap-bridge.py /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
"#;
            Ok((dockerfile.to_string(), extras))
        }
        other => Err(format!("No built-in Docker template for {}", other.label())),
    }
}

// =============================================================================
// 2. Host Docker Detection & Image Inventory
// =============================================================================

#[derive(Debug, Clone)]
pub struct HostDockerInfo {
    pub docker_bin: Option<PathBuf>,
    pub daemon_ready: bool,
    pub version_label: String,
    pub daemon_error: Option<String>,
    installed_refs: HashSet<String>,
    pub custom_images: Vec<String>,
    pub data_dir: PathBuf,
}

impl HostDockerInfo {
    pub fn detect(data_dir: PathBuf) -> Self {
        let docker_bin = find_binary("docker", &["/usr/bin/docker", "/usr/local/bin/docker"]);
        let custom_images = load_custom_docker_images(&data_dir);
        let mut info = Self {
            docker_bin,
            daemon_ready: false,
            version_label: "Not installed".to_string(),
            daemon_error: None,
            installed_refs: HashSet::new(),
            custom_images,
            data_dir,
        };
        info.refresh();
        info
    }

    pub fn register_custom_image(&mut self, image_ref: &str) {
        let norm = normalize_docker_ref(image_ref);
        if norm.is_empty() || norm.starts_with("labing/") {
            return;
        }
        if !self.custom_images.iter().any(|i| normalize_docker_ref(i) == norm) {
            self.custom_images.insert(0, norm);
            let _ = save_custom_docker_images(&self.data_dir, &self.custom_images);
        }
    }

    pub fn refresh(&mut self) {
        let Some(bin) = self.docker_bin.clone() else {
            self.daemon_ready = false;
            self.version_label = "Not installed".to_string();
            self.daemon_error = Some("Docker CLI not found in PATH.".to_string());
            self.installed_refs.clear();
            return;
        };

        let ver_out = Command::new(&bin)
            .args(["version", "--format", "{{.Server.Version}}"])
            .output();
        match ver_out {
            Ok(out) if out.status.success() => {
                let sv = String::from_utf8_lossy(&out.stdout).trim().to_string();
                self.daemon_ready = !sv.is_empty();
                self.version_label = if sv.is_empty() {
                    "Docker Ready".to_string()
                } else {
                    format!("Docker {sv}")
                };
                self.daemon_error = None;
            }
            Ok(out) => {
                self.daemon_ready = false;
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                self.version_label = "Daemon unreachable".to_string();
                self.daemon_error = Some(if err.is_empty() {
                    "Cannot connect to Docker daemon (start dockerd or add user to 'docker' group).".to_string()
                } else {
                    err.lines().next().unwrap_or("Docker daemon unavailable").to_string()
                });
                self.installed_refs.clear();
                return;
            }
            Err(e) => {
                self.daemon_ready = false;
                self.version_label = "Unavailable".to_string();
                self.daemon_error = Some(format!("Failed executing docker: {e}"));
                self.installed_refs.clear();
                return;
            }
        }

        // Refresh installed local Docker image tags (kept internal for Ready/Pull status checks)
        self.installed_refs.clear();
        if let Ok(out) = Command::new(&bin)
            .args(["images", "--format", "{{.Repository}}:{{.Tag}}"])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let repo_tag = line.trim();
                    if repo_tag.is_empty() || repo_tag.contains("<none>") {
                        continue;
                    }
                    self.installed_refs.insert(normalize_docker_ref(repo_tag));
                }
            }
        }
    }

    pub fn has_image(&self, image_ref: &str) -> bool {
        let normalized = normalize_docker_ref(image_ref);
        !normalized.is_empty() && self.installed_refs.contains(&normalized)
    }
}

fn load_custom_docker_images(data_dir: &Path) -> Vec<String> {
    let path = data_dir.join("custom_docker_images.yaml");
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_yaml::from_str::<Vec<String>>(&text).unwrap_or_default()
}

fn save_custom_docker_images(data_dir: &Path, imgs: &[String]) -> Result<(), String> {
    let yaml = serde_yaml::to_string(imgs).map_err(|e| e.to_string())?;
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let target = data_dir.join("custom_docker_images.yaml");
    let tmp = data_dir.join(format!("custom_docker_images.yaml.tmp.{}", std::process::id()));
    fs::write(&tmp, yaml).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

pub fn normalize_docker_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains(':') || trimmed.contains('@') {
        trimmed.to_string()
    } else {
        format!("{trimmed}:latest")
    }
}

/// Validates a user-supplied Docker image reference defensively before passing to `docker pull/run`.
pub fn validate_docker_image_ref(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("Docker image name cannot be empty.".to_string());
    }
    if s.len() > 200 {
        return Err("Docker image reference is too long.".to_string());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | ':' | '.' | '_' | '-' | '@'))
    {
        return Err("Docker image contains invalid characters.".to_string());
    }
    if s.starts_with('-') {
        return Err("Docker image name cannot start with '-'.".to_string());
    }
    Ok(normalize_docker_ref(s))
}

// =============================================================================
// 3. Non-Blocking Background Image Builder / Puller / Tar Importer
// =============================================================================

#[derive(Debug, Clone)]
pub struct DockerImageOpResult {
    pub success: bool,
    pub image_tag: Option<String>,
    pub message: String,
    pub target_kind: Option<NodeKind>,
}

pub struct AsyncDockerImageOp {
    pub active: bool,
    pub label: String,
    logs: Arc<Mutex<VecDeque<String>>>,
    done: Arc<Mutex<Option<DockerImageOpResult>>>,
}

impl Default for AsyncDockerImageOp {
    fn default() -> Self {
        Self {
            active: false,
            label: String::new(),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            done: Arc::new(Mutex::new(None)),
        }
    }
}

impl AsyncDockerImageOp {
    pub fn recent_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn poll(&mut self) -> Option<DockerImageOpResult> {
        if !self.active {
            return None;
        }
        let finished = self.done.lock().ok().and_then(|mut g| g.take());
        if finished.is_some() {
            self.active = false;
            self.label.clear();
        }
        finished
    }

    fn begin(&mut self, label: String) -> Result<ImageOpHandles, String> {
        if self.active {
            return Err(format!("Another Docker image task is running: {}", self.label));
        }
        self.active = true;
        self.label = label;
        if let Ok(mut q) = self.logs.lock() {
            q.clear();
        }
        if let Ok(mut d) = self.done.lock() {
            *d = None;
        }
        Ok((Arc::clone(&self.logs), Arc::clone(&self.done)))
    }

    pub fn start_build_default(
        &mut self,
        docker_bin: PathBuf,
        data_dir: PathBuf,
        kind: NodeKind,
    ) -> Result<(), String> {
        let profile = default_docker_profile_for(kind)
            .ok_or_else(|| format!("No default Docker image defined for {}", kind.label()))?;
        let (dockerfile, extras) = build_default_docker_context_files(kind)?;
        let ctx_dir = data_dir.join("docker/templates").join(profile.role_slug);
        fs::create_dir_all(&ctx_dir).map_err(|e| format!("Failed creating template dir: {e}"))?;
        fs::write(ctx_dir.join("Dockerfile"), dockerfile)
            .map_err(|e| format!("Failed writing Dockerfile: {e}"))?;
        for (fname, content) in extras {
            fs::write(ctx_dir.join(fname), content)
                .map_err(|e| format!("Failed writing template file {fname}: {e}"))?;
        }

        let tag = profile.image_tag.to_string();
        let (logs, done) = self.begin(format!("Building {tag}…"))?;
        thread::spawn(move || {
            let res = run_streaming_docker_cmd(
                &docker_bin,
                &["build", "-t", &tag, &ctx_dir.to_string_lossy()],
                &logs,
            );
            let final_res = match res {
                Ok(_) => DockerImageOpResult {
                    success: true,
                    image_tag: Some(tag.clone()),
                    message: format!("Built realistic default Docker image '{tag}'"),
                    target_kind: Some(kind),
                },
                Err(e) => DockerImageOpResult {
                    success: false,
                    image_tag: None,
                    message: format!("Build '{tag}' failed: {e}"),
                    target_kind: Some(kind),
                },
            };
            if let Ok(mut g) = done.lock() {
                *g = Some(final_res);
            }
        });
        Ok(())
    }

    pub fn start_pull(
        &mut self,
        docker_bin: PathBuf,
        raw_image: &str,
        target_kind: Option<NodeKind>,
    ) -> Result<(), String> {
        let image = validate_docker_image_ref(raw_image)?;
        let (logs, done) = self.begin(format!("Pulling {image}…"))?;
        thread::spawn(move || {
            let res = run_streaming_docker_cmd(&docker_bin, &["pull", &image], &logs);
            let final_res = match res {
                Ok(_) => DockerImageOpResult {
                    success: true,
                    image_tag: Some(image.clone()),
                    message: format!("Pulled Docker image '{image}'"),
                    target_kind,
                },
                Err(e) => DockerImageOpResult {
                    success: false,
                    image_tag: None,
                    message: format!("Pull '{image}' failed: {e}"),
                    target_kind,
                },
            };
            if let Ok(mut g) = done.lock() {
                *g = Some(final_res);
            }
        });
        Ok(())
    }

    pub fn start_import_tar(
        &mut self,
        docker_bin: PathBuf,
        tar_path: PathBuf,
        target_kind: Option<NodeKind>,
    ) -> Result<(), String> {
        if !tar_path.is_file() {
            return Err(format!("Archive file not found: {}", tar_path.display()));
        }
        let fname = tar_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image.tar")
            .to_string();
        let (logs, done) = self.begin(format!("Importing {fname}…"))?;
        thread::spawn(move || {
            let res = run_streaming_docker_cmd(
                &docker_bin,
                &["load", "-i", &tar_path.to_string_lossy()],
                &logs,
            );
            let final_res = match res {
                Ok(all_lines) => {
                    let loaded_tag = all_lines
                        .iter()
                        .rev()
                        .find_map(|l| l.strip_prefix("Loaded image:").map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty());
                    let msg = if let Some(ref tag) = loaded_tag {
                        format!("Imported Docker image '{tag}' from {fname}")
                    } else {
                        format!("Imported Docker archive '{fname}'")
                    };
                    DockerImageOpResult {
                        success: true,
                        image_tag: loaded_tag,
                        message: msg,
                        target_kind,
                    }
                }
                Err(e) => DockerImageOpResult {
                    success: false,
                    image_tag: None,
                    message: format!("Import '{fname}' failed: {e}"),
                    target_kind,
                },
            };
            if let Ok(mut g) = done.lock() {
                *g = Some(final_res);
            }
        });
        Ok(())
    }
}

fn run_streaming_docker_cmd(
    docker_bin: &Path,
    args: &[&str],
    logs: &Arc<Mutex<VecDeque<String>>>,
) -> Result<Vec<String>, String> {
    let mut child = Command::new(docker_bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed spawning docker: {e}"))?;

    let mut collected = Vec::new();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let logs_err = Arc::clone(logs);
    let err_handle = thread::spawn(move || {
        let mut errs = Vec::new();
        if let Some(se) = stderr {
            let reader = BufReader::new(se);
            for line in reader.lines().map_while(Result::ok) {
                let clean = line.trim().to_string();
                if !clean.is_empty() {
                    if let Ok(mut q) = logs_err.lock() {
                        if q.len() >= 120 {
                            q.pop_front();
                        }
                        q.push_back(clean.clone());
                    }
                    errs.push(clean);
                }
            }
        }
        errs
    });

    if let Some(so) = stdout {
        let reader = BufReader::new(so);
        for line in reader.lines().map_while(Result::ok) {
            let clean = line.trim().to_string();
            if !clean.is_empty() {
                if let Ok(mut q) = logs.lock() {
                    if q.len() >= 120 {
                        q.pop_front();
                    }
                    q.push_back(clean.clone());
                }
                collected.push(clean);
            }
        }
    }

    let err_lines = err_handle.join().unwrap_or_default();
    let status = child.wait().map_err(|e| format!("Failed waiting for docker: {e}"))?;
    if status.success() {
        Ok(collected)
    } else {
        let detail = err_lines
            .last()
            .or_else(|| collected.last())
            .cloned()
            .unwrap_or_else(|| format!("exit code {:?}", status.code()));
        Err(detail)
    }
}

// =============================================================================
// 4. Live Docker Container Runtime & L2 Fabric Relay
// =============================================================================

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LiveDockerInfo {
    pub node_id: u32,
    pub container_name: String,
    pub image: String,
    pub ssh_port: u16,
    pub web_port: u16,
    pub cpu_pct: f32,
    pub mem_used_mb: u32,
    pub mem_usage_label: String,
    pub started_at: Instant,
}

#[derive(Debug, Clone)]
pub struct DockerContainerStats {
    pub cpu_pct: f32,
    pub mem_used_mb: u32,
    pub mem_usage_label: String,
}

/// Parses a single `docker stats --no-stream --format "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"` line.
pub fn parse_docker_stats_line(line: &str) -> Option<(String, DockerContainerStats)> {
    let mut parts = line.split('\t');
    let name = parts.next()?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let cpu_raw = parts.next()?.trim().trim_end_matches('%');
    let cpu_pct = cpu_raw.parse::<f32>().unwrap_or(0.0).clamp(0.0, 1600.0);
    let mem_raw = parts.next().unwrap_or("").trim();
    let used_part = mem_raw.split('/').next().unwrap_or("").trim();
    let mem_used_mb = parse_docker_mem_to_mb(used_part);
    Some((
        name,
        DockerContainerStats {
            cpu_pct,
            mem_used_mb,
            mem_usage_label: mem_raw.to_string(),
        },
    ))
}

/// Parses Docker human-readable memory strings (e.g. `24.6MiB`, `1.2GiB`, `840KiB`, `18MB`) into MiB.
pub fn parse_docker_mem_to_mb(raw: &str) -> u32 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let val: f64 = s[..num_end].parse().unwrap_or(0.0);
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let unit = s[num_end..].trim().to_ascii_lowercase();
    let mb = match unit.as_str() {
        "gib" | "gb" | "g" => val * 1024.0,
        "mib" | "mb" | "m" => val,
        "kib" | "kb" | "k" => val / 1024.0,
        "b" => val / (1024.0 * 1024.0),
        _ => val,
    };
    (mb.round() as u32).max(1)
}

struct DockerConsoleSession {
    output: Arc<Mutex<VecDeque<String>>>,
    partial: Arc<Mutex<String>>,
    tx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    connected: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
}

impl DockerConsoleSession {
    fn spawn(docker_bin: PathBuf, container_name: String, node_name: String) -> Result<Self, String> {
        let mut child = Command::new(&docker_bin)
            .args(["exec", "-i", &container_name, "sh"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed starting docker exec shell: {e}"))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Failed capturing docker exec stdin".to_string())?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let output = Arc::new(Mutex::new(VecDeque::with_capacity(400)));
        let partial = Arc::new(Mutex::new(String::new()));
        let tx_queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
        let connected = Arc::new(AtomicBool::new(true));
        let stop_flag = Arc::new(AtomicBool::new(false));

        if let Ok(mut out) = output.lock() {
            out.push_back(format!(
                "[Lab-ing Docker Shell] Attached to {} ({})",
                node_name, container_name
            ));
        }

        // Stdout reader thread
        if let Some(mut so) = stdout {
            let out_c = Arc::clone(&output);
            let part_c = Arc::clone(&partial);
            let conn_c = Arc::clone(&connected);
            let stop_c = Arc::clone(&stop_flag);
            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut ansi = AnsiStripState::Normal;
                while !stop_c.load(Ordering::Relaxed) {
                    match so.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let (Ok(mut o), Ok(mut p)) = (out_c.lock(), part_c.lock()) {
                                strip_ansi_into_lines(&buf[..n], &mut ansi, &mut o, &mut p);
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                conn_c.store(false, Ordering::Relaxed);
            });
        }

        // Stderr reader thread
        if let Some(mut se) = stderr {
            let out_c = Arc::clone(&output);
            let part_c = Arc::clone(&partial);
            let stop_c = Arc::clone(&stop_flag);
            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut ansi = AnsiStripState::Normal;
                while !stop_c.load(Ordering::Relaxed) {
                    match se.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let (Ok(mut o), Ok(mut p)) = (out_c.lock(), part_c.lock()) {
                                strip_ansi_into_lines(&buf[..n], &mut ansi, &mut o, &mut p);
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            });
        }

        // Stdin writer + child reaper thread
        {
            let mut stdin_w = stdin;
            let tx_c = Arc::clone(&tx_queue);
            let conn_c = Arc::clone(&connected);
            let stop_c = Arc::clone(&stop_flag);
            thread::spawn(move || {
                while !stop_c.load(Ordering::Relaxed) && conn_c.load(Ordering::Relaxed) {
                    let pending: Vec<Vec<u8>> = tx_c
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .drain(..)
                        .collect();
                    if pending.is_empty() {
                        if let Ok(Some(_)) = child.try_wait() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(12));
                        continue;
                    }
                    for chunk in pending {
                        if stdin_w.write_all(&chunk).is_err() || stdin_w.flush().is_err() {
                            conn_c.store(false, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                conn_c.store(false, Ordering::Relaxed);
            });
        }

        Ok(Self {
            output,
            partial,
            tx_queue,
            connected,
            stop_flag,
        })
    }

    fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.connected.store(false, Ordering::Relaxed);
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    fn lines_snapshot(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .output
            .lock()
            .map(|o| o.iter().cloned().collect())
            .unwrap_or_default();
        if let Ok(p) = self.partial.lock() {
            if !p.is_empty() {
                lines.push(p.clone());
            }
        }
        lines
    }
}

struct RunningContainer {
    info: LiveDockerInfo,
    sock_dir: PathBuf,
    stop_flag: Arc<AtomicBool>,
    relay_handles: Vec<JoinHandle<()>>,
}

pub struct DockerRuntimeManager {
    pub host: HostDockerInfo,
    pub image_op: AsyncDockerImageOp,
    containers: HashMap<u32, RunningContainer>,
    consoles: HashMap<u32, DockerConsoleSession>,
    account_name: String,
    last_poll: Instant,
    last_stats_spawn: Instant,
    stats_in_flight: Arc<AtomicBool>,
    stats_cache: Arc<Mutex<HashMap<String, DockerContainerStats>>>,
}

impl DockerRuntimeManager {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            host: HostDockerInfo::detect(data_dir),
            image_op: AsyncDockerImageOp::default(),
            containers: HashMap::new(),
            consoles: HashMap::new(),
            account_name: "default".to_string(),
            last_poll: Instant::now() - Duration::from_secs(10),
            last_stats_spawn: Instant::now() - Duration::from_secs(10),
            stats_in_flight: Arc::new(AtomicBool::new(false)),
            stats_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn set_account(&mut self, account: &str) {
        self.account_name = if account.trim().is_empty() {
            "default".to_string()
        } else {
            account.trim().to_string()
        };
    }

    pub fn running_count(&self) -> usize {
        self.containers.len()
    }

    pub fn running_node_ids(&self) -> Vec<u32> {
        self.containers.keys().copied().collect()
    }

    pub fn is_running(&self, node_id: u32) -> bool {
        self.containers.contains_key(&node_id)
    }

    pub fn container_info(&self, node_id: u32) -> Option<&LiveDockerInfo> {
        self.containers.get(&node_id).map(|c| &c.info)
    }

    fn docker_lab_dir(&self, lab_id: &str) -> PathBuf {
        self.host
            .data_dir
            .join("docker/labs")
            .join(sanitize_path_component(&self.account_name))
            .join(sanitize_path_component(lab_id))
    }

    pub fn container_name_for(&self, lab_id: &str, node_id: u32) -> String {
        let acc = sanitize_path_component(&self.account_name).to_lowercase();
        let lid = sanitize_path_component(lab_id).to_lowercase();
        format!("labing-{acc}-{lid}-n{node_id}")
    }

    pub fn start_node(
        &mut self,
        lab: &Lab,
        node: &Node,
        fabric: Arc<Mutex<FabricShared>>,
        fabric_started_at: Instant,
    ) -> Result<String, String> {
        if !node.is_docker_node() {
            return Err(format!("{} is not configured for Docker mode.", node.name));
        }
        if self.containers.contains_key(&node.id) {
            return Ok(format!("{} container is already running", node.name));
        }
        let docker_bin = self
            .host
            .docker_bin
            .clone()
            .ok_or_else(|| "Docker CLI was not found on this machine.".to_string())?;
        if !self.host.daemon_ready {
            self.host.refresh();
            if !self.host.daemon_ready {
                return Err(self
                    .host
                    .daemon_error
                    .clone()
                    .unwrap_or_else(|| "Docker daemon is not running.".to_string()));
            }
        }

        let raw_img = node
            .docker_image
            .as_deref()
            .ok_or_else(|| "No Docker image configured on this node.".to_string())?;
        let image = validate_docker_image_ref(raw_img)?;
        if !self.host.has_image(&image) {
            self.host.refresh();
            if !self.host.has_image(&image) {
                return Err(format!(
                    "Docker image '{image}' is not installed locally yet. Build or Pull it in Device Images / Add Device."
                ));
            }
        }

        let lab_dir = self.docker_lab_dir(&lab.id);
        let sock_dir = lab_dir.join(format!("sock-{}", node.id));
        let data_dir = lab_dir.join(format!("data-{}", node.id));
        fs::create_dir_all(&sock_dir).map_err(|e| format!("Failed creating docker sock dir: {e}"))?;
        fs::create_dir_all(&data_dir).map_err(|e| format!("Failed creating docker data dir: {e}"))?;
        let _ = fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o777));

        // Always write labing-tap-bridge.py into sock_dir so even 3rd-party images can bridge L2!
        let bridge_py_path = sock_dir.join("labing-tap-bridge.py");
        fs::write(&bridge_py_path, LABING_TAP_BRIDGE_PY)
            .map_err(|e| format!("Failed writing tap bridge script: {e}"))?;
        let _ = fs::set_permissions(&bridge_py_path, fs::Permissions::from_mode(0o755));

        let ztp_needed = crate::infra::ztp::has_ztp_payload(node);
        if ztp_needed {
            let ztp_path = sock_dir.join("ztp-init.sh");
            let script = crate::infra::ztp::build_linux_ztp_script(node);
            let _ = fs::write(&ztp_path, script);
            let _ = fs::set_permissions(&ztp_path, fs::Permissions::from_mode(0o755));
        }

        let cname = self.container_name_for(&lab.id, node.id);
        // Defensively remove any leftover container with the same name
        let _ = Command::new(&docker_bin)
            .args(["rm", "-f", &cname])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        // Spawn L2 fabric relays + Unix-Stream <-> UDP shims for every canvas port
        let data_ports = node.interfaces.len().min(16);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let mut relay_handles = Vec::with_capacity(data_ports * 2);
        for port_idx in 0..data_ports {
            let sock_path = sock_dir.join(format!("p{port_idx}.sock"));
            let _ = fs::remove_file(&sock_path);
            if let Some(h) = spawn_fabric_port_relay(
                node.id,
                port_idx,
                Arc::clone(&fabric),
                Arc::clone(&stop_flag),
                fabric_started_at,
            ) {
                relay_handles.push(h);
            }
            if let Some(h) = spawn_docker_unix_udp_bridge(
                node.id,
                port_idx,
                sock_path,
                Arc::clone(&stop_flag),
            ) {
                relay_handles.push(h);
            }
        }

        let args = build_docker_run_args(node, &cname, &image, &sock_dir, &data_dir);
        let out = Command::new(&docker_bin)
            .args(&args)
            .output()
            .map_err(|e| {
                stop_flag.store(true, Ordering::Relaxed);
                for h in relay_handles.drain(..) {
                    let _ = h.join();
                }
                format!("Failed launching docker container: {e}")
            })?;

        if !out.status.success() {
            stop_flag.store(true, Ordering::Relaxed);
            for h in relay_handles.drain(..) {
                let _ = h.join();
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("docker run failed: {stderr}"));
        }

        // For non-Lab-ing third-party images (e.g. nginx:alpine / ubuntu), best-effort start L2 TAP bridge via exec
        if !image.to_lowercase().starts_with("labing/") {
            let _ = Command::new(&docker_bin)
                .args([
                    "exec",
                    "-d",
                    &cname,
                    "sh",
                    "-c",
                    "command -v python3 >/dev/null 2>&1 && python3 /run/labing/labing-tap-bridge.py >/tmp/labing-bridge.log 2>&1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }

        // Auto-apply Zero-Touch Provisioning script inside the freshly started container
        if ztp_needed {
            let bin_c = docker_bin.clone();
            let cname_c = cname.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(900));
                let _ = Command::new(&bin_c)
                    .args(["exec", &cname_c, "sh", "/run/labing/ztp-init.sh"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            });
        }

        let base = node.management_port();
        let info = LiveDockerInfo {
            node_id: node.id,
            container_name: cname,
            image: image.clone(),
            ssh_port: base + 1,
            web_port: base + 2,
            cpu_pct: 0.0,
            mem_used_mb: 0,
            mem_usage_label: String::new(),
            started_at: Instant::now(),
        };
        self.containers.insert(
            node.id,
            RunningContainer {
                info,
                sock_dir,
                stop_flag,
                relay_handles,
            },
        );

        Ok(format!(
            "Started Docker {} ({}) — double-click to open shell",
            node.name, image
        ))
    }

    pub fn stop_node(&mut self, node_id: u32) -> String {
        self.close_console_session(node_id);
        let Some(rc) = self.containers.remove(&node_id) else {
            return "Container is already stopped".to_string();
        };
        if let Some(bin) = &self.host.docker_bin {
            let _ = Command::new(bin)
                .args(["rm", "-f", &rc.info.container_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        rc.stop_flag.store(true, Ordering::Relaxed);
        for h in rc.relay_handles {
            let _ = h.join();
        }
        for port_idx in 0..8 {
            let _ = fs::remove_file(rc.sock_dir.join(format!("p{port_idx}.sock")));
        }
        format!("Stopped Docker container {}", rc.info.container_name)
    }

    pub fn stop_all(&mut self) {
        let ids: Vec<u32> = self.containers.keys().copied().collect();
        for id in ids {
            self.stop_node(id);
        }
    }

    pub fn wipe_node_data(&mut self, lab_id: &str, node_id: u32) -> Result<String, String> {
        if self.containers.contains_key(&node_id) {
            self.stop_node(node_id);
        }
        let lab_dir = self.docker_lab_dir(lab_id);
        let data_dir = lab_dir.join(format!("data-{node_id}"));
        if data_dir.is_dir() {
            fs::remove_dir_all(&data_dir).map_err(|e| format!("Failed clearing container data: {e}"))?;
        }
        let sock_dir = lab_dir.join(format!("sock-{node_id}"));
        if sock_dir.is_dir() {
            let _ = fs::remove_dir_all(&sock_dir);
        }
        Ok("Reset Docker container persistent storage — next start begins clean".to_string())
    }

    pub fn poll_containers(&mut self, lab: &mut Lab) {
        if self.containers.is_empty() {
            return;
        }

        // Apply latest non-blocking CPU/RAM stats snapshot immediately into LiveDockerInfo & Lab nodes
        if let Ok(cache) = self.stats_cache.lock() {
            for (&nid, rc) in &mut self.containers {
                if let Some(st) = cache.get(&rc.info.container_name) {
                    rc.info.cpu_pct = st.cpu_pct;
                    rc.info.mem_used_mb = st.mem_used_mb;
                    rc.info.mem_usage_label = st.mem_usage_label.clone();
                    if let Some(n) = lab.node_mut(nid) {
                        n.cpu_pct = st.cpu_pct;
                        n.mem_used_mb = st.mem_used_mb;
                    }
                }
            }
        }

        // Trigger async `docker stats --no-stream` every ~2.5s without blocking UI thread
        if self.last_stats_spawn.elapsed() >= Duration::from_millis(2500)
            && !self.stats_in_flight.load(Ordering::Relaxed)
        {
            if let Some(bin) = self.host.docker_bin.clone() {
                let names: Vec<String> = self
                    .containers
                    .values()
                    .map(|rc| rc.info.container_name.clone())
                    .collect();
                if !names.is_empty() {
                    self.last_stats_spawn = Instant::now();
                    self.stats_in_flight.store(true, Ordering::Relaxed);
                    let flag = Arc::clone(&self.stats_in_flight);
                    let cache = Arc::clone(&self.stats_cache);
                    thread::spawn(move || {
                        let mut cmd = Command::new(&bin);
                        cmd.args([
                            "stats",
                            "--no-stream",
                            "--format",
                            "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}",
                        ]);
                        for n in &names {
                            cmd.arg(n);
                        }
                        if let Ok(out) = cmd.output() {
                            if out.status.success() {
                                let mut parsed = HashMap::new();
                                for line in String::from_utf8_lossy(&out.stdout).lines() {
                                    if let Some((cname, st)) = parse_docker_stats_line(line) {
                                        parsed.insert(cname, st);
                                    }
                                }
                                if let Ok(mut guard) = cache.lock() {
                                    *guard = parsed;
                                }
                            }
                        }
                        flag.store(false, Ordering::Relaxed);
                    });
                }
            }
        }

        if self.last_poll.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_poll = Instant::now();
        let Some(bin) = self.host.docker_bin.clone() else {
            return;
        };
        let Ok(out) = Command::new(&bin)
            .args([
                "ps",
                "--filter",
                "label=labing.managed=1",
                "--format",
                "{{.Names}}",
            ])
            .output()
        else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let running_names: HashSet<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();

        let exited: Vec<u32> = self
            .containers
            .iter()
            .filter(|(_, rc)| !running_names.contains(&rc.info.container_name))
            .map(|(&nid, _)| nid)
            .collect();

        for (&nid, rc) in &self.containers {
            if !exited.contains(&nid) {
                if let Some(n) = lab.node_mut(nid) {
                    n.state = NodeState::Running;
                    if rc.info.mem_used_mb > 0 {
                        n.mem_used_mb = rc.info.mem_used_mb;
                        n.cpu_pct = rc.info.cpu_pct;
                    }
                }
            }
        }
        for nid in exited {
            self.stop_node(nid);
            if let Some(n) = lab.node_mut(nid) {
                n.state = NodeState::Stopped;
                n.cpu_pct = 0.0;
                n.mem_used_mb = 0;
            }
        }
    }

    /// Spawns a non-blocking `docker logs --tail <tail>` read into `slot` so the UI never freezes.
    pub fn fetch_container_logs_async(
        &self,
        node_id: u32,
        tail: usize,
        slot: DockerLogSlot,
    ) -> Result<(), String> {
        let rc = self
            .containers
            .get(&node_id)
            .ok_or_else(|| "Container is not running.".to_string())?;
        let docker_bin = self
            .host
            .docker_bin
            .clone()
            .ok_or_else(|| "Docker CLI not found.".to_string())?;
        let cname = rc.info.container_name.clone();
        let tail_str = tail.clamp(10, 300).to_string();
        thread::spawn(move || {
            let res = match Command::new(&docker_bin)
                .args(["logs", "--tail", &tail_str, &cname])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let mut combined = String::new();
                    if !stdout.trim().is_empty() {
                        combined.push_str(stdout.trim_end());
                    }
                    if !stderr.trim().is_empty() {
                        if !combined.is_empty() {
                            combined.push('\n');
                        }
                        combined.push_str(stderr.trim_end());
                    }
                    if combined.is_empty() {
                        Ok("(container produced no stdout/stderr output yet)".to_string())
                    } else {
                        Ok(combined)
                    }
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    Err(if err.is_empty() {
                        "Failed to read container logs.".to_string()
                    } else {
                        err
                    })
                }
                Err(e) => Err(format!("Failed running docker logs: {e}")),
            };
            if let Ok(mut g) = slot.lock() {
                *g = Some((node_id, res));
            }
        });
        Ok(())
    }

    /// Ensures an interactive in-app `docker exec -i` shell session is attached for `node_id`.
    pub fn ensure_console_session(&mut self, node_id: u32, node_name: &str) -> Result<(), String> {
        if self
            .consoles
            .get(&node_id)
            .is_some_and(DockerConsoleSession::is_connected)
        {
            return Ok(());
        }
        let rc = self
            .containers
            .get(&node_id)
            .ok_or_else(|| format!("{node_name} Docker container is not running."))?;
        let docker_bin = self
            .host
            .docker_bin
            .clone()
            .ok_or_else(|| "Docker CLI not found.".to_string())?;
        let session = DockerConsoleSession::spawn(
            docker_bin,
            rc.info.container_name.clone(),
            node_name.to_string(),
        )?;
        if let Some(old) = self.consoles.insert(node_id, session) {
            old.stop();
        }
        Ok(())
    }

    pub fn console_lines_snapshot(&self, node_id: u32) -> Option<(bool, Vec<String>)> {
        let s = self.consoles.get(&node_id)?;
        Some((s.is_connected(), s.lines_snapshot()))
    }

    pub fn send_console_command(
        &mut self,
        node_id: u32,
        node_name: &str,
        cmd: &str,
    ) -> Result<(), String> {
        self.ensure_console_session(node_id, node_name)?;
        if let Some(sess) = self.consoles.get(&node_id) {
            if !cmd.is_empty() {
                if let Ok(mut out) = sess.output.lock() {
                    out.push_back(format!("$ {cmd}"));
                    while out.len() > 500 {
                        out.pop_front();
                    }
                }
            }
            if let Ok(mut q) = sess.tx_queue.lock() {
                q.push_back(format!("{cmd}\n").into_bytes());
            }
        }
        Ok(())
    }

    pub fn send_console_bytes(&self, node_id: u32, bytes: &[u8]) -> Result<(), String> {
        let sess = self
            .consoles
            .get(&node_id)
            .ok_or_else(|| "Docker console session is not attached.".to_string())?;
        if let Ok(mut q) = sess.tx_queue.lock() {
            q.push_back(bytes.to_vec());
        }
        Ok(())
    }

    pub fn clear_console_output(&self, node_id: u32) {
        if let Some(sess) = self.consoles.get(&node_id) {
            if let Ok(mut out) = sess.output.lock() {
                out.clear();
            }
            if let Ok(mut part) = sess.partial.lock() {
                part.clear();
            }
        }
    }

    pub fn close_console_session(&mut self, node_id: u32) {
        if let Some(sess) = self.consoles.remove(&node_id) {
            sess.stop();
        }
    }

    /// Runs a single bounded `docker exec <cname> sh -c <cmd>` synchronously (intended for
    /// background ZTP injection and Real-Mode Auto-Grading threads).
    pub fn exec_command_capture(
        docker_bin: &Path,
        container_name: &str,
        sh_cmd: &str,
        timeout: Duration,
    ) -> Result<(i32, String), String> {
        let mut child = Command::new(docker_bin)
            .args(["exec", container_name, "sh", "-c", sh_cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed spawning docker exec: {e}"))?;

        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("Command timed out".to_string());
                    }
                    thread::sleep(Duration::from_millis(30));
                }
                Err(e) => return Err(format!("Failed waiting for docker exec: {e}")),
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("Failed reading docker exec output: {e}"))?;
        let code = out.status.code().unwrap_or(-1);
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.trim().is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&err);
        }
        Ok((code, text.trim().to_string()))
    }

    /// Writes the latest Zero-Touch Provisioning script into a running container's `/run/labing`
    /// bind mount and executes it asynchronously via `docker exec`.
    pub fn push_ztp_now(&self, node: &Node) -> Result<String, String> {
        let rc = self
            .containers
            .get(&node.id)
            .ok_or_else(|| format!("{} container is not running.", node.name))?;
        let docker_bin = self
            .host
            .docker_bin
            .clone()
            .ok_or_else(|| "Docker CLI not found.".to_string())?;
        let ztp_path = rc.sock_dir.join("ztp-init.sh");
        let script = crate::infra::ztp::build_linux_ztp_script(node);
        fs::write(&ztp_path, script).map_err(|e| format!("Failed writing ZTP script: {e}"))?;
        let _ = fs::set_permissions(&ztp_path, fs::Permissions::from_mode(0o755));
        let cname = rc.info.container_name.clone();
        thread::spawn(move || {
            let _ = Command::new(&docker_bin)
                .args(["exec", &cname, "sh", "/run/labing/ztp-init.sh"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
        Ok(format!(
            "Pushed ZTP config to Docker container {} (/run/labing/ztp-init.sh)",
            node.name
        ))
    }

    pub fn open_native_terminal(
        &self,
        node_name: &str,
        node_id: u32,
        detected_terminal: Option<&str>,
        detected_shell: &str,
    ) -> Result<String, String> {
        let rc = self
            .containers
            .get(&node_id)
            .ok_or_else(|| format!("{node_name} Docker container is not running. Start it first."))?;
        let docker_bin = self
            .host
            .docker_bin
            .as_ref()
            .ok_or_else(|| "Docker CLI not found.".to_string())?;
        let term = detected_terminal
            .ok_or_else(|| "No terminal emulator found (install gnome-terminal or xterm).".to_string())?;

        let safe_name = sanitize_path_component(node_name);
        let cname = &rc.info.container_name;
        let title = format!("Lab-ing Docker Shell — {safe_name} ({})", rc.info.image);
        let img_low = rc.info.image.to_lowercase();
        let cli_tip = if img_low.contains("ceos") || img_low.contains("arista") {
            "Arista cEOS: type 'Cli' then 'enable' for EOS CLI\\n"
        } else if img_low.contains("frr") {
            "FRRouting: type 'vtysh' for Cisco-style BGP / OSPF / IS-IS CLI\\n"
        } else {
            ""
        };
        let inner_cmd = format!(
            "printf '\\033[1;36mLab-ing Docker Console -> {safe_name} ({})\\033[0m\\n{cli_tip}'; \
             '{}' exec -it '{cname}' sh -c 'if command -v bash >/dev/null 2>&1; then exec bash -l; else exec sh; fi'; \
             printf '\\nContainer shell exited. Press Enter to close... '; read _dummy",
            rc.info.image,
            docker_bin.display()
        );
        launch_terminal_emulator(term, detected_shell, &title, &inner_cmd)?;
        Ok(format!("Opened Docker shell for {node_name} in {term}"))
    }
}

impl Drop for DockerRuntimeManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Builds the full `docker run ...` argument vector for a Lab-ing container node.
pub fn build_docker_run_args(
    node: &Node,
    container_name: &str,
    image: &str,
    sock_dir: &Path,
    data_dir: &Path,
) -> Vec<String> {
    let hostname = sanitize_path_component(&node.name).to_lowercase();
    let ram_mb = node.ram_mb.max(64);
    let cpus = node.cpus.max(1);
    let ports_csv: String = node
        .interfaces
        .iter()
        .take(16)
        .map(|i| i.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let macs_csv: String = node
        .interfaces
        .iter()
        .take(16)
        .map(|i| i.mac.as_str())
        .collect::<Vec<_>>()
        .join(",");

    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--name".into(),
        container_name.into(),
        "--hostname".into(),
        hostname,
        "--label".into(),
        "labing.managed=1".into(),
        "--label".into(),
        format!("labing.node_id={}", node.id),
        "--memory".into(),
        format!("{ram_mb}m"),
        "--cpus".into(),
        cpus.to_string(),
        "--cap-add".into(),
        "NET_ADMIN".into(),
        "--device".into(),
        "/dev/net/tun:/dev/net/tun".into(),
        "-e".into(),
        format!("LABING_PORTS={ports_csv}"),
        "-e".into(),
        format!("LABING_MACS={macs_csv}"),
        "-e".into(),
        format!("LABING_NODE_NAME={}", sanitize_path_component(&node.name)),
        "-v".into(),
        format!("{}:/run/labing", sock_dir.display()),
    ];

    // Mount persistent host storage for stateful devices (NAS / Printer spool)
    match node.kind {
        NodeKind::Nas => {
            args.push("-v".into());
            args.push(format!("{}:/srv/nas", data_dir.display()));
        }
        NodeKind::Printer => {
            args.push("-v".into());
            args.push(format!("{}:/var/spool/lab-printer", data_dir.display()));
        }
        _ => {}
    }

    // Enable kernel IP forwarding for Router / Switch containers
    if matches!(node.kind, NodeKind::Router | NodeKind::Switch) {
        args.extend(["--sysctl".into(), "net.ipv4.ip_forward=1".into()]);
    }

    // Forward localhost management & service ports cleanly
    if let Some(op) = node.office_vm_ports() {
        match node.kind {
            NodeKind::Printer => {
                args.extend([
                    "-p".into(),
                    format!("127.0.0.1:{}:22", op.ssh),
                    "-p".into(),
                    format!("127.0.0.1:{}:631", op.web),
                    "-p".into(),
                    format!("127.0.0.1:{}:9100", op.service_primary),
                    "-p".into(),
                    format!("127.0.0.1:{}:80", op.service_secondary),
                ]);
            }
            NodeKind::Nas => {
                args.extend([
                    "-p".into(),
                    format!("127.0.0.1:{}:22", op.ssh),
                    "-p".into(),
                    format!("127.0.0.1:{}:80", op.web),
                    "-p".into(),
                    format!("127.0.0.1:{}:445", op.service_primary),
                ]);
            }
            _ => {
                args.extend([
                    "-p".into(),
                    format!("127.0.0.1:{}:22", op.ssh),
                    "-p".into(),
                    format!("127.0.0.1:{}:80", op.web),
                ]);
            }
        }
    } else if matches!(node.kind, NodeKind::Server | NodeKind::Router | NodeKind::Switch) {
        let base = node.management_port();
        args.extend(["-p".into(), format!("127.0.0.1:{}:22", base + 1)]);
        if node.kind == NodeKind::Server {
            args.extend(["-p".into(), format!("127.0.0.1:{}:80", base + 2)]);
        }
    }

    // Keep bare third-party base images (alpine/ubuntu) alive if they default to an interactive shell
    let img_low = image.to_lowercase();
    let needs_keepalive = img_low.starts_with("alpine")
        || img_low.starts_with("ubuntu")
        || img_low.starts_with("debian")
        || img_low.starts_with("busybox")
        || img_low.starts_with("nicolaka/netshoot");
    if needs_keepalive {
        args.push("-t".into());
        args.push("-i".into());
    }

    args.push(image.to_string());
    args
}

/// Host-side bridge connecting a Docker container's Unix stream socket (`/run/labing/p<idx>.sock`)
/// to Lab-ing's localhost UDP fabric ports (`vm_udp_port` <-> `fabric_udp_port`).
fn spawn_docker_unix_udp_bridge(
    node_id: u32,
    port_idx: usize,
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let vm_port = vm_udp_port(node_id, port_idx);
    let fab_port = fabric_udp_port(node_id, port_idx);

    let udp = match UdpSocket::bind(("127.0.0.1", vm_port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[lab-ing docker] failed binding UDP 127.0.0.1:{vm_port}: {e}");
            return None;
        }
    };
    let _ = udp.set_nonblocking(true);

    let _ = fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[lab-ing docker] failed binding unix {}: {e}", sock_path.display());
            return None;
        }
    };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));
    let _ = listener.set_nonblocking(true);

    let handle = thread::spawn(move || {
        let mut client: Option<UnixStream> = None;
        let mut rx_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut udp_buf = [0u8; 9216];
        let mut read_tmp = [0u8; 4096];

        while !stop.load(Ordering::Relaxed) {
            let mut did_work = false;

            // Accept incoming container bridge connection (replaces any previous stale stream)
            if let Ok((stream, _)) = listener.accept() {
                let _ = stream.set_nonblocking(true);
                client = Some(stream);
                rx_buf.clear();
                did_work = true;
            }

            // 1. Container -> VirtualFabric (Unix stream length-prefixed frame -> UDP fabric_port)
            let mut drop_client = false;
            if let Some(stream) = client.as_mut() {
                match stream.read(&mut read_tmp) {
                    Ok(0) => {
                        drop_client = true;
                    }
                    Ok(n) => {
                        did_work = true;
                        rx_buf.extend_from_slice(&read_tmp[..n]);
                        while rx_buf.len() >= 2 {
                            let flen = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
                            if flen == 0 || flen > 9216 {
                                drop_client = true;
                                break;
                            }
                            if rx_buf.len() < 2 + flen {
                                break;
                            }
                            let frame = &rx_buf[2..2 + flen];
                            let _ = udp.send_to(frame, ("127.0.0.1", fab_port));
                            rx_buf.drain(..2 + flen);
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        drop_client = true;
                    }
                }
            }
            if drop_client {
                client = None;
                rx_buf.clear();
            }

            // 2. VirtualFabric -> Container (UDP vm_port -> Unix stream length-prefixed frame)
            while let Ok((len, _)) = udp.recv_from(&mut udp_buf) {
                did_work = true;
                if (14..=9216).contains(&len) {
                    if let Some(stream) = client.as_mut() {
                        let hdr = (len as u16).to_be_bytes();
                        if stream.write_all(&hdr).is_err() || stream.write_all(&udp_buf[..len]).is_err() {
                            client = None;
                            rx_buf.clear();
                            break;
                        }
                    }
                }
            }

            if !did_work {
                thread::sleep(Duration::from_millis(4));
            }
        }
        let _ = fs::remove_file(&sock_path);
    });

    Some(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_image_validation_and_normalization() {
        assert_eq!(validate_docker_image_ref("alpine").unwrap(), "alpine:latest");
        assert_eq!(
            validate_docker_image_ref("labing/printer:latest").unwrap(),
            "labing/printer:latest"
        );
        assert_eq!(
            validate_docker_image_ref("ghcr.io/org/app:v1.2").unwrap(),
            "ghcr.io/org/app:v1.2"
        );
        assert!(validate_docker_image_ref("").is_err());
        assert!(validate_docker_image_ref("-badflag").is_err());
        assert!(validate_docker_image_ref("alpine; rm -rf /").is_err());
    }

    #[test]
    fn default_docker_templates_cover_printer_nas_server_pc() {
        for kind in [NodeKind::Printer, NodeKind::Nas, NodeKind::Server, NodeKind::Pc] {
            let prof = default_docker_profile_for(kind).expect("default profile must exist");
            let (dockerfile, extras) =
                build_default_docker_context_files(kind).expect("template files must build");
            assert!(dockerfile.contains("FROM alpine:"));
            assert!(dockerfile.contains("labing-tap-bridge.py"));
            assert!(extras.iter().any(|(name, _)| *name == "labing-tap-bridge.py"));
            assert!(extras.iter().any(|(name, _)| *name == "entrypoint.sh"));
            match kind {
                NodeKind::Printer => {
                    assert_eq!(prof.image_tag, "labing/printer:latest");
                    assert!(dockerfile.contains("cups"));
                    assert!(dockerfile.contains("9100"));
                }
                NodeKind::Nas => {
                    assert_eq!(prof.image_tag, "labing/nas:latest");
                    assert!(dockerfile.contains("samba"));
                    assert!(dockerfile.contains("445"));
                }
                NodeKind::Server => {
                    assert_eq!(prof.image_tag, "labing/server:latest");
                    assert!(dockerfile.contains("nginx"));
                }
                NodeKind::Pc => {
                    assert_eq!(prof.image_tag, "labing/pc:latest");
                    assert!(dockerfile.contains("smbclient") || dockerfile.contains("samba-client"));
                }
                _ => {}
            }
        }
    }

    #[test]
    fn build_docker_run_args_forwards_service_ports_and_volumes() {
        let mut prt = Node::new(15, "PRT-DK".into(), NodeKind::Printer, 0.0, 0.0, 1);
        prt.docker_image = Some("labing/printer:latest".into());
        let args = build_docker_run_args(
            &prt,
            "labing-test-n15",
            "labing/printer:latest",
            Path::new("/tmp/sock-15"),
            Path::new("/tmp/data-15"),
        );
        assert!(args.iter().any(|a| a == "NET_ADMIN"));
        assert!(args.iter().any(|a| a == "/dev/net/tun:/dev/net/tun"));
        assert!(args.iter().any(|a| a.ends_with(":631")));
        assert!(args.iter().any(|a| a.ends_with(":9100")));
        assert!(args.iter().any(|a| a.ends_with(":/var/spool/lab-printer")));

        let mut nas = Node::new(16, "NAS-DK".into(), NodeKind::Nas, 0.0, 0.0, 2);
        nas.docker_image = Some("labing/nas:latest".into());
        let nas_args = build_docker_run_args(
            &nas,
            "labing-test-n16",
            "labing/nas:latest",
            Path::new("/tmp/sock-16"),
            Path::new("/tmp/data-16"),
        );
        assert!(nas_args.iter().any(|a| a.ends_with(":445")));
        assert!(nas_args.iter().any(|a| a.ends_with(":/srv/nas")));
        assert!(nas_args.iter().any(|a| a.contains("LABING_PORTS=eth1,eth2")));
    }

    #[test]
    fn docker_stats_parser_handles_units_and_cpu_percent() {
        let (name, st) = parse_docker_stats_line("labing-admin-lab1-n5\t3.45%\t28.4MiB / 128MiB")
            .expect("valid stats line");
        assert_eq!(name, "labing-admin-lab1-n5");
        assert!((st.cpu_pct - 3.45).abs() < 0.01);
        assert_eq!(st.mem_used_mb, 28);
        assert_eq!(st.mem_usage_label, "28.4MiB / 128MiB");

        assert_eq!(parse_docker_mem_to_mb("1.5GiB"), 1536);
        assert_eq!(parse_docker_mem_to_mb("64.2MB"), 64);
        assert_eq!(parse_docker_mem_to_mb("800KiB"), 1);
        assert_eq!(parse_docker_mem_to_mb("0B"), 0);
        assert!(parse_docker_stats_line("   ").is_none());
    }

    #[test]
    fn default_docker_templates_cover_frr_router_and_alpine_switch() {
        let r_prof = default_docker_profile_for(NodeKind::Router).expect("FRR router default profile");
        assert_eq!(r_prof.image_tag, "labing/frr-router:latest");
        let (r_df, r_ex) = build_default_docker_context_files(NodeKind::Router).unwrap();
        assert!(r_df.contains("frr"));
        assert!(r_df.contains("bgpd=yes"));
        assert!(r_ex.iter().any(|(n, c)| *n == "entrypoint.sh" && c.contains("ip_forward=1")));

        let sw_prof = default_docker_profile_for(NodeKind::Switch).expect("Alpine switch default profile");
        assert_eq!(sw_prof.image_tag, "labing/alpine-switch:latest");
        let (sw_df, sw_ex) = build_default_docker_context_files(NodeKind::Switch).unwrap();
        assert!(sw_df.contains("lldpd"));
        assert!(sw_ex.iter().any(|(n, c)| *n == "entrypoint.sh" && c.contains("vlan_filtering 1")));

        let mut rtr = Node::new(20, "R-FRR".into(), NodeKind::Router, 0.0, 0.0, 12);
        rtr.docker_image = Some("labing/frr-router:latest".into());
        let args = build_docker_run_args(
            &rtr,
            "labing-test-n20",
            "labing/frr-router:latest",
            Path::new("/tmp/sock-20"),
            Path::new("/tmp/data-20"),
        );
        assert!(args.iter().any(|a| a == "net.ipv4.ip_forward=1"));
        assert!(args.iter().any(|a| a.contains("ether12")), "Router Docker should pass up to 16 ports");
        assert!(args.iter().any(|a| a.ends_with(":22")), "Router Docker should forward SSH port");
    }
}
