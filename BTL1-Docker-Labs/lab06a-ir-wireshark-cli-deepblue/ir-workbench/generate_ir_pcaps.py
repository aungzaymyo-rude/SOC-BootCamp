import os
import io
import zipfile
import hashlib
from datetime import datetime, timezone
from scapy.all import Ether, ARP, IP, TCP, Raw, wrpcap

OUT = "/evidence"
os.makedirs(OUT, exist_ok=True)

MAC_ATK = "08:00:27:aa:bb:01"
MAC_VIC = "08:00:27:cc:dd:02"
MAC_FTP = "08:00:27:ee:ff:03"


def ts(year, month, day, hour, minute, second):
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp()


def make_tcp_stream(src_ip, dst_ip, sport, dport, src_mac, dst_mac, exchanges, start_ts):
    """Build a valid TCP 3-way handshake + sequenced payload exchange + FIN teardown for clean Wireshark stream reassembly."""
    pkts = []
    t = start_ts
    c_seq = 1000
    s_seq = 5000

    # 3-way handshake
    p_syn = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="S", seq=c_seq)
    p_syn.time = t; t += 0.02; pkts.append(p_syn); c_seq += 1

    p_sa = Ether(src=dst_mac, dst=src_mac) / IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq)
    p_sa.time = t; t += 0.02; pkts.append(p_sa); s_seq += 1

    p_ack = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq)
    p_ack.time = t; t += 0.05; pkts.append(p_ack)

    for direction, data, delta in exchanges:
        t += delta
        raw_bytes = data if isinstance(data, bytes) else data.encode("utf-8")
        # Split large payloads into <= 1400-byte MSS chunks so Wireshark reassembles cleanly
        for i in range(0, len(raw_bytes), 1400):
            chunk = raw_bytes[i:i + 1400]
            if direction == "C":
                p = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq, ack=s_seq) / Raw(load=chunk)
                p.time = t; t += 0.01; pkts.append(p); c_seq += len(chunk)
                ack = Ether(src=dst_mac, dst=src_mac) / IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="A", seq=s_seq, ack=c_seq)
                ack.time = t; t += 0.01; pkts.append(ack)
            else:
                p = Ether(src=dst_mac, dst=src_mac) / IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq, ack=c_seq) / Raw(load=chunk)
                p.time = t; t += 0.01; pkts.append(p); s_seq += len(chunk)
                ack = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq)
                ack.time = t; t += 0.01; pkts.append(ack)

    # Clean FIN teardown
    p_fin1 = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=c_seq, ack=s_seq)
    p_fin1.time = t + 0.05; pkts.append(p_fin1); c_seq += 1
    p_fin2 = Ether(src=dst_mac, dst=src_mac) / IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="FA", seq=s_seq, ack=c_seq)
    p_fin2.time = t + 0.07; pkts.append(p_fin2); s_seq += 1
    p_fin3 = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq)
    p_fin3.time = t + 0.09; pkts.append(p_fin3)
    return pkts


def build_pcap_1_recon_ftp_http():
    pkts = []
    t = ts(2026, 11, 12, 10, 0, 0)
    # 1. ARP host discovery sweep from 192.168.56.1
    for last_octet in range(2, 22):
        p = Ether(src=MAC_ATK, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=MAC_ATK, psrc="192.168.56.1", pdst=f"192.168.56.{last_octet}")
        p.time = t; t += 0.05; pkts.append(p)
        if last_octet == 11:
            r = Ether(src=MAC_VIC, dst=MAC_ATK) / ARP(op=2, hwsrc=MAC_VIC, psrc="192.168.56.11", hwdst=MAC_ATK, pdst="192.168.56.1")
            r.time = t; t += 0.05; pkts.append(r)

    # 2. TCP SYN port scan against 192.168.56.11 (classic 2-packet Conversations signature!)
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 5900, 8080, 8443]
    for idx, port in enumerate(scan_ports):
        sport = 41000 + idx
        syn = Ether(src=MAC_ATK, dst=MAC_VIC) / IP(src="192.168.56.1", dst="192.168.56.11") / TCP(sport=sport, dport=port, flags="S", seq=100 + idx)
        syn.time = t; t += 0.03; pkts.append(syn)
        flags = "SA" if port in (21, 22, 80) else "RA"
        rep = Ether(src=MAC_VIC, dst=MAC_ATK) / IP(src="192.168.56.11", dst="192.168.56.1") / TCP(sport=port, dport=sport, flags=flags, seq=200, ack=101 + idx)
        rep.time = t; t += 0.03; pkts.append(rep)

    # 3. FTP Anonymous login probe showing Pure-FTPd max-users banner & password IEUser@
    pkts += make_tcp_stream(
        "192.168.56.1", "192.168.56.11", 45210, 21, MAC_ATK, MAC_VIC,
        [
            ("S", "220---------- Welcome to Pure-FTPd [privsep] ----------\r\n220-You are user number 1 of 50 allowed.\r\n220 Local time is now 10:00.\r\n", 0.1),
            ("C", "USER anonymous\r\n", 0.2),
            ("S", "331 User anonymous OK. Password required\r\n", 0.1),
            ("C", "PASS IEUser@\r\n", 0.2),
            ("S", "530 Login authentication failed\r\n", 0.1),
            ("C", "QUIT\r\n", 0.1),
        ],
        t + 1.0,
    )

    # 4. HTTP GET /robots.txt 404 exposing Apache/2.4.38 (Debian)
    body404 = (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<html><head><title>404 Not Found</title></head><body>\n"
        "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>\n"
        "<hr><address>Apache/2.4.38 (Debian) Server at 192.168.56.11 Port 80</address>\n"
        "</body></html>\n"
    )
    http_resp = (
        f"HTTP/1.1 404 Not Found\r\n"
        f"Server: Apache/2.4.38 (Debian)\r\n"
        f"Content-Type: text/html; charset=iso-8859-1\r\n"
        f"Content-Length: {len(body404)}\r\n"
        f"Connection: close\r\n\r\n"
        + body404
    )
    pkts += make_tcp_stream(
        "192.168.56.1", "192.168.56.11", 45290, 80, MAC_ATK, MAC_VIC,
        [
            ("C", "GET /robots.txt HTTP/1.1\r\nHost: 192.168.56.11\r\nUser-Agent: Nmap Scripting Engine\r\nAccept: */*\r\n\r\n", 0.1),
            ("S", http_resp, 0.2),
        ],
        t + 4.0,
    )

    out_file = os.path.join(OUT, "PCAP_01_Recon_and_FTP.pcap")
    wrpcap(out_file, pkts)
    print(f"[+] Wrote {out_file} ({len(pkts)} packets)", flush=True)


def build_pcap_2_http_zip_download():
    # Build a REAL ZIP archive in memory containing a benign mock binary ("hashcat_sim.bin")
    inner_bin = b"BTL1_IR_LAB_MOCK_TOOL_BINARY_HASHCAT_SIMULATION_v6.2\n" * 40
    inner_md5 = hashlib.md5(inner_bin).hexdigest()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hashcat_sim.bin", inner_bin)
    zip_bytes = buf.getvalue()
    zip_md5 = hashlib.md5(zip_bytes).hexdigest()

    http_req = (
        b"GET /deployment/cr4ckx0r/cr4ckx0r.zip HTTP/1.1\r\n"
        b"Host: 192.168.56.1\r\n"
        b"User-Agent: curl/7.68.0\r\n"
        b"Accept: */*\r\n\r\n"
    )
    http_hdr = (
        f"HTTP/1.0 200 OK\r\n"
        f"Server: SimpleHTTP/0.6 Python/3.5.4\r\n"
        f"Content-Type: application/zip\r\n"
        f"Content-Length: {len(zip_bytes)}\r\n\r\n"
    ).encode("utf-8")

    pkts = make_tcp_stream(
        "192.168.56.11", "192.168.56.1", 36806, 80, MAC_VIC, MAC_ATK,
        [
            ("C", http_req, 0.1),
            ("S", http_hdr + zip_bytes, 0.2),
        ],
        ts(2026, 11, 12, 11, 20, 0),
    )

    out_file = os.path.join(OUT, "PCAP_02_HTTP_Payload_Download.pcap")
    wrpcap(out_file, pkts)
    with open(os.path.join(OUT, "PCAP_02_HASH_VERIFY.txt"), "w") as f:
        f.write(f"Export via Wireshark -> File -> Export Objects -> HTTP -> cr4ckx0r.zip\n")
        f.write(f"cr4ckx0r.zip MD5    : {zip_md5}\n")
        f.write(f"hashcat_sim.bin MD5 : {inner_md5}\n")
    print(f"[+] Wrote {out_file} ({len(pkts)} packets, ZIP MD5={zip_md5})", flush=True)


def build_pcap_3_ftp_bruteforce_exfil():
    pkts = []
    base_t = ts(2026, 11, 12, 14, 51, 15)
    bad_passwords = ["123456", "password", "admin", "qwerty", "letmein", "dragon"]

    # Failed dictionary attempts
    for i, pw in enumerate(bad_passwords):
        pkts += make_tcp_stream(
            "192.168.56.1", "192.168.56.118", 52000 + i, 21, MAC_ATK, MAC_FTP,
            [
                ("S", "220 (vsFTPd 3.0.3)\r\n", 0.1),
                ("C", "USER chris\r\n", 0.2),
                ("S", "331 Please specify the password.\r\n", 0.1),
                ("C", f"PASS {pw}\r\n", 0.2),
                ("S", "530 Login incorrect.\r\n", 0.1),
            ],
            base_t + i * 5.0,
        )

    # Successful login + RETR password.backup
    pkts += make_tcp_stream(
        "192.168.56.1", "192.168.56.118", 52099, 21, MAC_ATK, MAC_FTP,
        [
            ("S", "220 (vsFTPd 3.0.3)\r\n", 0.1),
            ("C", "USER chris\r\n", 0.5),
            ("S", "331 Please specify the password.\r\n", 0.2),
            ("C", "PASS naruto\r\n", 0.5),
            ("S", "230 Login successful.\r\n", 0.2),
            ("C", "TYPE I\r\n", 1.0),
            ("S", "200 Switching to Binary mode.\r\n", 0.2),
            ("C", "RETR password.backup\r\n", 3.0),
            ("S", "150 Opening BINARY mode data connection for password.backup (56 bytes).\r\n", 0.2),
            ("S", "226 Transfer complete.\r\n", 0.5),
            ("C", "QUIT\r\n", 0.5),
        ],
        base_t + 36.0,
    )

    out_file = os.path.join(OUT, "PCAP_03_FTP_Bruteforce_Exfil.pcap")
    wrpcap(out_file, pkts)
    print(f"[+] Wrote {out_file} ({len(pkts)} packets)", flush=True)


def main():
    build_pcap_1_recon_ftp_http()
    build_pcap_2_http_zip_download()
    build_pcap_3_ftp_bruteforce_exfil()
    print("[+] All 3 Wireshark PCAP investigation labs ready!", flush=True)


if __name__ == "__main__":
    main()
