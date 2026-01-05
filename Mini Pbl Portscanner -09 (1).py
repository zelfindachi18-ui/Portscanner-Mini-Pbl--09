#!/usr/bin/env python3

import tkinter as tk
import socket
import threading
import queue
import subprocess
import re
import os
from datetime import datetime

# Folder utama untuk simpan hasil di Documents
FOLDER_HASIL = os.path.expanduser("~/Documents/hasil_scan")
os.makedirs(FOLDER_HASIL, exist_ok=True)

# --- GLOBAL SCAN STATE ---
scanning = False
result_queue = None
open_ports = []
scan_log_path = ""
ip_target = ""

# ==================== FUNGSI UTAMA ====================

def ping_domain():
    domain = domain_entry.get().strip()
    if not domain:
        suggestion_label.config(text="Masukkan domain untuk ping.", fg="red")
        return
    try:
        result = subprocess.run(['ping', '-c', '1', domain], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
            if ip_match:
                ip = ip_match.group(1)
                ip_entry.delete(0, tk.END)
                ip_entry.insert(0, ip)
                suggestion_label.config(text=f"IP untuk {domain}: {ip}", fg="green")
            else:
                suggestion_label.config(text="Gagal ekstrak IP dari ping.", fg="red")
        else:
            suggestion_label.config(text="Ping gagal. Periksa domain.", fg="red")
    except Exception as e:
        suggestion_label.config(text=f"Error ping: {str(e)}", fg="red")

def log_open_port(port):
    """Simpan port terbuka ke file sementara (thread-safe)"""
    try:
        with open(os.path.join(scan_log_path, "open_ports.txt"), "a") as f:
            f.write(f"{port}\n")
    except Exception:
        pass

def update_gui():
    """Update GUI secara aman dari thread"""
    global scanning
    if not scanning:
        return
    try:
        while True:
            port = result_queue.get_nowait()
            open_ports.append(port)
            port_list.insert(tk.END, f"Port {port} terbuka\n")
            port_list.see(tk.END)
            log_open_port(port)
    except queue.Empty:
        pass
    root.after(50, update_gui)

def finalize_scan():
    """Simpan laporan akhir setelah scan selesai"""
    global scanning, ip_target
    # Ambil sisa port dari antrian
    try:
        while True:
            port = result_queue.get_nowait()
            open_ports.append(port)
            port_list.insert(tk.END, f"Port {port} terbuka\n")
            log_open_port(port)
    except queue.Empty:
        pass

    scanning = False
    suggestion_text.delete(1.0, tk.END)

    # === Simpan ke folder lokal (scan_results) ===
    report_path = os.path.join(scan_log_path, "report.txt")
    with open(report_path, "w") as f:
        f.write(f"Laporan Port Scan\n")
        f.write(f"Target IP: {ip_target}\n")
        f.write(f"Waktu Scan: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Port Terbuka: {len(open_ports)}\n")
        f.write("=" * 40 + "\n")
        if open_ports:
            for port in sorted(open_ports):
                text, color = check_vulnerability(port, True)
                f.write(f"Port {port}: {text}\n")
                suggestion_text.insert(tk.END, f"Port {port}: {text}\n\n", color)
        else:
            f.write("Tidak ada port terbuka ditemukan.\n")
            suggestion_text.insert(tk.END, "Tidak ada port terbuka ditemukan.", "green")

    # === Penyimpanan hasil scanning ke ~/Documents/hasil_scan/ ===
    try:
        name_file = f"scan_{ip_target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        full_path = os.path.join(FOLDER_HASIL, name_file)
        with open(full_path, "w") as f:
            f.write(f"Laporan Port Scan\n")
            f.write(f"Target IP: {ip_target}\n")
            f.write(f"Waktu Scan: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Port Terbuka: {len(open_ports)}\n")
            f.write("=" * 40 + "\n")
            if open_ports:
                for port in sorted(open_ports):
                    text, _ = check_vulnerability(port, True)
                    f.write(f"Port {port}: {text}\n")
            else:
                f.write("Tidak ada port terbuka ditemukan.\n")
        print(f"Hasil scan disimpan di: {full_path}")
    except Exception as e:
        print(f"Gagal simpan ke Documents: {e}")

    suggestion_label.config(text=f"Scan selesai. Hasil disimpan di ~/Documents/hasil_scan/", fg="green")

def check_vulnerability(port, is_open=True):
    """Berikan saran keamanan untuk port tertentu"""
    if not is_open:
        return "Tertutup.", "gray"
    vulns = {
    21: ("Ganti FTP dengan SFTP atau FTPS. FTP mengirim password tanpa enkripsi.", "red"),
    22: ("Gunakan kunci SSH, matikan login pakai password, dan batasi akses hanya dari IP yang dikenal.", "yellow"),
    23: ("Telnet sangat tidak aman. Ganti dengan SSH (port 22).", "red"),
    25: ("Pastikan SMTP tidak jadi open relay. Aktifkan enkripsi (STARTTLS).", "orange"),
    80: ("Layanan web di port ini rentan serangan (XSS, SQLi). Pastikan aplikasi sudah diperbarui.", "red"),
    139: ("Port SMB ini sering diserang (seperti WannaCry). Nonaktifkan SMBv1 dan blokir dari internet.", "red"),
    443: ("Pastikan sertifikat SSL valid dan tidak pakai enkripsi lemah (seperti TLS 1.0).", "orange"),
    1433: ("Jangan pernah biarkan database SQL Server terbuka ke internet. Bind ke localhost saja.", "red"),
    3306: ("MySQL tidak boleh diakses dari luar tanpa proteksi. Gunakan password kuat dan firewall.", "orange"),
    3389: ("RDP sangat sering kena brute-force. Gunakan VPN atau batasi akses berdasarkan IP.", "yellow"),
    5432: ("PostgreSQL sama seperti MySQL — jangan di-expose ke internet. Aktifkan autentikasi.", "red"),
    6379: ("Redis tanpa password sangat berbahaya. Bind ke ip  dan aktifkan password.", "red"),
    8080: ("Biasanya dipakai untuk aplikasi web. Pastikan tidak ada bug keamanan dan redirect ke HTTPS.", "red"),
    }
    return vulns.get(port, ("Pastikan konfigurasi keamanan sudah sesuai.", "green"))

def scan_worker(start, end, ip, timeout, q):
    """Fungsi worker untuk scanning port"""
    for port in range(start, end + 1):
        if not scanning:  # Hentikan jika scanning dibatalkan
            return
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                q.put(port)
            s.close()
        except:
            pass

def scan_ports():
    """Mulai proses scanning"""
    global result_queue, open_ports, scanning, scan_log_path, ip_target
    ip = ip_entry.get().strip()
    if not ip:
        suggestion_label.config(text="Masukkan alamat IP.", fg="red")
        return
    try:
        socket.inet_aton(ip)
    except socket.error:
        suggestion_label.config(text="Alamat IP tidak valid.", fg="red")
        return

    try:
        start_port = int(start_entry.get())
        end_port = int(end_entry.get())
        num_threads = int(thread_entry.get())
        timeout = float(timeout_entry.get())
        if not (1 <= start_port <= 65535) or not (1 <= end_port <= 65535) or start_port > end_port:
            suggestion_label.config(text="Rentang port harus 1–65535.", fg="red")
            return
        if not (1 <= num_threads <= 500):
            suggestion_label.config(text="Jumlah thread harus 1–500.", fg="red")
            return
        if not (0.01 <= timeout <= 5):
            suggestion_label.config(text="Timeout harus 0.01–5 detik.", fg="red")
            return
    except ValueError:
        suggestion_label.config(text="Masukkan angka yang valid.", fg="red")
        return

    # Reset UI dan persiapan
    port_list.delete(1.0, tk.END)
    suggestion_text.delete(1.0, tk.END)
    open_ports = []
    result_queue = queue.Queue()
    scanning = True
    ip_target = ip

    safe_ip = ip.replace(":", "_").replace("/", "_")
    scan_log_path = os.path.join("scan_results", safe_ip)
    os.makedirs(scan_log_path, exist_ok=True)
    open(os.path.join(scan_log_path, "open_ports.txt"), "w").close()

    suggestion_label.config(text=f"Memindai {ip} ({start_port}-{end_port})... Hanya port terbuka yang ditampilkan.", fg="cyan")

    total_ports = end_port - start_port + 1
    ports_per_thread = max(1, total_ports // num_threads)

    threads = []
    for i in range(num_threads):
        thread_start = start_port + i * ports_per_thread
        thread_end = end_port if i == num_threads - 1 else thread_start + ports_per_thread - 1
        if thread_start > end_port:
            break
        t = threading.Thread(target=scan_worker, args=(thread_start, thread_end, ip, timeout, result_queue), daemon=True)
        threads.append(t)
        t.start()

    # Mulai pembaruan GUI
    root.after(50, update_gui)

    # Tunggu semua thread selesai
    def wait_for_threads():
        for t in threads:
            t.join()
        root.after(0, finalize_scan)

    threading.Thread(target=wait_for_threads, daemon=True).start()

# ================= GUI =================
root = tk.Tk()
root.title("Cyber Port Scanner PBL - 09")
root.geometry("800x400")
root.configure(bg="#1e1e1e")
root.resizable(False, False)

FONT = ("Segoe UI", 12)

def focus_next(event):
    event.widget.tk_focusNext().focus()
    return "break"

def entry(parent, w=10):
    return tk.Entry(
        parent, width=w, bg="#2b2b2b", fg="white",
        insertbackground="white", relief="flat", bd=0,highlightthickness=0, font=FONT
    )

def ping_and_focus(event):
    ping_domain()
    event.widget.tk_focusNext().focus()
    return "break"

main = tk.Frame(root, bg="#1e1e1e")
main.pack(fill="both", expand=True, padx=30, pady=20)

# ===== LEFT =====
left = tk.Frame(main, bg="#1e1e1e")
left.pack(side="left", fill="y", padx=(0,20))

tk.Label(left, text="Domain", fg="white", bg="#1e1e1e").pack(anchor="w")
domain_entry = entry(left, 29)
domain_entry.pack(pady=6)
domain_entry.bind("<Return>", ping_and_focus)

tk.Label(left, text="IP Address", fg="white", bg="#1e1e1e").pack(anchor="w")
ip_entry = entry(left, 29)
ip_entry.pack(pady=6)
ip_entry.bind("<Return>", focus_next)

row1 = tk.Frame(left, bg="#1e1e1e")
row1.pack(pady=10)
tk.Label(row1, text="Start      ", fg="white", bg="#1e1e1e").pack(side="left")
start_entry = entry(row1, 6)
start_entry.insert(0, "1")
start_entry.pack(side="left", padx=6)
start_entry.bind("<Return>", focus_next)

tk.Label(row1, text="End       ", fg="white", bg="#1e1e1e").pack(side="left")
end_entry = entry(row1, 6)
end_entry.insert(0, "1024")
end_entry.pack(side="left", padx=6)
end_entry.bind("<Return>", focus_next)

row2 = tk.Frame(left, bg="#1e1e1e")
row2.pack(pady=10)
tk.Label(row2, text="Threads", fg="white", bg="#1e1e1e").pack(side="left")
thread_entry = entry(row2, 6)
thread_entry.insert(0, "100")
thread_entry.pack(side="left", padx=6)
thread_entry.bind("<Return>", focus_next)

tk.Label(row2, text="Timeout", fg="white", bg="#1e1e1e").pack(side="left")
timeout_entry = entry(row2, 6)
timeout_entry.insert(0, "0.1")
timeout_entry.pack(side="left", padx=6)
timeout_entry.bind("<Return>", focus_next)

tk.Button(
    left, text="SCAN PORTS",
    command=scan_ports,
    bg="#b00000", fg="white",
    relief="flat", height=1
).pack(fill="x", pady=20)

suggestion_label = tk.Label(
    left,
    text="ready",
    bg="#1e1e1e",
    fg="#aaaaaa",
    font=("Segoe UI",7)
)
suggestion_label.pack(anchor="w",pady=(0.10))
# ===== RIGHT (SIMETRIS) =====
right = tk.Frame(main, bg="#1e1e1e")
right.pack(side="right", fill="both", expand=True)

box_style = {
    "bg": "#2b2b2b",
    "fg": "white",
    "insertbackground": "white",
    "font": ("Consolas", 10),
    "relief": "flat",
    "bd": 0,
    "highlightthickness":0
}

tk.Label(right, text="Hasil Scan", fg="white", bg="#1e1e1e").pack(anchor="w")
port_list = tk.Text(right, height=10, **box_style)
port_list.pack(fill="both", expand=True, pady=(0,10))

tk.Label(right, text="Saran", fg="white", bg="#1e1e1e").pack(anchor="w")
suggestion_text = tk.Text(right, height=10, **box_style)
suggestion_text.pack(fill="both", expand=True)
suggestion_text.tag_config("red", foreground="#ff4C4C")
suggestion_text.tag_config("yellow", foreground="#f1c40f")
suggestion_text.tag_config("orange", foreground="#e67e22")
suggestion_text.tag_config("green", foreground="#2ecc71")
suggestion_text.tag_config("gray", foreground="#aaaaaa")

domain_entry.focus_set()
print("Melakukan Scanning Kerentanan Port")
root.mainloop()
print("Anda telah keluar dalam Proses scanning, Periksa kembali file jika sudah tersimpan..")


