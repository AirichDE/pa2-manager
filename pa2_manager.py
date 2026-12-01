#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PA2 Manager — Auto-Discovery + Modding-Toolkit fuer dbx DriveRack PA2

Findet PA2-Geraete automatisch im Netzwerk (wie die DriveRack-PA2-App),
ohne manuelle IP. Bietet pro Geraet: SSH freischalten, Backup, Splash
tauschen, NAND-Gesundheit pruefen, Reboot.

Discovery = ARP-Scan nach Harman-OUI 00:0F:D7 + Verifikation ueber den
FTP-Banner (QNXNTO-ftpd). Kein Update-Check, kein Daten-Sharing, keine
Telemetrie — rein lokal.

Zugangsdaten (ab Werk / aus RE):
  FTP  : pa2ftp / ftpadmin@123   (chroot auf /mnt/nandfs/pa2ftp)
  root : root   / admin@123      (Telnet Port 23, voller Zugriff)

Start:  python pa2_manager.py        (GUI)
        python pa2_manager.py scan    (CLI-Discovery)
"""
from __future__ import annotations
import socket, subprocess, re, threading, ftplib, io, os, sys, time, struct
from concurrent.futures import ThreadPoolExecutor

NOWIN = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0  # kein aufblitzendes CMD-Fenster
DEVICE_LOCK = threading.RLock()  # nur EINE Verbindung gleichzeitig (Gerät hat wenige Slots)
def serialized(fn):            # Decorator: Gerätezugriff serialisieren
    def wrap(*a, **k):
        with DEVICE_LOCK:
            return fn(*a, **k)
    return wrap
OUI = "00:0f:d7"              # Harman / dbx
FTP_USER, FTP_PASS = "pa2ftp", "ftpadmin@123"
ROOT_USER, ROOT_PASS = "root", "admin@123"
SPLASH_W, SPLASH_H = 128, 44
SPLASH_BYTES = (SPLASH_W // 8) * SPLASH_H          # 704
SPLASH_OFFSETS = {8961963: 0x5CE891, 9024712: 0x5DCF10}
REMOTE_CTRL = "/mnt/nandfs/usr/PA2_Controller"

# --------------------------------------------------------------------------
# Low-level: Telnet (root) — eigener Mini-Client mit IAC-Aushandlung
# --------------------------------------------------------------------------
def telnet_run(ip, cmds, settle=1.4, wait_marker=None, max_wait=180.0):
    """Loggt sich als root ein, fuehrt Befehle aus, liefert die Ausgabe.
    wait_marker: wenn gesetzt, wird nach dem letzten Befehl gepumpt, bis der
    Marker in der Ausgabe erscheint (oder max_wait erreicht ist) — fuer lange
    Kopiervorgaenge."""
    s = socket.create_connection((ip, 23), timeout=6)
    s.settimeout(0.4)
    buf = bytearray()
    def pump(secs):
        end = time.time() + secs
        while time.time() < end:
            try:
                chunk = s.recv(4096)
                if not chunk: break
                i = 0
                while i < len(chunk):
                    b = chunk[i]
                    if b == 255 and i + 2 < len(chunk):      # IAC
                        cmd, opt = chunk[i+1], chunk[i+2]
                        resp = 252 if cmd == 253 else 254 if cmd in (251, 252) else 252
                        try: s.sendall(bytes([255, resp, opt]))
                        except OSError: pass
                        i += 3
                    else:
                        buf.append(b); i += 1
            except socket.timeout:
                time.sleep(0.1)
    pump(1.2)
    s.sendall((ROOT_USER + "\r\n").encode()); pump(0.9)
    s.sendall((ROOT_PASS + "\r\n").encode()); pump(1.5)
    start = len(buf)
    for c in cmds:
        s.sendall((c + "\r\n").encode()); pump(settle)
    if wait_marker:
        end = time.time() + max_wait
        while time.time() < end and wait_marker not in bytes(buf[start:]).decode("latin1", "replace"):
            pump(1.0)
    try: s.sendall(b"exit\r\n")
    except OSError: pass
    s.close()
    return bytes(buf[start:]).decode("latin1", "replace")

def _ftp_download_dir(f, remote, local, log=print):
    """Laedt ein FTP-Verzeichnis rekursiv (relativ zum aktuellen chroot)."""
    os.makedirs(local, exist_ok=True)
    try: f.cwd(remote)
    except ftplib.error_perm:
        return
    entries = []
    try: entries = f.nlst()
    except ftplib.error_perm: entries = []
    for name in entries:
        if name in (".", ".."): continue
        is_dir = False
        try:
            cur = f.pwd(); f.cwd(name); f.cwd(cur); is_dir = True
        except ftplib.error_perm:
            is_dir = False
        if is_dir:
            _ftp_download_dir(f, name, os.path.join(local, name), log)
        else:
            try:
                with open(os.path.join(local, name), "wb") as fh:
                    f.retrbinary("RETR " + name, fh.write)
                log(f"  {remote}/{name}")
            except Exception as e:
                log(f"  Fehler {name}: {e}")
    f.cwd("..")

# --------------------------------------------------------------------------
# Low-level: FTP (pa2ftp, chroot auf /mnt/nandfs/pa2ftp)
# --------------------------------------------------------------------------
def ftp_connect(ip, retries=5):
    """FTP-Login mit Retry — der QNX-ftpd hat wenige Slots und weist
    gelegentlich kurz ab (EOFError), bis ein alter Slot frei wird."""
    last = None
    for i in range(retries):
        try:
            f = ftplib.FTP(); f.connect(ip, 21, timeout=8); f.login(FTP_USER, FTP_PASS)
            f.set_pasv(True); return f
        except (EOFError, OSError, ftplib.error_temp, ftplib.error_proto) as e:
            last = e; time.sleep(1.5 + i)
    raise last

def ftp_banner(ip, timeout=1.5):
    try:
        s = socket.create_connection((ip, 21), timeout=timeout)
        s.settimeout(timeout); data = s.recv(256); s.close()
        return data.decode("latin1", "replace")
    except OSError:
        return ""

# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------
def local_subnet():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]
    finally: s.close()
    return ip.rsplit(".", 1)[0], ip

def _ping(ip):
    try:
        subprocess.run(["ping", "-n", "1", "-w", "120", ip],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=2, creationflags=NOWIN)
    except Exception: pass

def arp_table():
    out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                         creationflags=NOWIN).stdout
    res = {}
    for line in out.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})", line)
        if m: res[m.group(1)] = m.group(2).replace("-", ":").lower()
    return res

def port_open(ip, port, timeout=0.6):
    try:
        s = socket.create_connection((ip, port), timeout=timeout); s.close(); return True
    except OSError:
        return False

def discover(progress=None, read_firmware=True):
    """Schnell: zuerst ARP-Cache (sofort), dann Ping-Sweep. Filtert OUI 00:0F:D7,
    verifiziert via FTP-Banner. Firmware-Lesen optional (kostet eine Telnet-Sitzung)."""
    base, myip = local_subnet()
    # 1) sofort: evtl. schon im ARP-Cache
    cand = {ip: mac for ip, mac in arp_table().items() if mac.startswith(OUI)}
    if not cand:
        # 2) schneller paralleler Ping-Sweep
        if progress: progress(f"Scanne {base}.0/24 …")
        with ThreadPoolExecutor(max_workers=128) as ex:
            list(ex.map(_ping, [f"{base}.{i}" for i in range(1, 255)]))
        time.sleep(0.6)
        cand = {ip: mac for ip, mac in arp_table().items() if mac.startswith(OUI)}
    devices = []
    for ip, mac in cand.items():
        if progress: progress(f"Pruefe {ip} …")
        banner = ftp_banner(ip)
        if "QNX" not in banner and "ftpd" not in banner.lower() and not port_open(ip, 21):
            continue
        fw = ""
        if read_firmware:
            try:
                out = telnet_run(ip, ["cat /mnt/nandfs/version.txt"], settle=1.1)
                m = re.search(r"Firmware Version:\s*([\d.]+)", out)
                fw = m.group(1) if m else ""
            except Exception:
                fw = ""
        devices.append({"ip": ip, "mac": mac, "firmware": fw})
    return devices

@serialized
def probe_access(ip):
    """Prueft die drei Zugaenge (Ports + Login) und liefert Status-Dict."""
    res = {}
    # FTP: Port + Login
    res["ftp"] = {"port": 21, "user": FTP_USER, "pw": FTP_PASS, "ok": False, "note": ""}
    if port_open(ip, 21):
        try:
            f = ftp_connect(ip, retries=1); _safe_quit(f)
            res["ftp"]["ok"] = True; res["ftp"]["note"] = "Login OK"
        except Exception as e:
            res["ftp"]["note"] = "Port offen, Login-Fehler"
    else:
        res["ftp"]["note"] = "Port zu"
    # Telnet: Port (Login-Test waere teuer -> nur Port + 'root-Shell erwartet')
    res["telnet"] = {"port": 23, "user": ROOT_USER, "pw": ROOT_PASS,
                     "ok": port_open(ip, 23), "note": "root-Shell" if port_open(ip, 23) else "Port zu"}
    # SSH: Port offen? Und ist root-SSH freigeschaltet? (sshd_config via Telnet lesen)
    ssh_open = port_open(ip, 22)
    root_ssh = None
    if ssh_open and res["telnet"]["ok"]:
        try:
            out = telnet_run(ip, ["grep -i permitroot /etc/ssh/sshd_config",
                                  "grep -i allowusers /etc/ssh/sshd_config"], settle=1.1)
            permit = re.search(r"PermitRootLogin\s+(\w+)", out, re.I)
            allow = re.search(r"AllowUsers\s+([ -~]+)", out, re.I)
            root_ssh = (permit and permit.group(1).lower() == "yes" and
                        (not allow or "root" in allow.group(1).lower()))
        except Exception:
            root_ssh = None
    if not ssh_open:
        note = "Port zu"
    elif root_ssh is True:
        note = "root-SSH FREI ✓ (root/admin@123)"
    elif root_ssh is False:
        note = "nur sftpguest — root gesperrt"
    else:
        note = "offen (Status unbekannt)"
    res["ssh"] = {"port": 22, "user": "sftpguest", "pw": "harman123",
                  "ok": ssh_open, "root_enabled": root_ssh, "note": note}
    return res

# --------------------------------------------------------------------------
# Aktionen
# --------------------------------------------------------------------------
# NAND (U31) — Ersatzteil-Info
NAND_INFO = {
    "chip": "Winbond W29N02GV (SLC NAND, 2 Gbit = 256 MB, 3,3 V, x8, TSOP-48)",
    "alt":  "Kompatibel/pinkompatibel u. a.: Micron MT29F2G08ABAEA, Macronix MX30LF2G18AC",
    "order": "Suchbegriff zum Bestellen: 'W29N02GVSIAA TSOP48' (Mouser/Digikey/LCSC/AliExpress)",
    "note": "Genaue Teilenummer am Chip U31 ablesen (48-Pin, neben der CPU) und gegenpruefen.",
}
U41_INFO = (
    "U41 — Boot-SPI-Flash\n"
    "===================\n"
    "Chip:  Winbond W25Q32JV  (SPI-NOR, 32 Mbit = 4 MB, SOIC-8)\n"
    "Rolle: Erststufen-Boot der CPU (AT91SAM9G35).\n\n"
    "Inhalt:\n"
    "  0x000000–~0x152000  AT91-Bootstrap + QNX-IPL (laedt das QNX-IFS aus dem NAND)\n"
    "  ~0x152000–0x3FFFF9  leer (0xFF)\n"
    "  0x3FFFFA–0x3FFFFF   MAC-Adresse (die ECHTE Netzwerk-MAC, 6 Bytes)\n\n"
    "Was man damit machen kann:\n"
    "  • MAC-Adresse aendern  (die letzten 6 Bytes patchen + zurueckflashen)\n"
    "  • Boot sichern/wiederherstellen (komplettes 4-MB-Image per SPI-Programmer)\n"
    "  • Brick-Recovery: ist das NAND/IFS kaputt, bootet die CPU ueber genau diesen Chip\n"
    "    in den SAM-BA-Modus — damit laesst sich alles neu aufspielen.\n\n"
    "Auslesen/Schreiben: SOIC-8-Klemme + CH341A/RT809F o.ae. bei 3,3 V (NICHT 5 V!).\n"
    "Boot-Kette gesamt: ROM -> U41(Bootstrap+IPL) -> NAND(QNX-IFS) -> QNX -> StartUp -> PA2_Controller"
)

@serialized
def act_nand_health(ip):
    """Liest NAND-Status, gibt Rohdaten + Verdikt + Ersatzteil-Info."""
    out = telnet_run(ip, [
        "echo '== DF =='", "df",
        "echo '== BADBLK =='", "ls -l /mnt/nandfs/.badblks /mnt/nandfs/.counts /mnt/nandfs/.filetable",
        "echo '== ETFSCTL =='",
        "etfsctl -d /dev/etfs2 2>/dev/null; etfsctl -d /dev/etfs2 -b 2>/dev/null; etfsctl -d /dev/etfs2 -S 2>/dev/null",
        "echo '== ENDE =='",
    ], settle=1.6, wait_marker="== ENDE ==", max_wait=30)
    # Verdikt bauen
    verdict = _nand_verdict(out)
    info = ("\n──────── BEWERTUNG ────────\n" + verdict +
            "\n\n──────── ERSATZ-NAND (U31), falls Tausch noetig ────────\n"
            f"  Chip:        {NAND_INFO['chip']}\n"
            f"  Alternativen:{NAND_INFO['alt']}\n"
            f"  Bestellen:   {NAND_INFO['order']}\n"
            f"  Hinweis:     {NAND_INFO['note']}\n")
    return out + info

def _nand_verdict(raw):
    # Bad-Block-Groesse (Faustregel: .badblks waechst mit Anzahl markierter Bloecke)
    bad = None
    m = re.search(r"(\d+)\s+[A-Za-z].*\.badblks", raw) or re.search(r"\.badblks\D+(\d+)", raw)
    # etfsctl-Zeilen nach 'bad' durchsuchen
    mb = re.search(r"[Bb]ad\D+(\d+)", raw)
    bad_n = mb.group(1) if mb else "?"
    # Belegung aus df
    full = "100%" in raw
    lines = []
    lines.append(f"Bad-Blocks laut etfsctl: {bad_n}")
    lines.append("NAND ist SLC → sehr langlebig (≈100k Lösch-Zyklen/Block). Ein paar")
    lines.append("Bad-Blocks ab Werk sind NORMAL; das Dateisystem (etfs) gleicht sie aus.")
    if bad_n not in ("?", "0") and bad_n.isdigit() and int(bad_n) > 40:
        lines.append("⚠ Relativ VIELE Bad-Blocks → im Auge behalten, Ersatz bereitlegen.")
    else:
        lines.append("✓ Unauffällig — kein akuter Handlungsbedarf.")
    return "\n".join(lines)

@serialized
def act_enable_ssh(ip):
    """PermitRootLogin yes + root in AllowUsers; sichert Original; startet sshd neu."""
    cfg = ("Port 22\nProtocol 2\nAddressFamily any\n"
           "HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_dsa_key\n"
           "ServerKeyBits 2048\nLoginGraceTime 600\nKeyRegenerationInterval 3600\n"
           "UsePrivilegeSeparation no\nPermitRootLogin yes\nIgnoreRhosts yes\n"
           "IgnoreUserKnownHosts yes\nStrictModes yes\nX11Forwarding no\nPrintMotd yes\n"
           "SyslogFacility AUTH\nLogLevel INFO\nRhostsRSAAuthentication yes\n"
           "RSAAuthentication yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n"
           "AllowUsers sftpguest root pa2ftp\nSubsystem sftp internal-sftp\n"
           "Match User sftpguest\n\tchrootDirectory %h\n\tAllowTCPForwarding no\n"
           "\tX11Forwarding no\n\tForceCommand internal-sftp\n")
    # Config per FTP in pa2ftp legen, dann als root an die richtige Stelle kopieren
    f = ftp_connect(ip)
    try: f.storbinary("STOR sshd_config.new", io.BytesIO(cfg.encode()))
    finally: _safe_quit(f)
    out = telnet_run(ip, [
        "cp -f /etc/ssh/sshd_config /etc/ssh/sshd_config.bak_mgr 2>/dev/null",
        "chmod 666 /etc/ssh/sshd_config",
        "cp -f /mnt/nandfs/pa2ftp/sshd_config.new /etc/ssh/sshd_config",
        "rm -f /mnt/nandfs/pa2ftp/sshd_config.new",
        "grep -i permitroot /etc/ssh/sshd_config",
        "grep -i allowusers /etc/ssh/sshd_config",
        "slay sshd 2>/dev/null; sleep 1; /mnt/nandfs/boot/sshd -eD &",
        "echo SSH_FERTIG",
    ], settle=1.5)
    return out

@serialized
def act_backup(ip, local_dir, log=print):
    """Vollstaendiges Backup: Presets/Tunings/AmpData (direkt per FTP) +
    System (Binaries, Configs, Factory-Daten, Startskripte) ueber pa2ftp/_mgr."""
    os.makedirs(local_dir, exist_ok=True)

    # 1) Was schon im FTP-chroot liegt: direkt rekursiv laden (deine Presets etc.)
    log("1/3  Presets / SpeakerTunings / AmplifierData (FTP) …")
    f = ftp_connect(ip)
    try:
        for d in ("presets", "SpeakerTunings", "AmplifierData"):
            _ftp_download_dir(f, d, os.path.join(local_dir, d), log)
            f.cwd("/")
    finally:
        _safe_quit(f)
    time.sleep(1.0)

    # 2) Systemdateien + Factory-Daten auf dem Geraet nach _mgr kopieren (mit Warten)
    log("2/3  Systemdateien kopieren (bitte warten) …")
    singles = ["usr/StartUp", "usr/StartUp2", "usr/FrontPanel.bin", "usr/FPVersion.txt",
               "usr/FPLoader", "usr/PA2_Controller", "usr/PA2_Model", "usr/UsbSerial",
               "usr/Pa2Dsp.ldr", "usr/Pa2DspDryPath.ldr", "usr/Pa2DspRtaToOuts.ldr",
               "usr/sc", "usr/sm", "usr/mkUpdTar", "usr/mkFactoryPresets",
               "PA2Controller.xml", "PA2LockOut.xml", "macAddress.txt", "version.txt",
               "usr/currentpreset/Current.preset"]
    dirs = ["usr/factorypresets", "usr/factorytunings", "usr/factoryAmpData", "usr/xml"]
    cmds = ["rm -Rf /mnt/nandfs/pa2ftp/_mgr", "mkdir /mnt/nandfs/pa2ftp/_mgr"]
    for rel in singles:
        cmds.append(f"cp /mnt/nandfs/{rel} /mnt/nandfs/pa2ftp/_mgr/{rel.split('/')[-1]} 2>/dev/null")
    for rel in dirs:
        cmds.append(f"cp -R /mnt/nandfs/{rel} /mnt/nandfs/pa2ftp/_mgr/{rel.split('/')[-1]} 2>/dev/null")
    cmds.append("echo BACKUP_COPY_DONE")
    telnet_run(ip, cmds, settle=0.6, wait_marker="BACKUP_COPY_DONE", max_wait=180)

    # 3) _mgr rekursiv laden
    log("3/3  System-Backup laden …")
    f = ftp_connect(ip)
    try:
        _ftp_download_dir(f, "_mgr", os.path.join(local_dir, "system"), log)
    finally:
        _safe_quit(f)
    telnet_run(ip, ["rm -Rf /mnt/nandfs/pa2ftp/_mgr", "echo CLEAN"], settle=1.0)
    log("Fertig.")
    return local_dir

def _decode_1bpp(data):
    from PIL import Image
    img = Image.new("1", (SPLASH_W, SPLASH_H)); px = img.load(); row = SPLASH_W // 8
    for y in range(SPLASH_H):
        for cb in range(row):
            byte = data[y*row+cb]
            for bit in range(8): px[cb*8+bit, y] = (byte >> (7-bit)) & 1
    return img

def _encode_1bpp(img):
    from PIL import Image
    img = img.convert("1").resize((SPLASH_W, SPLASH_H)); px = img.load(); row = SPLASH_W // 8
    out = bytearray(SPLASH_BYTES)
    for y in range(SPLASH_H):
        for cb in range(row):
            b = 0
            for bit in range(8):
                if px[cb*8+bit, y]: b |= (1 << (7-bit))
            out[y*row+cb] = b
    return bytes(out)

def _safe_quit(f):
    try: f.quit()
    except Exception:
        try: f.close()
        except Exception: pass

def render_logo(line1, line2, out_path):
    """Erzeugt aus 1-2 Textzeilen ein 128x44-Start-Logo (PNG, weiss=an).
    Schrift schrumpft automatisch, bis der Text in 128 px passt."""
    from PIL import Image, ImageDraw, ImageFont
    im = Image.new("1", (SPLASH_W, SPLASH_H), 0); dr = ImageDraw.Draw(im)
    def font(sz):
        for fp in ["C:/Windows/Fonts/arialbd.ttf", "C:/Windows/Fonts/segoeuib.ttf"]:
            try: return ImageFont.truetype(fp, sz)
            except Exception: pass
        return ImageFont.load_default()
    def fit_font(text, start, maxw=SPLASH_W - 4):
        sz = start
        while sz > 7:
            f = font(sz); bb = dr.textbbox((0, 0), text, font=f)
            if bb[2] - bb[0] <= maxw: return f
            sz -= 1
        return font(7)
    def center(t, f, y):
        bb = dr.textbbox((0, 0), t, font=f)
        dr.text(((SPLASH_W - (bb[2]-bb[0]))//2 - bb[0], y), t, fill=1, font=f)
    if line2:
        center(line1, fit_font(line1, 20), 0); center(line2, fit_font(line2, 18), 22)
    else:
        center(line1, fit_font(line1, 26), 9)
    im.point(lambda v: 255 if v else 0).convert("L").save(out_path)
    return out_path

def _cksum_table():
    poly = 0x04C11DB7; t = []
    for i in range(256):
        c = (i << 24) & 0xFFFFFFFF
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFFFFFFFF if (c & 0x80000000) else (c << 1) & 0xFFFFFFFF
        t.append(c)
    return t
_CKTAB = _cksum_table()
def posix_cksum(data):
    """Wie das QNX-/POSIX-'cksum' — zur Inhaltspruefung uebertragener Dateien."""
    crc = 0
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ _CKTAB[((crc >> 24) ^ b) & 0xFF]
    n = len(data)
    while n > 0:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ _CKTAB[((crc >> 24) ^ (n & 0xFF)) & 0xFF]; n >>= 8
    return (~crc) & 0xFFFFFFFF

def blank_firmware_text(data):
    """Setzt den 'Firmware V x.x.x'-Text im Splash auf Null (unsichtbar).
    Nur den Splash-String (Firmware\\0..V \\0..1.2.0), nicht Pfade/Formate.
    Liefert (neue_bytes, gefunden?)."""
    ba = bytearray(data)
    m = re.search(rb'Firmware\x00+V \x00*\d+\.\d+(\.\d+)*', ba)
    if m:
        ba[m.start():m.end()] = b'\x00' * (m.end() - m.start())
        return bytes(ba), True
    return bytes(ba), False

def splash_inject(ctrl_bytes, png_path, hide_version=False):
    off = SPLASH_OFFSETS.get(len(ctrl_bytes))
    if off is None:
        raise ValueError(f"Unbekannte Binaergroesse {len(ctrl_bytes)} — Offset unbekannt")
    from PIL import Image
    data = bytearray(ctrl_bytes)
    data[off:off+SPLASH_BYTES] = _encode_1bpp(Image.open(png_path))
    out = bytes(data)
    if hide_version:
        out, found = blank_firmware_text(out)
    return out

def act_change_splash(ip, png_path, reboot=False, hide_version=False, log=print):
    """Lädt PA2_Controller, patcht 704 Splash-Bytes, schreibt zurück.
    Das Gerät hat kein dd → Voll-Transfer nötig; mit Größenprüfung + Retry,
    und serialisiert (DEVICE_LOCK), damit keine parallelen Zugriffe stören."""
    with DEVICE_LOCK:
        log("Hole PA2_Controller vom Gerät … (einige Sekunden)")
        out = telnet_run(ip, ["rm -f /mnt/nandfs/pa2ftp/ctrl.bin /mnt/nandfs/pa2ftp/ctrl.mod",
                              "cp /mnt/nandfs/usr/PA2_Controller /mnt/nandfs/pa2ftp/ctrl.bin",
                              "cksum /mnt/nandfs/pa2ftp/ctrl.bin", "echo READY"],
                        settle=1.0, wait_marker="READY", max_wait=60)
        cm = re.search(r"\b(\d{6,})\s+(\d{6,})\b", out)
        src_ck = int(cm.group(1)) if cm else None
        src_sz = int(cm.group(2)) if cm else None
        # Download MIT Inhaltspruefung (cksum), nicht nur Groesse
        ctrl = b""
        for attempt in range(6):
            f = ftp_connect(ip); bio = io.BytesIO()
            try: f.retrbinary("RETR ctrl.bin", bio.write)
            except Exception as e: log(f"  Transfer brach ab: {e}")
            finally: _safe_quit(f)
            ctrl = bio.getvalue()
            if len(ctrl) in SPLASH_OFFSETS and (src_ck is None or posix_cksum(ctrl) == src_ck):
                break
            log(f"  Download fehlerhaft ({len(ctrl)} B) — Versuch {attempt+1}/6 …"); time.sleep(2.5)
        if len(ctrl) not in SPLASH_OFFSETS or (src_ck and posix_cksum(ctrl) != src_ck):
            raise ValueError("Download fehlerhaft/unvollständig. Gerät überlastet — "
                             "'Reboot', ~40 s warten, dann erneut (nichts anderes gleichzeitig).")
        log(f"  {len(ctrl)} Bytes geladen, Inhalt verifiziert (ok)")
        mod = splash_inject(ctrl, png_path, hide_version=hide_version)
        if hide_version:
            _, found = blank_firmware_text(ctrl)
            log("  Firmware-Version ausgeblendet" if found else "  (Firmware-Text nicht gefunden — bleibt sichtbar)")
        exp = posix_cksum(mod)
        # Upload MIT cksum-Pruefung
        log("Schreibe zurück … (einige Sekunden)")
        ok = False
        for attempt in range(6):
            f = ftp_connect(ip)
            try: f.storbinary("STOR ctrl.mod", io.BytesIO(mod))
            except Exception as e: log(f"  Upload brach ab: {e}")
            finally: _safe_quit(f)
            chk = telnet_run(ip, ["cksum /mnt/nandfs/pa2ftp/ctrl.mod", "echo CHK"],
                             settle=1.0, wait_marker="CHK", max_wait=60)
            if re.search(r"\b%d\s+%d\b" % (exp, len(mod)), chk): ok = True; break
            log(f"  Upload fehlerhaft (cksum) — Versuch {attempt+1}/6 …"); time.sleep(2.5)
        if not ok:
            telnet_run(ip, ["rm -f /mnt/nandfs/pa2ftp/ctrl.bin /mnt/nandfs/pa2ftp/ctrl.mod"], settle=0.6)
            raise ValueError("Upload fehlerhaft — PA2_Controller NICHT verändert. 'Reboot', warten, erneut.")
        # Backup + überschreiben + Rechte + Verify
        res = telnet_run(ip, [
            "cp -f /mnt/nandfs/usr/PA2_Controller /mnt/nandfs/usr/PA2_Controller.bak_mgr",
            "cp -f /mnt/nandfs/pa2ftp/ctrl.mod /mnt/nandfs/usr/PA2_Controller",
            "chmod 775 /mnt/nandfs/usr/PA2_Controller",
            "rm -f /mnt/nandfs/pa2ftp/ctrl.bin /mnt/nandfs/pa2ftp/ctrl.mod",
            "cksum /mnt/nandfs/usr/PA2_Controller", "echo SPLASH_FERTIG"],
            settle=1.2, wait_marker="SPLASH_FERTIG", max_wait=60)
        log(res)
        if not re.search(r"\b%d\s+%d\b" % (exp, len(mod)), res):
            log("! Verify fehlgeschlagen — stelle Original automatisch wieder her …")
            telnet_run(ip, ["cp -f /mnt/nandfs/usr/PA2_Controller.bak_mgr /mnt/nandfs/usr/PA2_Controller",
                            "chmod 775 /mnt/nandfs/usr/PA2_Controller", "echo RESTORED"],
                       settle=1.2, wait_marker="RESTORED", max_wait=40)
            raise ValueError("Geschriebenes Binary war fehlerhaft — automatisch zurückgesetzt. "
                             "Gerät nicht gebrickt. 'Reboot', warten, erneut.")
        log("OK: PA2_Controller korrekt geschrieben + ausfuehrbar.")
        if reboot:
            telnet_run(ip, ["shutdown"], settle=1.0)
        return res

def act_restore_splash(ip, reboot=False, log=print):
    """Stellt das Original-dbx-Logo wieder her (Vorlage dbx_original.png)."""
    orig = _res("logos", "dbx_original.png")
    if os.path.exists(orig):
        return act_change_splash(ip, orig, reboot=reboot, log=log)
    with DEVICE_LOCK:
        return telnet_run(ip, [
            "test -f /mnt/nandfs/usr/PA2_Controller.bak_mgr && "
            "cp -f /mnt/nandfs/usr/PA2_Controller.bak_mgr /mnt/nandfs/usr/PA2_Controller && echo RESTORED || echo KEIN_BACKUP",
        ] + (["shutdown"] if reboot else []), settle=1.5)

def act_reboot(ip):
    return telnet_run(ip, ["shutdown"], settle=1.0)

@serialized
def act_push_file(ip, local_path, remote_path, mode="755", reboot=False, log=print):
    """Spielt eine beliebige Datei aufs Gerät — cksum-verifiziert, mit Backup
    (.bak_push) und Auto-Restore bei Fehler. remote_path = Zielpfad auf dem Gerät."""
    data = open(local_path, "rb").read()
    if len(data) > 12 * 1024 * 1024:
        raise ValueError(
            f"Datei ist {len(data)//1024//1024} MB — zu groß für 'Datei aufspielen'.\n"
            "Das ist vermutlich ein Voll-Image (z. B. PA2image, 34 MB). Ein Vollimage geht "
            "NUR per USB (PA2ManufacturingUpdater), nicht über Ethernet.\n"
            "'Datei aufspielen' ist nur für einzelne Gerätedateien (≤ ~9 MB, z. B. PA2_Controller, StartUp, Presets).")
    exp = posix_cksum(data)
    log(f"Lade {os.path.basename(local_path)} ({len(data)} B) hoch …")
    ok = False
    for attempt in range(6):
        f = ftp_connect(ip)
        try: f.storbinary("STOR _push.tmp", io.BytesIO(data))
        except Exception as e: log(f"  Upload-Fehler: {e}")
        finally: _safe_quit(f)
        chk = telnet_run(ip, ["cksum /mnt/nandfs/pa2ftp/_push.tmp", "echo CHK"],
                         settle=1.0, wait_marker="CHK", max_wait=60)
        if re.search(r"\b%d\s+%d\b" % (exp, len(data)), chk): ok = True; break
        log(f"  cksum-Mismatch — Versuch {attempt+1}/6 …"); time.sleep(2.0)
    if not ok:
        telnet_run(ip, ["rm -f /mnt/nandfs/pa2ftp/_push.tmp"], settle=0.5)
        raise ValueError("Upload fehlerhaft — Datei NICHT geschrieben.")
    cmds = [f"test -f {remote_path} && cp -f {remote_path} {remote_path}.bak_push",
            f"cp -f /mnt/nandfs/pa2ftp/_push.tmp {remote_path}",
            f"chmod {mode} {remote_path}",
            "rm -f /mnt/nandfs/pa2ftp/_push.tmp",
            f"cksum {remote_path}", "echo PUSH_DONE"]
    if reboot: cmds.append("shutdown")
    res = telnet_run(ip, cmds, settle=1.2, wait_marker="PUSH_DONE", max_wait=60)
    log(res)
    if not re.search(r"\b%d\s+%d\b" % (exp, len(data)), res):
        log("! Verify fehlgeschlagen — stelle Original wieder her …")
        telnet_run(ip, [f"test -f {remote_path}.bak_push && cp -f {remote_path}.bak_push {remote_path}",
                        "echo RESTORED"], settle=1.0, wait_marker="RESTORED", max_wait=40)
        raise ValueError("Verify fehlgeschlagen — Original zurückgesetzt (kein Schaden).")
    log("OK: Datei korrekt geschrieben + verifiziert.")
    return res

@serialized
def act_restore_presets(ip, backup_dir, log=print):
    """Spielt Presets (+ Current.preset + Configs) aus einem Backup-Ordner zurück.
    backup_dir = Ordner mit presets/ und config/ (wie vom Backup erzeugt)."""
    pdir = os.path.join(backup_dir, "presets")
    if not os.path.isdir(pdir):
        # evtl. liegt presets direkt drin
        if os.path.isdir(os.path.join(backup_dir, "config")): pass
        raise ValueError(f"Kein 'presets'-Ordner in {backup_dir}")
    n = 0
    f = ftp_connect(ip)
    try:
        try: f.mkd("presets")
        except Exception: pass
        f.cwd("presets")
        for fn in sorted(os.listdir(pdir)):
            fp = os.path.join(pdir, fn)
            if os.path.isfile(fp):
                with open(fp, "rb") as fh: f.storbinary("STOR " + fn, fh)
                n += 1
                if n % 20 == 0: log(f"  … {n} Presets")
        f.cwd("/")
    finally: _safe_quit(f)
    log(f"  {n} Presets nach pa2ftp/presets geladen")
    # Current.preset + Configs via root
    cfg = os.path.join(backup_dir, "config")
    mapping = [("Current.preset", "/mnt/nandfs/usr/currentpreset/Current.preset"),
               ("PA2Controller.xml", "/mnt/nandfs/PA2Controller.xml"),
               ("PA2LockOut.xml", "/mnt/nandfs/PA2LockOut.xml")]
    for name, target in mapping:
        src = os.path.join(cfg, name)
        if os.path.exists(src):
            f = ftp_connect(ip)
            try:
                with open(src, "rb") as fh: f.storbinary("STOR _r_" + name, fh)
            finally: _safe_quit(f)
            telnet_run(ip, [f"cp -f /mnt/nandfs/pa2ftp/_r_{name} {target}",
                            f"rm -f /mnt/nandfs/pa2ftp/_r_{name}", "echo R_DONE"],
                       settle=0.9, wait_marker="R_DONE", max_wait=20)
            log(f"  {name} wiederhergestellt")
    return f"{n} Presets + Config wiederhergestellt."

# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
PALETTE = dict(BG="#16161e", CARD="#20202b", CARD2="#282835", BORD="#36364a",
               TXT="#f2f2f7", MUT="#9a9aa8", ACC="#0a84ff", GRN="#30d158",
               RED="#ff453a", YEL="#ffd60a", F="Segoe UI")

def _mix(hex1, hex2, t):
    a = [int(hex1[i:i+2], 16) for i in (1, 3, 5)]; b = [int(hex2[i:i+2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(int(a[i]+(b[i]-a[i])*t) for i in range(3))

def _res(*parts):
    """Ressourcen-Pfad: funktioniert als Script UND als PyInstaller-EXE."""
    base = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, *parts)

def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, simpledialog
    P = PALETTE; BG, CARD, CARD2, BORD = P["BG"], P["CARD"], P["CARD2"], P["BORD"]
    TXT, MUT, ACC, GRN, RED, YEL, F = P["TXT"], P["MUT"], P["ACC"], P["GRN"], P["RED"], P["YEL"], P["F"]
    app = tk.Tk(); app.title("PA2 Manager"); app.geometry("720x620"); app.configure(bg=BG)
    app.minsize(680, 560)
    try: app.attributes("-alpha", 0.985)
    except Exception: pass
    sel = {"ip": None}
    def run_bg(fn): threading.Thread(target=fn, daemon=True).start()
    def L(parent, text, fg=TXT, bg=CARD, size=10, bold=False, **kw):
        return tk.Label(parent, text=text, bg=bg, fg=fg, font=(F, size, "bold" if bold else "normal"), **kw)
    def Card(parent):
        return tk.Frame(parent, bg=CARD, highlightbackground=BORD, highlightthickness=1, bd=0)
    def Pill(parent, text, cmd, color=ACC, fg="#ffffff", size=10):
        b = tk.Label(parent, text=text, bg=color, fg=fg, font=(F, size, "bold"),
                     padx=14, pady=7, cursor="hand2")
        b.bind("<Button-1>", lambda e: cmd())
        b.bind("<Enter>", lambda e: b.config(bg=_mix(color, "#ffffff", 0.14)))
        b.bind("<Leave>", lambda e: b.config(bg=color))
        return b

    # ---- Header ----
    hd = tk.Frame(app, bg=BG); hd.pack(fill="x", padx=18, pady=(14, 4))
    tk.Label(hd, text="PA2 Manager", bg=BG, fg=TXT, font=(F, 18, "bold")).pack(side="left")
    tk.Label(hd, text="  dbx DriveRack PA2", bg=BG, fg=MUT, font=(F, 10)).pack(side="left", pady=(9, 0))
    btn_scan = Pill(hd, "🔄  Geräte suchen", lambda: do_scan()); btn_scan.pack(side="right")

    # ---- Geräteliste (Cards) ----
    L(app, "GERÄTE IM NETZWERK", fg=MUT, bg=BG, size=8, bold=True).pack(anchor="w", padx=20, pady=(8, 2))
    dev_wrap = Card(app); dev_wrap.pack(fill="x", padx=16)
    dev_list = tk.Frame(dev_wrap, bg=CARD); dev_list.pack(fill="x", padx=4, pady=4)
    dev_rows = {}

    # ---- Zugänge ----
    L(app, "ZUGÄNGE  (Status + Logindaten)", fg=MUT, bg=BG, size=8, bold=True).pack(anchor="w", padx=20, pady=(12, 2))
    acc = Card(app); acc.pack(fill="x", padx=16)
    acc_rows = {}
    for key, label, creds in [("ftp", "FTP · Dateien", f"{FTP_USER} / {FTP_PASS}"),
                              ("telnet", "Telnet · root-Shell", f"{ROOT_USER} / {ROOT_PASS}"),
                              ("ssh", "SSH / SFTP", "sftpguest / harman123")]:
        r = tk.Frame(acc, bg=CARD); r.pack(fill="x", padx=10, pady=5)
        dot = tk.Label(r, text="●", bg=CARD, fg="#555", font=(F, 12)); dot.pack(side="left")
        L(r, "  " + label, size=10, bold=True).pack(side="left")
        L(r, "   " + creds, fg=ACC, size=9).pack(side="left")
        note = L(r, "—", fg=MUT, size=9); note.pack(side="right")
        acc_rows[key] = (dot, note)

    # ---- Ergebnis-Karte (auf einen Blick) ----
    res = Card(app); res.pack(fill="x", padx=16, pady=(14, 4))
    res_badge = tk.Label(res, text="·", bg=CARD, fg=MUT, font=(F, 30, "bold"), width=2)
    res_badge.pack(side="left", padx=(12, 6), pady=10)
    res_txt = tk.Frame(res, bg=CARD); res_txt.pack(side="left", fill="x", expand=True, pady=10)
    res_head = L(res_txt, "Bereit", size=13, bold=True); res_head.pack(anchor="w")
    res_sub = L(res_txt, "Gerät suchen und auswählen, dann eine Aktion starten.", fg=MUT, size=9,
                justify="left", wraplength=460); res_sub.pack(anchor="w")
    def set_result(level, head, sub):
        col = {"ok": GRN, "warn": YEL, "err": RED, "info": ACC, "busy": MUT}.get(level, MUT)
        sym = {"ok": "✓", "warn": "!", "err": "✕", "info": "i", "busy": "…"}.get(level, "·")
        res_badge.config(fg=col, text=sym); res_head.config(fg=col if level in ("ok","warn","err") else TXT, text=head)
        res_sub.config(text=sub); app.update_idletasks()

    # ---- Aktionen (zwei Reihen) ----
    bar = tk.Frame(app, bg=BG); bar.pack(fill="x", padx=16, pady=(10, 0))
    bar2 = tk.Frame(app, bg=BG); bar2.pack(fill="x", padx=16, pady=(6, 4))
    actions = [("🖼  Start-Logo", "splash", ACC), ("💾  Backup", "backup", ACC),
               ("📄  Datei aufspielen", "push", ACC), ("📥  Presets zurück", "presets", ACC)]
    actions2 = [("🔓  SSH frei", "ssh", CARD2), ("🩺  NAND-Check", "nand", CARD2),
                ("ℹ  U41-Info", "u41", CARD2), ("⟳  Reboot", "reboot", "#8a3a3a")]

    # ---- Details/Log (einklappbar, versteckt) ----
    logvis = {"on": False}
    det = tk.Label(app, text="▸ Details / Log", bg=BG, fg=MUT, font=(F, 9), cursor="hand2")
    det.pack(anchor="w", padx=18, pady=(8, 0))
    log = scrolledtext.ScrolledText(app, height=8, font=("Consolas", 9), bg="#0f0f16",
                                    fg="#cfcfe0", insertbackground="#cfcfe0", relief="flat")
    def toggle_log(_=None):
        logvis["on"] = not logvis["on"]
        if logvis["on"]: log.pack(fill="both", expand=True, padx=16, pady=(2, 10)); det.config(text="▾ Details / Log")
        else: log.pack_forget(); det.config(text="▸ Details / Log")
    det.bind("<Button-1>", toggle_log)
    def logln(t): log.insert("end", str(t) + "\n"); log.see("end"); app.update_idletasks()

    # ---- Logik ----
    def select(ip):
        sel["ip"] = ip
        for rip, row in dev_rows.items():
            row.config(bg=CARD2 if rip == ip else CARD)
            for ch in row.winfo_children(): ch.config(bg=CARD2 if rip == ip else CARD)
        update_access(ip)

    def do_scan():
        for w in dev_list.winfo_children(): w.destroy()
        dev_rows.clear(); set_result("busy", "Suche läuft …", "Netzwerk wird nach dbx-Geräten durchsucht.")
        def worker():
            try:
                devs = discover(read_firmware=False)
                if not devs:
                    set_result("warn", "Kein Gerät gefunden", "PA2 an und per LAN verbunden? Dann erneut suchen."); return
                for d in devs:
                    row = tk.Frame(dev_list, bg=CARD, cursor="hand2"); row.pack(fill="x", padx=2, pady=1)
                    tk.Label(row, text="  🎛  " + d["ip"], bg=CARD, fg=TXT, font=(F, 11, "bold")).pack(side="left")
                    tk.Label(row, text=d["mac"], bg=CARD, fg=MUT, font=(F, 9)).pack(side="left", padx=10)
                    fwl = tk.Label(row, text="", bg=CARD, fg=ACC, font=(F, 9)); fwl.pack(side="right", padx=10)
                    dev_rows[d["ip"]] = row
                    for wdg in (row,) + tuple(row.winfo_children()):
                        wdg.bind("<Button-1>", lambda e, ip=d["ip"]: select(ip))
                    row.fwl = fwl
                set_result("info", f"{len(devs)} Gerät(e) gefunden", "Gerät anklicken für Status, Firmware und Aktionen.")
                if len(devs) == 1: select(devs[0]["ip"])
            except Exception as e:
                set_result("err", "Fehler bei der Suche", str(e))
        run_bg(worker)

    def update_access(ip):
        for dot, note in acc_rows.values(): dot.config(fg=YEL); note.config(text="prüfe…")
        def w():
            try:
                st = probe_access(ip)
                for k, (dot, note) in acc_rows.items():
                    dot.config(fg=GRN if st[k]["ok"] else RED); note.config(text=st[k]["note"])
                if st["telnet"]["ok"]:
                    try:
                        out = telnet_run(ip, ["cat /mnt/nandfs/version.txt"], settle=1.1)
                        m = re.search(r"Firmware Version:\s*([\d.]+)", out)
                        if m and ip in dev_rows:
                            dev_rows[ip].fwl.config(text="fw " + m.group(1))
                    except Exception: pass
            except Exception as e:
                for dot, note in acc_rows.values(): dot.config(fg=RED); note.config(text="Fehler")
        run_bg(w)

    def require_ip():
        if not sel["ip"]:
            set_result("warn", "Kein Gerät gewählt", "Bitte oben ein Gerät anklicken."); return None
        return sel["ip"]

    def show_info(title, text):
        win = tk.Toplevel(app); win.title(title); win.geometry("600x440"); win.configure(bg=BG)
        t = scrolledtext.ScrolledText(win, font=("Consolas", 9), wrap="word", bg="#0f0f16", fg="#d8d8e8", relief="flat")
        t.pack(fill="both", expand=True, padx=10, pady=10); t.insert("1.0", text); t.config(state="disabled")

    def nand_check(ip):
        set_result("busy", "NAND wird geprüft …", "Lese Bad-Blocks und Belegung vom Gerät.")
        def w():
            try:
                out = act_nand_health(ip); logln(out)
                mb = re.search(r"Bad-Blocks laut etfsctl:\s*(\S+)", out)
                bad = mb.group(1) if mb else "?"
                warn = "⚠" in out and "VIELE" in out
                if warn:
                    set_result("warn", f"NAND: beobachten  ({bad} Bad-Blocks)",
                               "Relativ viele Bad-Blocks. Ersatz-NAND bereitlegen: Winbond W29N02GV (TSOP-48). Details im Log.")
                else:
                    set_result("ok", f"NAND gesund  ✓   ({bad} Bad-Blocks)",
                               "Unauffällig, kein Handlungsbedarf. SLC-NAND, sehr langlebig. Ersatz bei Bedarf: Winbond W29N02GV.")
            except Exception as e:
                set_result("err", "NAND-Check fehlgeschlagen", str(e) + "  (Gerät frei? ggf. Reboot)")
        run_bg(w)

    def act(kind):
        if kind == "u41": show_info("U41 — Boot-SPI-Flash", U41_INFO); return
        ip = require_ip()
        if not ip: return
        if kind == "nand": nand_check(ip)
        elif kind == "ssh":
            set_result("busy", "SSH freischalten …", f"Patche sshd_config auf {ip}.")
            def w():
                try: logln(act_enable_ssh(ip)); set_result("ok", "SSH freigeschaltet ✓", "root-SSH ist jetzt aktiv (root / admin@123). Gerät erneut anklicken zum Prüfen.")
                except Exception as e: set_result("err", "SSH freischalten fehlgeschlagen", str(e) + "  (FTP nötig — Gerät frei/rebootet?)")
            run_bg(w)
        elif kind == "backup":
            d = filedialog.askdirectory(title="Backup-Ordner wählen")
            if not d: return
            set_result("busy", "Backup läuft …", "Presets, Tunings, Configs und Binaries werden geladen.")
            def w():
                try: act_backup(ip, d, log=logln); set_result("ok", "Backup fertig ✓", "Alles gesichert in: " + d)
                except Exception as e: set_result("err", "Backup fehlgeschlagen", str(e) + "  (FTP nötig — Gerät frei/rebootet?)")
            run_bg(w)
        elif kind == "splash":
            open_logo_dialog(ip)
        elif kind == "push":
            p = filedialog.askopenfilename(title="Datei zum Aufspielen wählen")
            if not p: return
            default = "/mnt/nandfs/usr/" + os.path.basename(p)
            remote = simpledialog.askstring("Zielpfad auf dem Gerät",
                     "Vollständiger Pfad auf dem PA2:", initialvalue=default, parent=app)
            if not remote: return
            exe = messagebox.askyesno("Dateityp",
                  "Ist das eine ausführbare Datei / Binary?\n\nJa = chmod 755 (Programme)\nNein = chmod 644 (Daten/Config/Preset)")
            mode = "755" if exe else "644"
            rb = messagebox.askyesno("Reboot?", "Nach dem Schreiben neu starten?")
            set_result("busy", "Datei aufspielen …", f"{os.path.basename(p)} → {remote}")
            def w():
                try: act_push_file(ip, p, remote, mode=mode, reboot=rb, log=logln); set_result("ok", "Datei aufgespielt ✓", f"{remote} (cksum-verifiziert)")
                except Exception as e: set_result("err", "Aufspielen fehlgeschlagen", str(e))
            run_bg(w)
        elif kind == "presets":
            d = filedialog.askdirectory(title="Backup-Ordner mit presets/ wählen")
            if not d: return
            if not messagebox.askyesno("Presets wiederherstellen",
                   f"Presets aus\n{d}\nauf {ip} zurückspielen?"): return
            set_result("busy", "Presets wiederherstellen …", "Lade Presets + Config aufs Gerät.")
            def w():
                try:
                    r = act_restore_presets(ip, d, log=logln); set_result("ok", "Presets wiederhergestellt ✓", r)
                except Exception as e: set_result("err", "Wiederherstellen fehlgeschlagen", str(e))
            run_bg(w)
        elif kind == "reboot":
            if messagebox.askyesno("Reboot", f"{ip} jetzt neu starten?"):
                set_result("busy", "Reboot gesendet …", "Das Gerät startet neu (~30–40 s), dann erneut suchen.")
                run_bg(lambda: (logln(act_reboot(ip)), set_result("info", "Reboot gesendet", "Nach ~30–40 s erneut 'Geräte suchen'.")))

    def open_logo_dialog(ip):
        from PIL import Image, ImageTk
        logos_dir = _res("logos")
        win = tk.Toplevel(app); win.title("Start-Logo tauschen"); win.geometry("400x470"); win.configure(bg=BG)
        state = {"png": None}
        L(win, "Start-Logo (Boot-Bild) tauschen", bg=BG, size=12, bold=True).pack(pady=(12, 2))
        L(win, "Ersetzt das dbx-Boot-Logo durch dein eigenes 128×44-Bild.\nOriginal wird vorher gesichert.",
          bg=BG, fg=MUT, size=9, justify="center").pack(pady=(0, 8))
        pv = tk.Label(win, bg="#2222b0"); pv.pack(pady=4)
        def show(png):
            if not png: return
            state["png"] = png
            im = Image.open(png).convert("L").resize((192, 66), Image.NEAREST)
            rgb = Image.new("RGB", (192, 66)); rp = rgb.load(); gp = im.load()
            for y in range(66):
                for x in range(192): rp[x, y] = (235, 235, 255) if gp[x, y] > 128 else (40, 40, 210)
            ph = ImageTk.PhotoImage(rgb); pv.config(image=ph); pv.image = ph
        g = tk.Frame(win, bg=BG); g.pack(pady=4)
        e1 = tk.StringVar(value="Hack By"); e2 = tk.StringVar(value="NORMAN")
        tk.Label(g, text="Zeile 1", bg=BG, fg=MUT, font=(F, 9)).grid(row=0, column=0, padx=3)
        tk.Entry(g, textvariable=e1, width=14).grid(row=0, column=1, padx=3)
        tk.Label(g, text="Zeile 2", bg=BG, fg=MUT, font=(F, 9)).grid(row=0, column=2, padx=3)
        tk.Entry(g, textvariable=e2, width=14).grid(row=0, column=3, padx=3)
        import tempfile
        Pill(win, "Vorschau aus Text", lambda: show(render_logo(e1.get(), e2.get(),
             os.path.join(tempfile.gettempdir(), "pa2_logo_gen.png"))), color=CARD2).pack(pady=6)
        tp = tk.Frame(win, bg=BG); tp.pack(pady=2)
        if os.path.isdir(logos_dir):
            for fn in sorted(os.listdir(logos_dir)):
                if fn.endswith(".png"):
                    Pill(tp, fn[:-4], lambda p=os.path.join(logos_dir, fn): show(p), color=CARD2, size=8).pack(side="left", padx=3)
        Pill(win, "Eigenes Bild wählen …", lambda: show(filedialog.askopenfilename(
             filetypes=[("Bilder", "*.png *.bmp *.jpg")])), color=CARD2).pack(pady=6)
        hv = tk.BooleanVar(value=True)
        tk.Checkbutton(win, text="Firmware-Version ausblenden (nur Logo zeigen)", variable=hv, bg=BG, fg=TXT,
                       selectcolor=CARD, activebackground=BG, font=(F, 9)).pack(pady=(4, 0))
        rb = tk.BooleanVar(value=True)
        tk.Checkbutton(win, text="Nach dem Schreiben neu starten", variable=rb, bg=BG, fg=TXT,
                       selectcolor=CARD, activebackground=BG, font=(F, 9)).pack(pady=2)
        bb = tk.Frame(win, bg=BG); bb.pack(pady=8)
        def write():
            if not state["png"]: set_result("warn", "Kein Bild", "Erst Vorschau erzeugen oder Bild wählen."); return
            png = state["png"]; win.destroy()
            set_result("busy", "Start-Logo schreiben …", "Neues Logo wird aufs Gerät geschrieben.")
            def w():
                try: act_change_splash(ip, png, reboot=rb.get(), hide_version=hv.get(), log=logln); set_result("ok", "Start-Logo getauscht ✓", "Beim nächsten Boot erscheint dein Logo.")
                except Exception as ex: set_result("err", "Logo-Tausch fehlgeschlagen", str(ex) + "  (FTP nötig?)")
            run_bg(w)
        def restore():
            win.destroy(); set_result("busy", "Original wiederherstellen …", "")
            def w():
                try: act_restore_splash(ip, reboot=rb.get(), log=logln); set_result("ok", "Original wiederhergestellt ✓", "Das dbx-Logo ist zurück.")
                except Exception as ex: set_result("err", "Fehler", str(ex))
            run_bg(w)
        Pill(bb, "Aufs Gerät schreiben", write, color=ACC).pack(side="left", padx=5)
        Pill(bb, "Original zurück", restore, color="#8a3a3a").pack(side="left", padx=5)
        try: show(os.path.join(logos_dir, "hackby_norman.png"))
        except Exception: pass

    for txt, kind, col in actions:
        Pill(bar, txt, lambda k=kind: act(k), color=col).pack(side="left", padx=4)
    for txt, kind, col in actions2:
        Pill(bar2, txt, lambda k=kind: act(k), color=col).pack(side="left", padx=4)
    logln("PA2 Manager bereit — kein Update-Check, kein Daten-Sharing, rein lokal.")
    app.mainloop()

# --------------------------------------------------------------------------
def main():
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        for d in discover(progress=lambda t: print(t)):
            print(f"  {d['ip']:16s} {d['mac']}  fw={d['firmware'] or '?'}")
    else:
        run_gui()

if __name__ == "__main__":
    main()
