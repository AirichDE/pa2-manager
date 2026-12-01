#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pa2_splash_tool.py — Splash-Bitmap aus PA2_Controller holen, bearbeiten, zurückschreiben

Reverse-Engineered (dbx DriveRack PA2):
  - Splash: 128×44 px, 1 Bit/Pixel, MSB first, 704 Bytes
  - Live-Firmware 1.2.0.1 (8961963 B): Offset 0x5CE891
  - Älterer Build (9024712 B): Offset 0x5DCF10
  - Dateizugriff auf dem Gerät: SFTP/SSH als root (Ethernet).
    UsbSerial ist nur Konsole — kein Dateitransfer.

Beispiele:
  python pa2_splash_tool.py extract PA2_Controller -o splash.png
  python pa2_splash_tool.py inject PA2_Controller splash.png -o PA2_Controller.mod
  python pa2_splash_tool.py pull --host 192.168.20.172 -o PA2_Controller
  python pa2_splash_tool.py push PA2_Controller.mod --host 192.168.20.172
  python pa2_splash_tool.py gui
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import sys
import tempfile
import time
from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFont, ImageOps
except ImportError:
    print("Pillow fehlt: pip install pillow", file=sys.stderr)
    raise

# Bekannte Splash-Offsets (file offset)
KNOWN_SIZES = {
    8961963: 0x5CE891,  # Live 1.2.0.1
    9024712: 0x5DCF10,  # älteres Backup
}
SPLASH_W = 128
SPLASH_H = 44
SPLASH_BYTES = (SPLASH_W // 8) * SPLASH_H  # 704
FIRMWARE_BLOCK = 0x5C4D38  # nur im Live-Build verifiziert
HOSTKEY_DEFAULT = "ssh-rsa 2048 MZMzuWNf3Y1iwCPvJ1O6vtigQ5Enq2Ww2UJKMAox0fE"
REMOTE_CTRL = "/mnt/nandfs/usr/PA2_Controller"


# ---------------------------------------------------------------------------
# Bitmap codec
# ---------------------------------------------------------------------------

def decode_1bpp(data: bytes, w: int = SPLASH_W, h: int = SPLASH_H, msb_first: bool = True) -> Image.Image:
    if len(data) < (w // 8) * h:
        raise ValueError(f"Bitmap zu kurz: {len(data)} < {(w // 8) * h}")
    img = Image.new("1", (w, h), 0)
    px = img.load()
    row = w // 8
    for y in range(h):
        for x in range(w):
            bi = y * row + x // 8
            bit = 7 - (x % 8) if msb_first else (x % 8)
            px[x, y] = 1 if (data[bi] >> bit) & 1 else 0
    return img


def encode_1bpp(im: Image.Image, msb_first: bool = True) -> bytes:
    im = im.convert("1")
    w, h = im.size
    if (w, h) != (SPLASH_W, SPLASH_H):
        im = im.resize((SPLASH_W, SPLASH_H), Image.Resampling.NEAREST)
        w, h = SPLASH_W, SPLASH_H
    out = bytearray((w // 8) * h)
    px = im.load()
    row = w // 8
    for y in range(h):
        for x in range(w):
            if px[x, y]:
                bi = y * row + x // 8
                bit = 7 - (x % 8) if msb_first else (x % 8)
                out[bi] |= 1 << bit
    return bytes(out)


def png_to_splash(path: Path, threshold: int = 128) -> bytes:
    """PNG/JPG → 128×44 1-bpp Splash. Helle Pixel = Vordergrund."""
    im = Image.open(path).convert("L")
    im = ImageOps.contain(im, (SPLASH_W, SPLASH_H), Image.Resampling.LANCZOS)
    canvas = Image.new("L", (SPLASH_W, SPLASH_H), 0)
    x = (SPLASH_W - im.size[0]) // 2
    y = (SPLASH_H - im.size[1]) // 2
    canvas.paste(im, (x, y))
    bw = canvas.point(lambda p: 255 if p >= threshold else 0, mode="1")
    return encode_1bpp(bw)


def splash_to_png(data: bytes, path: Path, bg=(40, 40, 210), fg=(255, 255, 255)) -> None:
    mono = decode_1bpp(data)
    rgb = Image.new("RGB", mono.size, bg)
    for y in range(mono.size[1]):
        for x in range(mono.size[0]):
            if mono.getpixel((x, y)):
                rgb.putpixel((x, y), fg)
    path.parent.mkdir(parents=True, exist_ok=True)
    rgb.save(path)


def render_text_splash(line1: str, line2: str) -> bytes:
    font_path = None
    for p in (
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\tahomabd.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ):
        if Path(p).exists():
            font_path = p
            break
    best = None
    for size2 in range(18, 10, -1):
        size1 = max(10, size2 - 3)
        f1 = ImageFont.truetype(font_path, size1) if font_path else ImageFont.load_default()
        f2 = ImageFont.truetype(font_path, size2) if font_path else ImageFont.load_default()
        tmp = Image.new("1", (SPLASH_W, SPLASH_H), 0)
        d = ImageDraw.Draw(tmp)
        b1 = d.textbbox((0, 0), line1, font=f1)
        b2 = d.textbbox((0, 0), line2, font=f2)
        w1, h1 = b1[2] - b1[0], b1[3] - b1[1]
        w2, h2 = b2[2] - b2[0], b2[3] - b2[1]
        gap = 3
        if w1 <= 110 and w2 <= 110 and h1 + gap + h2 <= 40:
            best = (f1, f2, b1, b2, w1, h1, w2, h2, gap)
            break
    if not best:
        raise RuntimeError("Text passt nicht in 128×44")
    f1, f2, b1, b2, w1, h1, w2, h2, gap = best
    im = Image.new("1", (SPLASH_W, SPLASH_H), 0)
    d = ImageDraw.Draw(im)
    total = h1 + gap + h2
    y0 = (SPLASH_H - total) // 2 + 3
    d.text(((SPLASH_W - w1) // 2, y0 - b1[1]), line1, fill=1, font=f1)
    d.text(((SPLASH_W - w2) // 2, y0 + h1 + gap - b2[1]), line2, fill=1, font=f2)
    return encode_1bpp(im)


# ---------------------------------------------------------------------------
# Binary locate / patch
# ---------------------------------------------------------------------------

def find_splash_offset(blob: bytes) -> int:
    if len(blob) in KNOWN_SIZES:
        off = KNOWN_SIZES[len(blob)]
        if off + SPLASH_BYTES <= len(blob):
            return off
    # Heuristik: Suche nach typischem dbx-Logo-Muster (viele Nullen + 0x0f 0x3c)
    sig = bytes.fromhex("00000000000f3c000000000000000000")
    idx = blob.find(sig)
    if idx >= 0:
        # Zeilenanfang ≈ 16-Byte aligned splash start
        return idx - (idx % 16) if idx >= 0 else idx
    raise ValueError(
        f"Splash-Offset unbekannt (Dateigröße {len(blob)}). "
        f"Bekannt: {sorted(KNOWN_SIZES)}"
    )


def extract_splash(controller: Path, out_png: Path) -> int:
    blob = controller.read_bytes()
    off = find_splash_offset(blob)
    splash_to_png(blob[off : off + SPLASH_BYTES], out_png)
    return off


def inject_splash(
    controller: Path,
    splash_bytes: bytes,
    out_path: Path,
    blank_firmware_text: bool = True,
) -> int:
    if len(splash_bytes) != SPLASH_BYTES:
        raise ValueError(f"Splash muss {SPLASH_BYTES} Bytes sein, ist {len(splash_bytes)}")
    blob = bytearray(controller.read_bytes())
    off = find_splash_offset(blob)
    blob[off : off + SPLASH_BYTES] = splash_bytes
    # Firmware/V/Version-Overlay ausblenden (nur wenn Block wie Live-Build aussieht)
    if blank_firmware_text and len(blob) == 8961963:
        block = blob[FIRMWARE_BLOCK : FIRMWARE_BLOCK + 24]
        if block.startswith(b"Firmware") or block.startswith(b"Hack By"):
            blob[FIRMWARE_BLOCK : FIRMWARE_BLOCK + 8] = b"\x00" * 8
            blob[FIRMWARE_BLOCK + 12 : FIRMWARE_BLOCK + 14] = b"\x00" * 2
            blob[FIRMWARE_BLOCK + 16 : FIRMWARE_BLOCK + 24] = b"\x00" * 8
    out_path.write_bytes(blob)
    return off


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Device I/O (SFTP over Ethernet — PA2 file path)
# ---------------------------------------------------------------------------

def _sftp_connect(host: str, user: str, password: str, port: int = 22):
    try:
        import paramiko
    except ImportError:
        raise SystemExit("paramiko fehlt: pip install paramiko")

    # Alte QNX-SSH: ssh-rsa + hmac-sha1
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    sock = __import__("socket").create_connection((host, port), timeout=12)
    transport = paramiko.Transport(sock)
    try:
        sec = transport.get_security_options()
        sec.key_types = ("ssh-rsa", "ssh-dss")
        sec.kex = (
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group1-sha1",
        )
        sec.digests = ("hmac-sha1", "hmac-md5", "hmac-sha2-256")
    except Exception:
        pass
    transport.connect(username=user, password=password)
    sftp = paramiko.SFTPClient.from_transport(transport)
    return client, transport, sftp


def device_pull(host: str, dest: Path, user: str = "root", password: str = "admin@12") -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    _client, transport, sftp = _sftp_connect(host, user, password)
    try:
        print(f"Lade {REMOTE_CTRL} …")
        sftp.get(REMOTE_CTRL, str(dest))
    finally:
        sftp.close()
        transport.close()
    print(f"OK → {dest} ({dest.stat().st_size} Bytes, sha256={sha256_file(dest)[:16]}…)")
    return dest


def device_push(
    host: str,
    local: Path,
    user: str = "root",
    password: str = "admin@12",
    reboot: bool = False,
) -> None:
    if not local.is_file():
        raise FileNotFoundError(local)
    _client, transport, sftp = _sftp_connect(host, user, password)
    try:
        remote_new = REMOTE_CTRL + ".mod_upload"
        remote_bak = REMOTE_CTRL + ".bak_splash_tool"
        print(f"Upload → {remote_new} ({local.stat().st_size} B)")
        # QNX SFTP mag kein Resume/.filepart
        with local.open("rb") as f, sftp.file(remote_new, "wb") as rf:
            shutil.copyfileobj(f, rf, length=64 * 1024)
        # Backup + Replace über SSH-Exec (mv funktioniert bei laufendem Binary)
        chan = transport.open_session()
        cmd = (
            f"cp {REMOTE_CTRL} {remote_bak} 2>/dev/null; "
            f"mv {REMOTE_CTRL} {REMOTE_CTRL}.replaced_live; "
            f"cp {remote_new} {REMOTE_CTRL}; "
            f"chmod 775 {REMOTE_CTRL}; "
            f"ls -l {REMOTE_CTRL}"
        )
        chan.exec_command(cmd)
        out = chan.recv(4096).decode("latin1", "replace")
        err = chan.recv_stderr(4096).decode("latin1", "replace")
        print(out or err)
        if reboot:
            chan2 = transport.open_session()
            chan2.exec_command("/proc/boot/shutdown")
            time.sleep(1)
            print("Reboot ausgelöst.")
    finally:
        sftp.close()
        transport.close()


def device_reboot(host: str, user: str = "root", password: str = "admin@12") -> None:
    # Telnet ist auf PA2 zuverlässig für shutdown
    try:
        import telnetlib
    except ImportError:
        # Python 3.13+: Fallback SSH
        _c, transport, sftp = _sftp_connect(host, user, password)
        try:
            chan = transport.open_session()
            chan.exec_command("/proc/boot/shutdown")
            time.sleep(1)
        finally:
            sftp.close()
            transport.close()
        print("Reboot (SSH).")
        return

    tn = telnetlib.Telnet(host, 23, timeout=10)
    tn.read_until(b"login:", timeout=8)
    tn.write(user.encode() + b"\r\n")
    tn.read_until(b"Password:", timeout=6)
    tn.write(password.encode() + b"\r\n")
    tn.read_until(b"# ", timeout=8)
    tn.write(b"/proc/boot/shutdown\r\n")
    time.sleep(2)
    tn.close()
    print("Reboot (Telnet).")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_extract(args: argparse.Namespace) -> None:
    off = extract_splash(Path(args.controller), Path(args.output))
    print(f"Splash @ {hex(off)} → {args.output}")


def cmd_inject(args: argparse.Namespace) -> None:
    if args.text:
        parts = args.text.split("/", 1)
        line1 = parts[0].strip()
        line2 = parts[1].strip() if len(parts) > 1 else ""
        splash = render_text_splash(line1, line2 or " ")
    else:
        if not args.image:
            raise SystemExit("inject braucht ein Bild oder --text")
        splash = png_to_splash(Path(args.image), threshold=args.threshold)
    out = Path(args.output)
    off = inject_splash(Path(args.controller), splash, out, blank_firmware_text=not args.keep_fw_text)
    # Vorschau neben Output
    preview = out.with_suffix(".preview.png")
    splash_to_png(splash, preview)
    print(f"Patch @ {hex(off)} → {out}")
    print(f"Vorschau → {preview}")


def cmd_pull(args: argparse.Namespace) -> None:
    device_pull(args.host, Path(args.output), args.user, args.password)
    if args.extract:
        png = Path(args.output).with_suffix(".splash.png")
        off = extract_splash(Path(args.output), png)
        print(f"Splash @ {hex(off)} → {png}")


def cmd_push(args: argparse.Namespace) -> None:
    device_push(args.host, Path(args.controller), args.user, args.password, reboot=args.reboot)


def cmd_gui(_args: argparse.Namespace) -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("PA2 Splash Tool")
    root.geometry("640x520")

    host_var = tk.StringVar(value="192.168.20.172")
    user_var = tk.StringVar(value="root")
    pw_var = tk.StringVar(value="admin@12")
    ctrl_var = tk.StringVar(value="")
    img_var = tk.StringVar(value="")
    status = tk.StringVar(value="Bereit. Verbindung = Ethernet/SFTP (nicht UsbSerial).")

    work = Path(tempfile.gettempdir()) / "pa2_splash_tool"
    work.mkdir(exist_ok=True)

    def set_status(msg: str) -> None:
        status.set(msg)
        root.update_idletasks()

    def browse_ctrl() -> None:
        p = filedialog.askopenfilename(title="PA2_Controller")
        if p:
            ctrl_var.set(p)

    def browse_img() -> None:
        p = filedialog.askopenfilename(
            title="Splash-Bild",
            filetypes=[("Bilder", "*.png;*.jpg;*.jpeg;*.bmp"), ("Alle", "*.*")],
        )
        if p:
            img_var.set(p)

    def do_pull() -> None:
        try:
            dest = work / "PA2_Controller.live"
            set_status("Lade vom Gerät …")
            device_pull(host_var.get().strip(), dest, user_var.get(), pw_var.get())
            ctrl_var.set(str(dest))
            png = work / "splash_current.png"
            extract_splash(dest, png)
            set_status(f"Geholt. Splash → {png}")
            messagebox.showinfo("Pull", f"Controller + Splash gespeichert unter:\n{work}")
        except Exception as e:
            messagebox.showerror("Fehler", str(e))
            set_status(f"Fehler: {e}")

    def do_extract() -> None:
        try:
            ctrl = Path(ctrl_var.get())
            png = filedialog.asksaveasfilename(
                defaultextension=".png", initialfile="splash.png"
            )
            if not png:
                return
            off = extract_splash(ctrl, Path(png))
            set_status(f"Extrahiert @ {hex(off)}")
            messagebox.showinfo("Extract", f"Splash gespeichert:\n{png}")
        except Exception as e:
            messagebox.showerror("Fehler", str(e))

    def do_inject() -> None:
        try:
            ctrl = Path(ctrl_var.get())
            img = Path(img_var.get())
            if not ctrl.is_file() or not img.is_file():
                raise FileNotFoundError("Controller und Bild wählen")
            out = work / "PA2_Controller.mod"
            splash = png_to_splash(img)
            off = inject_splash(ctrl, splash, out)
            splash_to_png(splash, work / "splash_mod_preview.png")
            ctrl_var.set(str(out))
            set_status(f"Gepatcht @ {hex(off)} → {out}")
            messagebox.showinfo("Inject", f"Mod fertig:\n{out}\nVorschau in {work}")
        except Exception as e:
            messagebox.showerror("Fehler", str(e))

    def do_push() -> None:
        try:
            ctrl = Path(ctrl_var.get())
            if not messagebox.askyesno(
                "Push",
                f"{ctrl.name} nach {host_var.get()} schreiben?\n"
                "Original wird auf dem Gerät als .bak_splash_tool gesichert.",
            ):
                return
            set_status("Schreibe auf Gerät …")
            device_push(host_var.get().strip(), ctrl, user_var.get(), pw_var.get(), reboot=False)
            if messagebox.askyesno("Reboot", "Jetzt neu starten?"):
                device_reboot(host_var.get().strip(), user_var.get(), pw_var.get())
            set_status("Push fertig.")
        except Exception as e:
            messagebox.showerror("Fehler", str(e))
            set_status(f"Fehler: {e}")

    frm = ttk.Frame(root, padding=12)
    frm.pack(fill=tk.BOTH, expand=True)

    ttk.Label(frm, text="Gerät (Ethernet-IP)").grid(row=0, column=0, sticky="w")
    ttk.Entry(frm, textvariable=host_var, width=24).grid(row=0, column=1, sticky="we")
    ttk.Label(frm, text="User").grid(row=1, column=0, sticky="w")
    ttk.Entry(frm, textvariable=user_var, width=16).grid(row=1, column=1, sticky="w")
    ttk.Label(frm, text="Passwort").grid(row=2, column=0, sticky="w")
    ttk.Entry(frm, textvariable=pw_var, width=16, show="*").grid(row=2, column=1, sticky="w")

    ttk.Separator(frm).grid(row=3, column=0, columnspan=3, sticky="we", pady=8)

    ttk.Label(frm, text="PA2_Controller").grid(row=4, column=0, sticky="w")
    ttk.Entry(frm, textvariable=ctrl_var, width=48).grid(row=4, column=1, sticky="we")
    ttk.Button(frm, text="…", width=3, command=browse_ctrl).grid(row=4, column=2)

    ttk.Label(frm, text="Neues Splash-Bild").grid(row=5, column=0, sticky="w")
    ttk.Entry(frm, textvariable=img_var, width=48).grid(row=5, column=1, sticky="we")
    ttk.Button(frm, text="…", width=3, command=browse_img).grid(row=5, column=2)

    btns = ttk.Frame(frm)
    btns.grid(row=6, column=0, columnspan=3, pady=12, sticky="w")
    ttk.Button(btns, text="1. Vom Gerät laden", command=do_pull).pack(side=tk.LEFT, padx=4)
    ttk.Button(btns, text="2. Splash extrahieren", command=do_extract).pack(side=tk.LEFT, padx=4)
    ttk.Button(btns, text="3. Neues Bild einfügen", command=do_inject).pack(side=tk.LEFT, padx=4)
    ttk.Button(btns, text="4. Auf Gerät schreiben", command=do_push).pack(side=tk.LEFT, padx=4)

    ttk.Label(frm, textvariable=status, wraplength=580).grid(
        row=7, column=0, columnspan=3, sticky="w", pady=8
    )
    note = (
        "Hinweis: Datei-Transfer läuft über SFTP/Ethernet (root).\n"
        "UsbSerial am PA2 ist nur eine Serielle Konsole — damit lassen sich keine Bitmaps kopieren.\n"
        "Splash-Format: 128×44, monochrom. Beliebige PNG werden skaliert/zentriert."
    )
    ttk.Label(frm, text=note, foreground="#444", wraplength=580, justify=tk.LEFT).grid(
        row=8, column=0, columnspan=3, sticky="w"
    )

    frm.columnconfigure(1, weight=1)
    root.mainloop()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="PA2 Splash Bitmap Tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("extract", help="Splash aus PA2_Controller → PNG")
    e.add_argument("controller")
    e.add_argument("-o", "--output", default="splash.png")
    e.set_defaults(func=cmd_extract)

    i = sub.add_parser("inject", help="PNG/Text in PA2_Controller patchen")
    i.add_argument("controller")
    i.add_argument("image", nargs="?", help="PNG/JPG (oder --text nutzen)")
    i.add_argument("-o", "--output", default="PA2_Controller.mod")
    i.add_argument("--text", help='z.B. "Hack By/NORMAN"')
    i.add_argument("--threshold", type=int, default=128)
    i.add_argument("--keep-fw-text", action="store_true")
    i.set_defaults(func=cmd_inject)

    pl = sub.add_parser("pull", help="PA2_Controller per SFTP holen")
    pl.add_argument("--host", default="192.168.20.172")
    pl.add_argument("--user", default="root")
    pl.add_argument("--password", default="admin@12")
    pl.add_argument("-o", "--output", default="PA2_Controller.live")
    pl.add_argument("--extract", action="store_true")
    pl.set_defaults(func=cmd_pull)

    ps = sub.add_parser("push", help="modifizierten Controller zurückspielen")
    ps.add_argument("controller")
    ps.add_argument("--host", default="192.168.20.172")
    ps.add_argument("--user", default="root")
    ps.add_argument("--password", default="admin@12")
    ps.add_argument("--reboot", action="store_true")
    ps.set_defaults(func=cmd_push)

    g = sub.add_parser("gui", help="Einfache Oberfläche")
    g.set_defaults(func=cmd_gui)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
