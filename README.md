# PA2 Manager — dbx DriveRack PA2 Toolkit

A small, fast GUI toolkit for the **dbx DriveRack PA2** loudspeaker management
system. It finds the device on your network by itself (like the official
"DriveRack PA2 Application"), shows the access status at a glance, and lets you
back up, restore, mod the boot logo, push files, enable SSH and check NAND
health — all **content‑verified and brick‑safe**.

> ⚠️ **For working on your own device.** This is right‑to‑repair / reverse‑
> engineering tooling. No warranty — see the disclaimer at the bottom. No
> proprietary dbx/Harman firmware is included in this repository.

```bash
pip install pillow
python pa2_manager.py          # GUI
python pa2_manager.py scan     # discovery only (CLI)
```

![two action rows: Start-Logo · Backup · Push file · Restore presets / SSH · NAND · U41 · Reboot]

---

## ⚠️ This tool uses TELNET, not SSH

All root actions go over **Telnet (port 23)**, **not SSH**. Why:

- The PA2 runs **QNX 6.5.0** with an **OpenSSH 5.2 from 2009**. Its SSH config has
  `PermitRootLogin no` and `AllowUsers sftpguest` — **root cannot log in over SSH**.
- That old SSH only offers legacy MAC algorithms (`hmac-sha1`, `hmac-md5`).
  **Modern clients (e.g. Bitvise) refuse to connect** ("no mutually supported
  MAC"). Only WinSCP/PuTTY/OpenSSH with legacy flags work.
- **Telnet gives a direct root shell** (`root` / `admin@123`) with no algorithm
  trouble. So this tool uses Telnet for root commands and **FTP** for file
  transfer.

> Telnet is unencrypted — fine on a local bench network, don't use it over the
> internet.

---

## Factory credentials (from reverse engineering)

| Service | Port | User / Password | Access |
|---|---|---|---|
| Telnet | 23 | `root` / `admin@123` | full root shell (no chroot) |
| FTP | 21 | `pa2ftp` / `ftpadmin@123` | `/mnt/nandfs/pa2ftp` only (chroot) |
| SFTP | 22 | `sftpguest` / `harman123` | home only (chroot), no root |

The root password `admin@123` was recovered from the `/etc/shadow` hash
`EGsKRyqLTRsok` (DES‑crypt, cracked with hashcat). The FTP credentials are
embedded in the firmware's `StartUp` script (and in the official Windows app).

---

## How discovery works

No proprietary HiQnet protocol needed: the tool **ping‑sweeps** your local `/24`,
reads the **ARP table** and keeps the entries whose MAC starts with the Harman
OUI **`00:0F:D7`**. Each hit is confirmed via the **FTP banner** (`QNXNTO‑ftpd`)
and the firmware is read from `/mnt/nandfs/version.txt`. Several PA2s all show up.
It checks the ARP cache first, so a device that is already known appears in ~0.1 s.

---

## Features

### 🔎 Device search + access status
Finds every PA2 on the network (IP, MAC, firmware). Selecting one shows three
status badges — **FTP / Telnet / SSH** — each green/red with the login details.
The SSH badge also tells you whether **root‑SSH is enabled** or still blocked.

### 🖼 Start‑Logo (boot splash)
Replaces the dbx boot logo in `PA2_Controller` with your own **128×44, 1‑bpp**
image (white on blue). Includes a **text generator** (two lines → logo, auto‑
shrinks to fit), **templates**, your own PNG, an optional **"hide firmware
version"** toggle (blanks the `Firmware V x.x.x` text so only your logo shows),
and **"restore original"**. Splash sprite offset: `0x5CE891` on firmware 1.2.0.1
(8 961 963‑byte binary).

### 💾 Backup
Downloads presets, speaker tunings, amp data (directly over FTP) plus the
binaries, configs, factory data and startup scripts (staged via `pa2ftp`). A full
backup is ~1 300 files / ~25 MB.

### 📄 Push file
Uploads **any single device file** (≤ ~9 MB) to a target path — e.g. a new
`PA2_Controller`, `StartUp`, a preset or a config. Same safety as the logo flash:
**upload → cksum verify → backup (`.bak_push`) → copy → chmod → verify → auto‑
restore on mismatch.** It refuses files > 12 MB (that would be a full image —
USB only).

### 📥 Restore presets
Pushes your saved presets back after a test or factory reset: all presets →
`pa2ftp/presets/`, plus `Current.preset`, `PA2Controller.xml`, `PA2LockOut.xml`
to their places. ~100 presets in ~30 s.

### 🔓 Enable SSH
Patches `sshd_config` (`PermitRootLogin yes` + `root` in `AllowUsers`), backs up
the original and restarts sshd — in case you prefer SFTP/SSH over Telnet.

### 🩺 NAND health check
Runs `etfsctl`, counts bad blocks and gives an **at‑a‑glance verdict** (healthy /
watch / replace) plus the **replacement part** so you can order one in time:
**Winbond W29N02GV** (SLC NAND, 2 Gbit / 256 MB, TSOP‑48, 3.3 V). Alternatives:
Micron MT29F2G08ABAEA, Macronix MX30LF2G18AC.

### ℹ U41 info
Explains the **U41 boot SPI flash** (Winbond W25Q32JV, 4 MB): AT91 bootstrap +
QNX IPL, the **MAC address in the last 6 bytes** (`0x3FFFFA`), and what you can do
with it (change MAC, back up/restore boot, SAM‑BA brick recovery).

### ⟳ Reboot
Sends `shutdown` (QNX reboots).

**No update check, no data sharing, no telemetry** — purely local.

---

## USB full firmware flash (factory restore / un‑brick)

The Ethernet tools above are for file‑level changes. To write the **complete NAND
image** (factory reset, or recover a device whose filesystem is wrecked) you use
the official **PA2 Manufacturing Updater over USB** — not Ethernet.

> This **erases everything** (presets, mods, settings) → back to factory. Back up
> your presets first (💾 Backup) and restore them afterwards (📥 Restore presets).
> It is **recovery‑safe**: the U41 bootstrap always boots the CPU back into a
> flashable state, so you can re‑flash as often as needed.

1. **Power off** the device.
2. **Erase firmware:** power on while holding **RECALL + SUB** together; wait for
   the erase/countdown to finish ("done").
3. **Enter flash mode:** power‑cycle and power on holding **RECALL only** →
   "SDC USB enabled" appears. *(This step is essential — without it the updater
   times out with "failed to open remote file".)*
4. Make sure the USB driver is installed — the device shows up as **PA2 USB Device
   (COMx)** (VID_1210 PID_0603). If Windows shows an unknown "PA2", point the
   driver update at the included `PA2.inf`.
5. Run **PA2ManufacturingUpdater.exe**, pick the **COM port**, **Browse** to the
   `PA2image`, press **Connect**, then **Update**. Wait for "Program done"; the
   device restarts.
6. Back in PA2 Manager: **📥 Restore presets** → your backup folder → done.

(The Manufacturing Updater, `PA2.inf` and `PA2image` are Harman's files and are
**not** part of this repo. Obtain them from dbx.)

---

## Safety / recovery

- Every write is **content‑verified with a POSIX `cksum`** (download, upload and
  after writing), then **auto‑restored** from a backup if the result doesn't match
  — so a flaky transfer can't brick the device.
- `inetd` (telnet/ftp) starts in `StartUp` **before** `PA2_Controller`, so even a
  bad `PA2_Controller` still lets you telnet in and restore from `*.bak_mgr`.
- All device access is **serialized** (one connection at a time) — the QNX box has
  very few connection slots, and concurrent FTP+telnet overloads its tiny ftpd.
  **Tip:** don't run the GUI and other tools against the device at the same time.

### Manual recovery (if a `PA2_Controller` write ever hangs the 2nd splash)
```sh
# telnet root@<ip>  (root / admin@123)
cp -f /mnt/nandfs/usr/PA2_Controller.bak_mgr /mnt/nandfs/usr/PA2_Controller
chmod 775 /mnt/nandfs/usr/PA2_Controller
shutdown
```

---

## Reverse‑engineering background

- **CPU:** Atmel **AT91SAM9G35** (ARM926). **OS:** QNX Neutrino 6.5.0.
- **Front panel:** its own **ARM Cortex‑M** (`FrontPanel.bin`) over UART `/dev/ser3`.
  `PA2_Controller` renders the UI and streams the framebuffer to the panel; fonts
  (`Font3x5…8x16`) and logos are bitmaps inside `PA2_Controller`.
- **Boot chain:** SAM9G35 ROM → bootstrap + QNX IPL in the **U41 SPI flash
  (W25Q32JV)** → QNX IFS (NAND `/dev/etfs1`) → QNX → `StartUp` → `PA2_Controller`.
- **MAC address:** last 6 bytes of U41 (`0x3FFFFA`) — `macAddress.txt` is only a
  display file.
- **Two update paths:** full NAND image via **USB** (erase + reinstall), or
  incremental `updPA2Tar` via FTP + reboot (`tar` to `/` + `cksum -o2`).
- The device has a **minimal userland** (cat/cp/mv/grep/cmp; **no** dd/head/tail/
  od/sed), which is why file patching is done by transferring whole files and
  verifying by `cksum`.

---

## Files

| File | What |
|---|---|
| `pa2_manager.py` | the GUI toolkit (discovery + all actions) |
| `pa2_splash_tool.py` | standalone splash CLI/GUI (pull/inject/push) |
| `pa2preset.py` | parser/viewer for `.preset` files |
| `logos/` | example boot‑logo templates (128×44) |

---

## Disclaimer

This software is provided **as‑is, without any warranty**, for use on hardware you
own, for repair, research and personal modification. Firmware changes are at your
own risk — always make a backup first. "dbx" and "DriveRack" are trademarks of
Harman International; this project is **not affiliated with or endorsed by** dbx or
Harman, and contains **no** proprietary firmware.

## License

MIT — see `LICENSE`.
