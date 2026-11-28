# Changelog

What changed in each NetWatch release, newest first. Every release with its downloads is on the
[Releases page](https://github.com/Gyuri1999/netwatch/releases).

## Unreleased

Nothing yet.

## 1.18.2 — 2026-11-28

### Fixed

- **Windows: the app no longer refuses to open when Live capture cannot start.** On a real PC the app closed
  with "Python runtime state: finalizing…" because no network interface was found. It now opens in Demo and
  explains why in plain words (no network, or an antivirus such as COMODO running the app in isolation).
  The next start tries Live again.
- **Windows: "[WinError 87] The parameter is incorrect" at startup.** Seen on a real PC when the app was started
  as administrator. Starting the backend is retried in a way Windows accepts.
- **The app did not open after being copied from a Mac (for example Mac → USB stick → PC).** macOS leaves hidden
  `._*` files next to every file on such disks. `._default.yaml` was read as a detection rule, was not text, and
  the backend crashed. Hidden files are now ignored when loading rules and lessons, the Windows app does not copy
  them, and a rule file that is not UTF-8 is reported instead of stopping the app.
- **Windows: Live no longer starts on an interface called "?"** (0 packets, no explanation). If Npcap shows no
  matching adapter, the app says so and opens Demo.
- Windows: the "Live did not start" message only quotes the log of the current start, not an older error.
- **The Pentest page can no longer stay blank.** On a real Windows PC it showed only its title. If its data does
  not load, the page now says so and offers "Try again"; if one section fails, the tabs stay and the section says
  what went wrong. Unknown risk levels and hosts without a service list no longer break the page.
- **Windows: finding the network interface is more robust.** If PowerShell and `route` give no default route
  (for example when an antivirus blocks them), NetWatch asks the operating system which address it uses and
  picks that adapter.

## 1.18.1 — 2026-11-28

### Changed

- **Windows app no longer uses PyInstaller.** Antivirus programs often flag PyInstaller executables as
  malware (a false positive), which stopped the app on a real Windows 11 PC. `NetWatch.exe` is now a tiny
  launcher (about 80 lines of C#, source in `winapp/NetWatch.cs`) that only starts the bundled, PSF-signed
  Python with `launcher.py`. Nothing is packed or hidden: all the code ships as readable `.py` files.
  The app is still not code-signed, so Windows SmartScreen can still ask for confirmation the first time.
- The "open capture file" window on Windows is now the standard Windows file dialog.

## 1.18.0 — 2026-11-28

### Security
- **IP geolocation is now local.** NetWatch used to send every public address your network talked to, unencrypted,
  to ip-api.com. It now looks them up in the DB-IP Lite database shipped with the app, so none of them leave the
  computer and the map works offline. It gives country and provider, not city. Your own public IP is found with
  one HTTPS request. (IP Geolocation by DB-IP, https://db-ip.com) (#71)

### Changed
- Alerts caused by a P2P program (torrent, Stremio) carry an explanation, and blocklist hits during P2P are low
  instead of medium. A hit on a botnet (C2) list stays high. (#70)

### Fixed
- **Windows app: no more silent failure at startup.** If files are missing (the app was run from inside the zip,
  or an antivirus removed some of them) a message says what is missing, why, and what to do. Any other startup
  error is shown and logged. The Windows build is now also tested from a folder with Greek letters and spaces. (#73)

## 1.17.2 — 2026-11-28

Fixes found while testing every tool on a second real home network.

### Fixed
- Device types are guessed only from ports that are really open. A LAN scan no longer turns the whole
  network into "12 printers" or "12 smart devices". (#63, #67)
- The assessment no longer counts your own NetWatch scan as an attack. (#64)
- Jitter with no packet loss is reported as "unsteady delay", low severity, instead of "packet loss". (#66)
- The same MAC address on several IPs is shown as a Wi‑Fi repeater and the devices behind it, not as
  phones with a random MAC. (#68)

### Added
- Port names for Tuya (6668), LPD (515), IPP (631), JetDirect (9100), RTSP (554) and MQTT (1883, 8883).
  A device with the Tuya port open is recognised as a smart device. (#65)

## 1.17.1 — 2026-11-26

Security and reliability. No new features.

### Security
- The map libraries (d3, topojson) and the world map now ship with the app instead of being loaded from a CDN.
  The map works with no Internet, and the page no longer loads code or data from a third party. (#57)
- The server sends security headers on every response (no framing by other sites, no referrer on outbound
  links, no MIME sniffing) and no longer reports its Python version. (#56)

### Fixed
- NetWatch's own LAN scan no longer raises "suspicious outbound port 4444 (Metasploit)" for every device. (#58)
- When the connection to the server is lost, the page says so and shows "Offline" instead of "All good"
  over old data. It reconnects on its own. (#59)
- The Demo/Live dialog no longer says "nothing leaves your computer". It names what NetWatch sends out. (#61)

### Added
- `CHANGELOG.md` and `SECURITY.md`. (#60)

## 1.17.0 — 2026-11-26

A calmer interface. Nothing was removed; screens were grouped and hidden behind views.

### Added
- **Menu views**: Home, Student, Technician and All. The sidebar shows 13, 24, 56 or 73 entries
  instead of 86. Hidden screens stay reachable with ⌘K. (#48)
- **Text size** (A, A+, A++) and a **reading mode** with more spacing and no italics, under
  Appearance → Accessibility. (#53)
- **Simpler Home** for learners: "Is everything OK?", up to three things to look at today, and the
  lesson card. Everything else moved under "More". (#55)

### Changed
- Similar screens are now one menu entry with tabs: Packets + Wireshark, Devices (five screens),
  Wi‑Fi, History, Cameras and Academy. Old links still open the right tab. (#49, #50, #51)
- Every screen has its own emoji, and seven screens have clearer names. Long menu labels wrap
  instead of being cut off. (#52)
- Each menu group has its own colour, and page tabs show an underline on the active tab. (#54)

### Fixed
- The Learning group was missing from the sidebar, and Packets had no menu entry at all. (#48)

## 1.16.3 — 2026-11-26

### Fixed
- **Mac app: LAN scans found no open ports.** macOS hides the network card's MAC address from the app,
  and NetWatch sent ARP requests with the placeholder `02:00:00:00:00:00`, which made the router stop
  answering for a few seconds. NetWatch now uses the real MAC, or sends nothing. (#46)
- Home and lab networks that both use `192.168.1.x` no longer mix: scans are remembered per network,
  identified by the router's MAC address. (#45)

## 1.16.2 — 2026-11-26

Fixes found while testing every tool on a real network.

### Fixed
- LAN scan finds Wi‑Fi devices that were asleep, and no longer loses open ports on routers that
  silently drop closed ones. (#41, #44)
- No false "NXDOMAIN flood" alert from reverse DNS lookups, and an unanswered ARP probe is no longer
  reported as "ARP spoofing". (#39, #40)
- Port 1723 is named PPTP and flagged as a broken VPN. (#37)
- The TLS audit accepts a bare IP address. (#38)
- The pentest report explains missed slow-attack variants as detection thresholds, not gaps. (#42)
- Secret scan: placeholders such as "app-password" are ignored, and file paths use `/` on Windows. (#36, #43)

## 1.16.1 — 2026-11-26

### Added
- **Forgotten secrets**: finds passwords, keys and tokens in your own project folder and its git
  history. Values are always masked. (#35)
- Email domain check gives a "can someone spoof you?" verdict and checks the SPF 10-lookup limit,
  dead includes, DMARC subdomain policy and reports. (#34)

### Fixed
- DNS lookups retry over TCP when the UDP answer is truncated. (#34)

## 1.16.0 — 2026-11-25

### Added
- **Mac app: Live mode without a password.** A one-time setup gives your user access to packet capture,
  with Touch ID where available. An in-app screen explains why admin rights are needed. (#29, #30, #31)

### Fixed
- A locally built app is no longer replaced by the auto-updater. (#32)

## Earlier versions

Versions 1.0 to 1.15.0 are described on the [Releases page](https://github.com/Gyuri1999/netwatch/releases).
