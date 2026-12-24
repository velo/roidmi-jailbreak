# AGENTS.md

Guidance for agents working in this repo.

## What this is

One-shot root jailbreak for the ROIDMI EVE vacuum (roidmi.vacuum.v60,
fw 1.1.0_2404, RK3308, kernel 4.4.143) over the Mi Home LAN protocol.
No firmware flash, no serial console: everything rides the factory
`set-voice` miio action. `README.md` is the user-facing guide (written
as ROIDMI service documentation — keep that voice); `pwn.py` is the tool.

## Layout

- `pwn.py` — the jailbreak. `python3 pwn.py --robot <IP> --token-file <f>`
  (needs `python-miio==0.5.12`). Idempotent; re-running is safe.
- `README.md` — the guide. Sections mirror what pwn.py does; if you change
  the chain, update both.

## Testing against a real robot

You need: robot on the same LAN, its miio token, and a Linux box to run
pwn.py from (it serves the payload pack over HTTP on :8099 — the robot
must reach you). A run takes ~5–15 min; the robot processes one voice
action every ~30 s and is genuinely flaky (a fire can take minutes to
land). Patience beats re-firing: burst-firing wedges the voice apply
handler for ~30–60 s.

Verify after a run:

```bash
ssh -i ~/.ssh/roidmi_rsa -o HostKeyAlgorithms=ssh-rsa \
    -o PubkeyAcceptedAlgorithms=ssh-rsa root@<ROBOT_IP> 'id; cat /proc/uptime'
# expect uid=0; then reboot: sync; busybox reboot -f  (back in ~30 s)
```

## The payload rules (do not regress these)

The robot builds `rm -rf /tmp/music//* && tar -zxf /userdata/cfg/music/<NAME> -C /tmp/music && cp ...`
into a ~256-byte buffer and truncates. `<NAME>` starts at char 53 →
**~203 chars of Name survive**. Consequences, all proven live:

1. Marker echo (`==KX==> /tmp/Run/CacheData/voice.conf`) goes FIRST in
   every Name — it is the only step confirmation channel (miio prop 8.30
   reads that file, first 1024 bytes).
2. Every Name ends with `;#` — comments out the vendor's ` && tar && cp
   Q001.mp3` tail (protects the real factory voice in `sys/`, absorbs
   truncation).
3. Truncation must never land mid-token in a way that breaks parsing:
   an unclosed `(` kills the whole command (busybox ash parses the entire
   `-c` string up front; any syntax error = nothing runs). Keep Names
   short enough that parenthesized segments close before char 203, or
   put them early.
4. **Raw spaces are fine** in Names (the pack server parses the robot's
   space-riddled download request line leniently). Gotcha: Python's
   `BaseHTTPRequestHandler.handle_one_request()` pre-reads the request line
   into `self.raw_requestline` before calling `parse_request()` — read that,
   don't `readline()` again, or you parse the first *header* as the request
   line (that bug made `/pub` serve the pack, bricking `authorized_keys`).
   What matters: clean GETs put the pack on disk. Raw `'` ok;
   `\>` silently kills the segment. (`${IFS}` still works but costs ~4
   bytes per space against the budget.)
5. Whole miio action packet < ~1280 bytes.
6. miio `send("action")` returns a dict `{'code': 0}` — not a list.
7. **The pack server must be listening** when you fire — connection-refused
   makes the handler abort the apply silently (action still ACKs `code 0`).
   A 404 response is fine.
8. **Markers must be unique per step AND per run** — voice.conf persists, and
   steps whose markers collapse to the same string verify against each other's
   echoes (that bug once made every step "pass" without running).

## Robot facts worth knowing

- `/` is read-only squashfs; `/oem` (20 MB) and `/userdata` (24 MB) are
  persistent ext2. `/data` → `/oem`. `/tmp` is tmpfs (120 MB, wipes on
  reboot). Storage is aging: mmc0 bus re-inits every ~52 s; `/oem` can
  briefly ENOENT. Keep the jailbreak footprint < 100 KB.
- dropbear is v2017.75: `~/.ssh/authorized_keys` (not `.dropbear/`),
  SHA-1 ssh-rsa only, no ed25519 client keys. Client must force
  `HostKeyAlgorithms=ssh-rsa PubkeyAcceptedAlgorithms=ssh-rsa`.
- `/` read-only → keys live at `/oem/root/.ssh/authorized_keys`
  (bind-mounted over `/root`) + mirror `/userdata/.ssh/authorized_keys`.
- Boot hook: `/data/bin/parse_json.sh` (sourced as root at boot, and
  double/triple-sourced — every launched service needs a ps-guard or a
  self-healing watchdog). `/tmp/AppRom/kill.sh` kills everything in
  AppRom on net reconfig; our services live in `/oem/bin` to stay clear.
- Vendor OTA = `sg.ots.io.mi.com` (FDS checkversion) via `*.mi.com` DNS;
  killed by the local dnsmasq blackhole. Map sync lives on Alibaba OSS —
  different domain, still works.
- Maps: `/tmp/Run/LastRecord/` (Grid.map, Binary.map, AreaSetting,
  CleanInfo.json), rebuilt/restored at boot, persists across reboots.
- Voice state: `/userdata/cfg/music_cfg` holds `{"voip_cur": ...}`; after
  every set-voice apply the handler rewrites it with `voip_cur` = the whole
  Name string (garbage, harmless). `__voice_fault` in it is a stale cosmetic
  value — actions keep processing, don't branch on it. Factory voice =
  `girl_en` (kept in `default/`; applying a package can delete the applied
  copy from `music/`, re-cp from `default/`). A truly wedged voice queue:
  kill `network_proxy` over SSH, the supervisor respawns it.
- Reboot: `sync; busybox reboot -f` (`reboot` in PATH is a dangling
  systemctl symlink).

## Repo hygiene

- Commits: single-line message, `-s -S`, no co-author trailers.
- Keep device-specific ids (MACs, tokens, LAN IPs) out of the repo;
  the guide uses `<ROBOT_IP>` placeholders on purpose.
