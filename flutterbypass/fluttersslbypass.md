# Flutter SSL Bypass & Burp Interception Setup (Pixel 6a)

Working notes + exact commands from getting Burp interception + system CA trust
working on a rooted Pixel 6a (Android 16, Magisk 30.7), and identifying Flutter apps.

> **Shell quirk:** the Kali shell used here drops `PATH` inside `$(...)` / loops.
> Use absolute paths (`/usr/bin/adb`, `/bin/grep`, ...) or put multi-step logic in a
> `.sh` file and run it with `/bin/bash script.sh`.

---

## 0. Why Flutter is special (the whole reason this is hard)

1. **Dart ignores the system proxy.** Flutter's `HttpClient` does NOT honour
   `settings put global http_proxy`. Setting a proxy shows ZERO Flutter traffic.
2. **Flutter bundles its own BoringSSL** (`libflutter.so`) with a compiled-in CA
   list + pinning. It ignores the Android system/user trust stores entirely.

So for a Flutter app you need: **transparent redirect** (force traffic to Burp) +
**Frida unpinning** (patch `ssl_verify` in `libflutter.so`). CA trust alone does
nothing for Flutter — it only helps normal/WebView/native apps.

---

## 1. Device recon

```bash
adb devices -l
# -> Pixel 6a (bluejay), physical, USB

# root / android version / proxy / device IP
adb shell "su -c 'id'"                       # uid=0 (Magisk) -> rooted
adb shell getprop ro.build.version.release   # 16
adb shell settings get global http_proxy     # :0 (none)
adb shell ip -f inet addr show wlan0 | grep inet   # 192.168.0.16/24

# host (Kali) IP
ip -4 addr show | grep inet                  # 172.16.128.9/16 (eth0)
```

**Key finding — network mismatch:** phone `192.168.0.x/24` vs host `172.16.x.x/16`.
No route between them, so a Wi-Fi proxy pointed at the host IP **cannot work**.

---

## 2. Burp listener check (via Burp MCP)

Burp proxy listener = `127.0.0.1:8080`, **loopback-only**. Confirms the host IP is
unreachable for proxying — must tunnel over USB with `adb reverse`.

---

## 3. Get traffic to Burp over USB (adb reverse)

`adb reverse` makes a port ON THE PHONE forward, through USB, to a port ON KALI.
Run it **on Kali**:

```bash
adb reverse tcp:8080 tcp:8080     # phone localhost:8080 -> Kali Burp
adb reverse --list                # UsbFfs tcp:8080 tcp:8080

# proxy on the phone points at ITS OWN loopback (the tunnel carries it to Kali):
adb shell settings put global http_proxy 127.0.0.1:8080
# clear when done:
adb shell settings delete global http_proxy
```

Use `127.0.0.1:8080` — NOT the host IP. `adb reverse` is lost on reboot/unplug.

---

## 4. CA trust — the big piece (Android 16 / APEX)

### 4a. Three trust stores
| Store | Path | Trusted by |
|---|---|---|
| User | `/data/misc/user/0/cacerts-added/` | almost nothing (apps ignore user certs on 7+) |
| System (legacy) | `/system/etc/security/cacerts/` | older paths |
| **APEX (real one on 14+)** | `/apex/com.android.conscrypt/cacerts/` | **what apps actually read on 14/15/16** |

Found a stale **mitmproxy** user cert (`c8750f0d.0`) and a disabled `mitm_cert`
Magisk module — no Burp cert anywhere. Burp default CA hash = `9a5ba575`.

### 4b. Convert Burp CA to Android's hashed format (on Kali)
```bash
cd ~/Downloads   # cacert.der exported from Burp
openssl x509 -inform DER -in cacert.der -out burp.pem
hash=$(openssl x509 -inform PEM -subject_hash_old -noout -in burp.pem)   # 9a5ba575
cp burp.pem "${hash}.0"
```

### 4c. Build a Magisk module `burp_cert`
Structure (mirrors the proven `mitm_cert` module + adds an APEX overlay script):
```
burp_cert/
  module.prop
  system/etc/security/cacerts/9a5ba575.0     # magic-mounts into /system store
  post-fs-data.sh                            # overlays the APEX store
```

`module.prop`:
```
[module]
id=burp_cert
name=Burp Suite CA
version=v1
versionCode=1
author=akuma
description=Burp Suite CA cert (system trust)
```

`post-fs-data.sh` (runs BEFORE zygote so the mount is inherited by all apps):
```sh
#!/system/bin/sh
MODDIR=${0%/*}
APEX_CERTS=/apex/com.android.conscrypt/cacerts

i=0
while [ ! -d "$APEX_CERTS" ] && [ "$i" -lt 10 ]; do sleep 1; i=$((i+1)); done
[ -d "$APEX_CERTS" ] || exit 0

STAGE=/dev/burp_cacerts_stage
rm -rf "$STAGE"; mkdir -p "$STAGE"
cp -f "$APEX_CERTS"/* "$STAGE"/ 2>/dev/null
cp -f "$MODDIR"/system/etc/security/cacerts/*.0 "$STAGE"/ 2>/dev/null

if mount -t tmpfs tmpfs "$APEX_CERTS"; then
  cp -f "$STAGE"/* "$APEX_CERTS"/
  chown 0:0 "$APEX_CERTS"/*
  chmod 644 "$APEX_CERTS"/*
  chcon u:object_r:system_security_cacerts_file:s0 "$APEX_CERTS"/* 2>/dev/null
fi
rm -rf "$STAGE"
```

> **Why the script is needed:** Magisk's magic-mount only overlays `/system`, so the
> cert lands in the legacy store but NOT the APEX store apps read on 14+. The
> `post-fs-data.sh` tmpfs-overlays the APEX cacerts dir with existing certs + ours.

### 4d. Install the module (adb can't write /data/adb directly -> stage in /data/local/tmp)
```bash
adb push burp_cert /data/local/tmp/
adb shell "su -c 'cp -r /data/local/tmp/burp_cert /data/adb/modules/burp_cert && \
  chown -R root:root /data/adb/modules/burp_cert && \
  chmod 644 /data/adb/modules/burp_cert/module.prop \
            /data/adb/modules/burp_cert/system/etc/security/cacerts/9a5ba575.0 && \
  find /data/adb/modules/burp_cert -type d -exec chmod 755 {} \;'"
# push post-fs-data.sh separately, chmod 755
adb shell "su -c 'chmod 755 /data/adb/modules/burp_cert/post-fs-data.sh'"
```

### 4e. Test the overlay script live (de-risk bootloop before rebooting)
```bash
adb shell "su -c 'sh /data/adb/modules/burp_cert/post-fs-data.sh; echo exit=$?'"   # exit=0
adb shell "su -c 'ls -Z /apex/com.android.conscrypt/cacerts/9a5ba575.0'"
# -> u:object_r:system_security_cacerts_file:s0   (correct context, cert present)
```

### 4f. Reboot to activate at boot, then verify
```bash
adb reboot
adb wait-for-device
# wait for: adb shell getprop sys.boot_completed  == 1

adb shell "su -c 'ls -la /apex/com.android.conscrypt/cacerts/9a5ba575.0'"   # present
adb shell "su -c '[ -f /data/adb/modules/burp_cert/disable ] && echo DISABLED || echo ENABLED'"
```

### 4g. End-to-end proof
With proxy on + reverse tunnel, system HTTPS decrypted cleanly in Burp
(`remoteprovisioning.googleapis.com`, `csp.withgoogle.com`, `links.iterable.com`,
`browser-intake-datadoghq.com`) — the device accepted Burp's re-signed certs, so the
CA is trusted in the APEX store. ✅ (Confirms trust for **non-Flutter** apps.)

### Module management
- Disable: create `/data/adb/modules/burp_cert/disable`, reboot.
- Remove: delete the dir, reboot.
- Recovery: if a bad module bootloops, boot to Magisk **safe mode** to disable all modules.

---

## 5. frida-server

Present at `/data/local/tmp/frida-server` (v not on boot — manual start):
```bash
adb shell "su -c 'nohup /data/local/tmp/frida-server >/dev/null 2>&1 &'"
adb shell "su -c 'ps -A | grep frida'"          # running as root
adb shell "su -c 'netstat -tlnp | grep 27042'"  # 127.0.0.1:27042
frida-ps -U                                      # from Kali, over USB
```

---

## 6. Detecting Flutter apps

Fingerprint = these libs in the APK + a flutter assets dir:
```
lib/arm64-v8a/libflutter.so    <- engine (BoringSSL / pinning lives here)
lib/arm64-v8a/libapp.so        <- compiled Dart (AOT)  (may be absent; Dart shipped as asset blobs)
assets/flutter_assets/         <- (some apps rename it, e.g. adwords_flutter_release.assets)
```

Check across base + split APKs (native libs are usually in `split_config.<abi>.apk`):
```bash
pkg=com.google.android.apps.adwords
for p in $(adb shell pm path "$pkg" | grep -oE '/data/app/[^ ]+\.apk'); do
  adb shell "unzip -l '$p' | grep -E 'lib(flutter|app)\.so'"
done
adb shell "pm list packages -U | grep adwords"   # get UID (needed for iptables redirect)
```

### Flutter apps found on this device
| Package | App | Flutter |
|---|---|---|
| `de.bmw.connected.mobile20.row` | My BMW | full (libflutter.so + libapp.so) |
| `com.google.android.apps.adwords` | Google Ads | full (libflutter.so in split; assets = `adwords_flutter_release.assets`; UID 10310) |
| `com.surfshark.vpnclient.android` | Surfshark | partial (embedded Flutter module) |

---

## 7. Remaining Flutter steps (NOT yet done here)

CA trust + proxy alone still show NOTHING for Flutter. To capture Flutter traffic:

1. **Transparent redirect by UID** (Flutter ignores the proxy) — iptables on the
   rooted device to redirect the app's TCP 80/443 to `127.0.0.1:8080`, e.g.:
   ```bash
   adb shell "su -c 'iptables -t nat -A OUTPUT -m owner --uid-owner <UID> \
     -p tcp --dport 443 -j DNAT --to-destination 127.0.0.1:8080'"
   ```
   (and same for :80). Enable **"Support invisible proxying"** on Burp's listener.
2. **Frida unpinning** — hook `ssl_verify` in `libflutter.so` (pattern-based, e.g.
   disable-flutter-tls / reFlutter Frida script) so the app accepts Burp's cert.
   ```bash
   frida -U -f <pkg> -l disable-flutter-tls.js --no-pause
   ```
   Alternative: **reFlutter** patches `libflutter.so` (hardcodes proxy + kills
   pinning), repackage + resign the APK — more permanent but split-APK/integrity
   checks make it fragile.

---

## 8. Post-reboot checklist (module persists; these do NOT)
```bash
adb reverse tcp:8080 tcp:8080
adb shell settings put global http_proxy 127.0.0.1:8080
adb shell "su -c 'nohup /data/local/tmp/frida-server >/dev/null 2>&1 &'"
```

---

## 9. Frida client/server version alignment

Frida requires the **host client and device server to match** (major.minor at least).
Mismatch = handshake errors.

```bash
# device server version
adb shell "su -c '/data/local/tmp/frida-server --version'"      # e.g. 17.15.3
frida --version                                                 # host (~/.local/bin, pipx)

# host frida lives in a pipx venv (NOT on /usr/bin PATH):
#   /home/kali/.local/bin/frida
#   /home/kali/.local/share/pipx/venvs/frida-tools/{bin/python,...}
```

We had host `frida-tools 14.10.4 / frida 17.15.3` but device server `17.9.1`. frida-tools
14.x requires frida>=17.10, so downgrading the client conflicts. Fix = align the OTHER
way: push a **matching server** to the device.

```bash
# download server matching the HOST frida version, for the device ABI:
ABI=$(adb shell getprop ro.product.cpu.abi)                     # arm64-v8a
curl -sL -o fs.xz \
  "https://github.com/frida/frida/releases/download/17.15.3/frida-server-17.15.3-android-arm64.xz"
unxz fs.xz
adb shell "su -c 'pkill -f frida-server'"
adb push fs /data/local/tmp/frida-server
adb shell "su -c 'chmod 755 /data/local/tmp/frida-server && nohup /data/local/tmp/frida-server >/dev/null 2>&1 &'"
frida-ps -U | head        # handshake OK = versions aligned
```

> Gotcha: `su -c 'nohup ... &'` can hold the adb shell open (the call "hangs"); the
> server is actually running — verify in a separate `adb shell "su -c 'ps -A|grep frida'"`.

---

## 10. Running the NVISO unpinning script — three errors and how each was diagnosed

Script: `disable-flutter-tls.js`
(`https://raw.githubusercontent.com/NVISOsecurity/disable-flutter-tls-verification/main/disable-flutter-tls.js`)

### Error 1 — `unrecognized arguments: --no-pause`
Old guides use `frida -U -f <pkg> -l script.js --no-pause`. Newer **frida-tools removed
`--no-pause`** (auto-resume is the default now). Confirm with:
```bash
frida --help | grep -iE 'pause|resume'
#   --pause   leave main thread paused after spawning program   <-- only this exists
```
Fix: **drop `--no-pause`**. (And do NOT add `--pause` — see Error 3.)

### Error 2 — `ReferenceError: 'Java' is not defined`  (the important one)
How I understood it:
- The stack pointed at `disableTLSValidation (/script1.js:122)` and the token was `Java`.
  The script reads `Java.available` — i.e. it expects the **global `Java` bridge**.
- On the classic Frida runtime (≤16) `Java` / `ObjC` are **built-in globals**. **Frida 17
  removed the bundled Java bridge** — it now must be imported (`frida-java-bridge`) and
  bundled via `frida-compile`. A raw single-file script that references the `Java` global
  therefore throws `ReferenceError: 'Java' is not defined` on Frida 17.
- So the error is a **Frida-17 breaking change**, not a bug in the target or our setup.

Before downgrading the whole stack, I checked HOW the script uses Java:
```bash
grep -nE 'Java\.' disable-flutter-tls.js
#   122: if(Java.available){        <- picks the android pattern config
#   155: if(Java.available){
#   163: ... Java.available && Process.arch == "arm" ? 1 : 0
grep -cE 'Java\.(perform|use|choose|cast|enumerate)' disable-flutter-tls.js   # -> 0
```
Only `Java.available` (a boolean), **zero heavy Java calls** — the actual work is native
pattern-matching on `libflutter.so`, which needs no Java bridge. So instead of downgrading
frida, **shim `Java`** at the top of the script:
```bash
{ echo "var Java = (typeof Java !== 'undefined') ? Java : { available: true };"; \
  cat disable-flutter-tls.js; } > disable-flutter-tls-f17.js
```
That makes `Java.available` truthy (we ARE on Android) and the script proceeds. Fixed.

### Error 3 — `--pause` → "Flutter library not found" → "Process terminated"
When run WITH `--pause`, output showed:
`Use %resume to let the main thread start executing!` then "Flutter library not found".
Reason: `--pause` freezes the main thread at spawn, so **`libflutter.so` is never loaded**
(the script hooks `dlopen` to catch it, but the app never runs). Fix: run **without**
`--pause` so the app starts and loads the engine.

### Error 4 (not fixable) — pattern didn't match Google's engine
With the shim + no `--pause`, the script now reported:
`[+] Flutter library located` … `[!] libFlutter was found, but ssl_verify_peer_cert could
not be located`. **Google compiles a custom Flutter engine**, so NVISO's byte-pattern for
`ssl_verify_peer_cert` doesn't match. → go manual (§11).

---

## 11. Manually locating `ssl_verify_peer_cert` with radare2

When pattern scripts fail on a custom engine, find the function by hand. `ssl_verify_peer_cert`
lives in BoringSSL `ssl/handshake.cc`; on cert failure it calls
`OPENSSL_PUT_ERROR(SSL, CERTIFICATE_VERIFY_FAILED)`, which embeds `__FILE__` = the
`handshake.cc` string. So: find that string → find the code that builds a pointer to it
→ that code is inside `ssl_verify_peer_cert` (and one sibling error site).

```bash
# 0. extract libflutter.so from the per-ABI split APK
SPLIT=".../split_config.arm64_v8a.apk"                 # from: adb shell pm path <pkg>
adb shell "su -c 'cp $SPLIT /data/local/tmp/split.apk && chmod 644 /data/local/tmp/split.apk'"
adb pull /data/local/tmp/split.apk .
unzip -o -j split.apk "lib/arm64-v8a/libflutter.so" -d .

# 1. confirm it's a real BoringSSL build + find the handshake.cc string address
strings -n6 libflutter.so | grep -oE 'boringssl/src/ssl/[a-z_]+\.cc' | sort -u   # handshake.cc present
r2 -q -c 'izz~boringssl/src/ssl/handshake.cc' libflutter.so
#   -> 0x001cc42d   ../../../flutter/third_party/boringssl/src/ssl/handshake.cc

# 2. r2 detects arch fine (objdump said UNKNOWN - ignore it):
r2 -q -c 'i~arch,bits,machine' libflutter.so           # arm / 64 / ARM aarch64

# 3. the string is loaded via ARM64 adrp+add. The ADD immediate is PC-independent:
#    handshake.cc @ 0x1cc42d  ->  adrp x?, 0x1cc000 ; add x?, x?, #0x42d
#    'add x,x,#0x42d' encodes as 0x9110B4xx -> LE bytes 'xx b4 10 91'. Masked search:
r2 -q -c 'e search.in=io.sections.exec; /x 00b41091:00fcffff' libflutter.so
#   3 hits: 0x6f7318, 0x777048, 0xa9e89c

# 4. keep only the adds whose paired adrp targets page 0x1cc000 (-> 0x1cc42d):
for a in 0x6f7318 0x777048 0xa9e89c; do
  r2 -q -e scr.color=0 -c "pd -2 @ $a" libflutter.so | grep adrp
done
#   0x6f7318 -> adrp 0x1af000  (NOT handshake.cc, discard)
#   0x777048 -> adrp 0x1cc000  (handshake.cc, and preceded by mov w0,0x10 / mov w1,0x9a
#                               = ERR_LIB_SSL(0x10), reason 0x9a = CERTIFICATE_VERIFY_FAILED)
#   0xa9e89c -> adrp 0x1cc000  (handshake.cc, a different error site)

# 5. disassemble the function around the 0x777048 site: it walks nested structs
#    (hs -> ssl -> config -> callback) and does an INDIRECT call (blr x8) = the
#    custom_verify_callback, then the error path. That is ssl_verify_peer_cert.
r2 -q -e scr.color=0 -c 'pd 70 @ 0x777048-0x140' libflutter.so | \
  grep -E 'sub sp|stp x29|ldr .*\[x|blr|adrp x2, 0x1cc000'
#   0x776f14  sub sp, sp, 0x80     <-- FUNCTION ENTRY
#   0x776f18  stp x29, x30, [sp, 0x20]
#   ... chained ldr x8,[x?, #off]  (hs->ssl->config->callback)
#   0x777004  blr x8               (custom_verify_callback call)
#   0x777044/48  adrp+add handshake.cc  (OPENSSL_PUT_ERROR on failure)

# 6. verify 0x776f14 is a clean entry (prev insn is a branch ending the prior func):
r2 -q -e scr.color=0 -c 'pd 8 @ 0x776f04' libflutter.so
#   0x776f10  b 0x74fc08          (end of previous function)
#   0x776f14  sub sp, sp, 0x80    (clean prologue = ssl_verify_peer_cert)
```

### RESULT — `ssl_verify_peer_cert` @ **file offset `0x776f14`**
(r2 base = 0x0, so this is the runtime offset from `libflutter.so`'s load base.)

---

## 12. Custom Frida hook at the located offset

`flutter-tls-custom.js` — forces `ssl_verify_peer_cert` to return `ssl_verify_ok (0)`
(the reFlutter-style patch, but at our offset instead of a pattern):

```javascript
const LIB = "libflutter.so";
const OFFSET = 0x776f14;                 // ssl_verify_peer_cert (this specific build)
let hits = 0;
function installHook(base) {
  const addr = base.add(OFFSET);
  Interceptor.replace(addr, new NativeCallback(function (hs) {
    hits++;
    console.log("[HIT #" + hits + "] ssl_verify_peer_cert -> ssl_verify_ok(0)");
    return 0;                            // ssl_verify_ok
  }, 'int', ['pointer']));
  console.log("[+] hooked at " + addr + " (base " + base + " + 0x" + OFFSET.toString(16) + ")");
}
let done = false;
function tryHook(){ if(done) return true; const m=Process.findModuleByName(LIB);
  if(m){done=true; installHook(m.base); return true;} return false; }
if(!tryHook()){ const iv=setInterval(function(){ if(tryHook()) clearInterval(iv); },150); }
```

Driven non-interactively (frida CLI is interactive) with the pipx venv python — spawn,
load, resume, watch, using `drive.py`:
```bash
VPY=/home/kali/.local/share/pipx/venvs/frida-tools/bin/python
adb shell am force-stop com.google.android.apps.adwords
"$VPY" drive.py           # spawns pkg, loads flutter-tls-custom.js, resumes, waits 30s
#   -> [+] hooked at 0x74dc607f14 (base 0x74dbe91000 + 0x776f14)   HOOK INSTALLS OK
```

---

## 13. KEY FINDING — the Flutter hook was a no-op for Google Ads (Java vs Dart)

The hook installs at the correct offset but logged **0 HITs** — `ssl_verify_peer_cert`
was never called. Cross-checked against Burp with the **global proxy OFF** (so only
UID 10310 via the iptables redirect reaches Burp):

```
Host: geller-pa.googleapis.com            x13   User-Agent: grpc-java-okhttp/1.84.0
Host: crashlyticsreports-pa.googleapis.com       User-Agent: datatransport/...
Host: remoteprovisioning.googleapis.com          User-Agent: Dalvik/...
```

All **Java-layer** user-agents; **no `Dart/…`** anywhere. Conclusion:

- **Google Ads uses Flutter for UI but does its networking in Java (gRPC/okhttp)**, not
  `dart:io`. So the Flutter BoringSSL path is never exercised — there is nothing at the
  Flutter layer to bypass for this app.
- Its traffic is captured anyway via **CA trust (okhttp uses the system/APEX store) + the
  iptables redirect** — proven by capture continuing with the proxy fully off.
- The manual RE still succeeded (correct function, correct offset, hook installs clean) —
  **Google Ads simply never calls it.**

**Lesson:** not every "Flutter app" does Dart-layer TLS. Verify with a hit-counter on the
hook. To actually SEE `ssl_verify_peer_cert` fire, use an app that networks in Dart
(`package:http` / `dio`) — then you get `[HIT #n]` logs and `Dart/…` UAs in Burp. For
Java-networking Flutter apps, CA trust + transparent redirect is sufficient by itself.

### Net pipeline outcome
Magisk CA (APEX) → `adb reverse` → iptables redirect (UID) → Burp invisible proxy →
**decrypted app traffic in Burp.** Works end-to-end. The Flutter unpin is only the
last-mile piece, and only for apps that actually use Dart networking.
