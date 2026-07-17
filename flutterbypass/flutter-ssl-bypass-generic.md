# Flutter SSL Bypass — Portable Guide (any rooted Android + Magisk)

Generic, device-agnostic version of `fluttersslbypass.md`. Everything device-specific
(CPU arch, Android version, package, UID, Burp CA hash) is **auto-detected** — set
`PKG` at the top and run. Assumes: **rooted, Magisk 24+, USB + adb, Burp running.**

> Non-rooted device? None of the system-CA / frida-server steps apply. Skip to §7.

```bash
# ===== set ONCE =====
export PKG="com.example.targetapp"     # the app you're testing
export BURP_DER="$HOME/Downloads/cacert.der"   # Burp CA exported as DER
# ====================
```

---

## 1. Sanity + auto-detect device facts

```bash
adb wait-for-device
adb shell "su -c id" | grep -q 'uid=0' && echo "[+] root OK" || echo "[!] NOT rooted"

ANDROID=$(adb shell getprop ro.build.version.release | tr -d '\r')
ABI=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')        # arm64-v8a / x86_64 ...
echo "[i] Android $ANDROID   ABI $ABI"

# APEX store exists only on Android 14+ -> decides if we need the overlay script
adb shell "su -c 'test -d /apex/com.android.conscrypt/cacerts'" \
  && echo "[i] APEX cacerts present (14+) -> overlay NEEDED" \
  || echo "[i] no APEX cacerts (<=13) -> /system magic-mount is enough"
```

---

## 2. Transport: adb reverse (works on ANY network — no proxy-IP needed)

```bash
adb reverse tcp:8080 tcp:8080         # phone localhost:8080 -> host Burp (over USB)
adb reverse --list
adb shell settings put global http_proxy 127.0.0.1:8080   # point phone at its own loopback
# clear later: adb shell settings delete global http_proxy
```
Burp listener stays `127.0.0.1:8080` loopback-only. Reverse tunnel is lost on
reboot/unplug — re-run it.

---

## 3. System CA trust — build a Magisk module (auto CA hash + auto APEX overlay)

```bash
# --- 3a. convert Burp DER -> hashed PEM (hash auto-computed) ---
openssl x509 -inform DER -in "$BURP_DER" -out /tmp/burp.pem
HASH=$(openssl x509 -inform PEM -subject_hash_old -noout -in /tmp/burp.pem)
echo "[i] Burp CA hash = $HASH"

# --- 3b. build module tree locally ---
MOD=/tmp/burp_cert
rm -rf "$MOD"; mkdir -p "$MOD/system/etc/security/cacerts"
cp /tmp/burp.pem "$MOD/system/etc/security/cacerts/${HASH}.0"
cat > "$MOD/module.prop" <<'EOF'
[module]
id=burp_cert
name=Burp Suite CA
version=v1
versionCode=1
author=you
description=Burp Suite CA cert (system trust)
EOF

# --- 3c. APEX overlay script (self-skips on <14 via the -d guard, so it's safe everywhere) ---
cat > "$MOD/post-fs-data.sh" <<'EOF'
#!/system/bin/sh
MODDIR=${0%/*}
APEX_CERTS=/apex/com.android.conscrypt/cacerts
i=0; while [ ! -d "$APEX_CERTS" ] && [ "$i" -lt 10 ]; do sleep 1; i=$((i+1)); done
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
EOF

# --- 3d. install (stage in /data/local/tmp, then su-copy into /data/adb/modules) ---
adb push "$MOD" /data/local/tmp/
adb shell "su -c 'rm -rf /data/adb/modules/burp_cert && \
  cp -r /data/local/tmp/burp_cert /data/adb/modules/burp_cert && \
  chown -R root:root /data/adb/modules/burp_cert && \
  find /data/adb/modules/burp_cert -type d -exec chmod 755 {} \; && \
  find /data/adb/modules/burp_cert -type f -exec chmod 644 {} \; && \
  chmod 755 /data/adb/modules/burp_cert/post-fs-data.sh && \
  rm -rf /data/local/tmp/burp_cert && echo INSTALLED'"

# --- 3e. dry-run the overlay to catch errors BEFORE reboot (de-risk bootloop) ---
adb shell "su -c 'sh /data/adb/modules/burp_cert/post-fs-data.sh; echo exit=$?'"

# --- 3f. reboot + verify ---
adb reboot; adb wait-for-device
until [ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = "1" ]; do sleep 3; done
adb shell "su -c 'ls -la /apex/com.android.conscrypt/cacerts/${HASH}.0 2>/dev/null || \
                  ls -la /system/etc/security/cacerts/${HASH}.0'"
```

**Manage:** disable = `touch /data/adb/modules/burp_cert/disable` + reboot; remove =
delete the dir + reboot; bootloop recovery = Magisk **safe mode** (disables all modules).

> **KernelSU/APatch instead of Magisk:** module layout is similar but paths differ
> (`/data/adb/ksu/modules/...`) and mount timing can vary — adjust 3d accordingly.

---

## 4. frida-server (auto-match arch + version)

```bash
# get frida version on host, download matching server for the device ABI:
FRIDA_VER=$(frida --version)
# frida-server-${FRIDA_VER}-android-${ABI%%-*}  (arm64 -> use 'arm64', x86_64 -> 'x86_64')
# download from github.com/frida/frida/releases, unxz, then:
adb push frida-server /data/local/tmp/frida-server
adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"

# start (not persistent across reboot):
adb shell "su -c 'nohup /data/local/tmp/frida-server >/dev/null 2>&1 &'"
frida-ps -U | head        # from host, confirms USB connection
```

---

## 5. Confirm the target is Flutter + get its UID

```bash
for p in $(adb shell pm path "$PKG" | grep -oE '/data/app/[^ ]+\.apk'); do
  adb shell "unzip -l '$p' | grep -E 'lib(flutter|app)\.so'"
done
UID=$(adb shell "pm list packages -U | grep \"$PKG\"" | grep -oE 'uid:[0-9]+' | cut -d: -f2 | tr -d '\r')
echo "[i] $PKG UID = $UID"
```
`libflutter.so` present = Flutter. (assets dir may be renamed, e.g. `*_flutter_release.assets`.)

---

## 6. Flutter capture — the part CA trust alone can't do

Flutter ignores the proxy AND pins in BoringSSL, so you need **both**:

```bash
# 6a. transparent redirect of THIS app's TLS to Burp (needs root; Burp: enable
#     "Support invisible proxying" on the 8080 listener)
adb shell "su -c 'iptables -t nat -A OUTPUT -p tcp --dport 443 -m owner --uid-owner $UID -j DNAT --to-destination 127.0.0.1:8080'"
adb shell "su -c 'iptables -t nat -A OUTPUT -p tcp --dport 80  -m owner --uid-owner $UID -j DNAT --to-destination 127.0.0.1:8080'"
# undo: replace -A with -D to delete those rules.

# 6b. Frida unpins ssl_verify inside libflutter.so (accepts Burp's cert)
frida -U -f "$PKG" -l disable-flutter-tls.js --no-pause
```
Alt to 6b: **reFlutter** patches `libflutter.so` (hardcodes proxy + kills pinning),
repackage + resign — more permanent but fragile with split APKs / integrity checks.

---

## 7. Non-rooted fallback (no Magisk, no system CA, no frida-server)

- Repackage the APK: add a `network_security_config.xml` trusting user certs +
  disable pinning, resign, install. Frida via **gadget** injection (embed the .so).
- Or **reFlutter** patched APK.
- User-installed CA in Settings is NOT trusted by apps on Android 7+ without the above.

---

## 8. Post-reboot checklist (module persists; these don't)
```bash
adb reverse tcp:8080 tcp:8080
adb shell settings put global http_proxy 127.0.0.1:8080
adb shell "su -c 'nohup /data/local/tmp/frida-server >/dev/null 2>&1 &'"
# iptables redirect rules (§6a) also need re-adding after reboot
```

---

### What's auto-handled vs still assumed
| Auto-detected | Still assumed |
|---|---|
| CA hash, CPU ABI, Android version, package UID, APEX-vs-system store | root + Magisk 24+ (or adapt for KernelSU), USB+adb, Burp at :8080, a working `disable-flutter-tls.js` |
```
