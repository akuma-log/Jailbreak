# fridascript

Frida scripts for iOS dynamic instrumentation (jailbroken device + `frida-server`).

## Scripts

### `ssl-unpin.js` — iOS SSL/TLS pinning bypass
Disables certificate pinning at runtime for a **single app** so its HTTPS traffic can be
intercepted (e.g. with Burp). A per-app, reversible alternative to SSL Kill Switch — only
affects the process you attach to, and pinning returns the moment Frida detaches.

It hooks every TLS-verification point the standard iOS stack uses:
- **BoringSSL** `SSL_set_custom_verify` / `SSL_CTX_set_custom_verify` → force "verified OK" (the primary hook on iOS 11+)
- **BoringSSL** `SSL_get_verify_result` → `X509_V_OK`
- **Security** `SecTrustEvaluateWithError` → `true`
- **Security** `SecTrustEvaluate` → `kSecTrustResultProceed`

Hardened: per-hook `try/catch`, address de-duplication (no "already replaced" on
double-attach), and multi-module symbol search. Written for the **Frida 17** API
(`Module.findGlobalExportByName`).

**Works:** apps on Apple's networking stack (URLSession/CFNetwork, Alamofire, AFNetworking, TrustKit), iOS 11 → latest.
**Won't help:** apps that statically link their own TLS lib (symbol not exported) — those need a pattern-scan hook.

```bash
# spawn fresh (preferred)
frida -U -f <bundle.id> -l ssl-unpin.js

# or attach to a running app
frida -U -n <ProcessName> -l ssl-unpin.js
```
Pair with a proxy (Burp) and a **trusted** CA on the device. Watch for `[+] hooked ...`
lines; the final line reports how many hooks are active.

### `ios-dataprotection.js`
iOS Data Protection class inspection.

---
> For authorized security testing / education on devices you own.
