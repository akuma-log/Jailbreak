/*
 * iOS SSL pinning bypass — hardened, Frida 17 API. No SSL Kill Switch.
 *
 * Hooks every TLS verification layer the standard iOS stack uses:
 *   1. BoringSSL  SSL_set_custom_verify / SSL_CTX_set_custom_verify  (NSURLSession/CFNetwork, iOS 11+)
 *   2. BoringSSL  SSL_get_verify_result -> X509_V_OK
 *   3. Security    SecTrustEvaluateWithError -> true   (iOS 12+)
 *   4. Security    SecTrustEvaluate -> kSecTrustResultProceed  (legacy)
 *
 * Hardening:
 *   - per-hook try/catch  -> one failure never aborts the rest
 *   - address dedupe      -> no "already replaced this function" on double-attach
 *   - multi-module search -> finds symbols in app-bundled libs, not just the global table
 *
 * Run: frida -U -f <bundle> -l ssl-unpin.js     (spawn, preferred)
 *      frida -U -n <name>   -l ssl-unpin.js     (attach to running)
 */

var hooked = 0, skipped = 0;
var done = {};                       // address -> true, prevents double replace

// ---- symbol lookup: global table first, then every loaded module ----
function findExp(name) {
  try { if (Module.findGlobalExportByName) { var g = Module.findGlobalExportByName(name); if (g) return g; } } catch (e) {}
  try { var l = Module.findExportByName(null, name); if (l) return l; } catch (e) {}   // older Frida fallback
  try {
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
      var p = mods[i].findExportByName ? mods[i].findExportByName(name)
                                       : Module.findExportByName(mods[i].name, name);
      if (p) return p;
    }
  } catch (e) {}
  return null;
}

// ---- safe replace: dedupe by address + swallow errors ----
function safeReplace(ptr, cb, label) {
  if (!ptr) { return false; }
  var key = ptr.toString();
  if (done[key]) { skipped++; return false; }       // already replaced (e.g. two names, one addr)
  try {
    Interceptor.replace(ptr, cb);
    done[key] = true; hooked++;
    console.log('[+] hooked ' + label + '  @ ' + key);
    return true;
  } catch (e) {
    console.log('[-] ' + label + ' replace failed: ' + e.message);
    return false;
  }
}
function safeAttach(ptr, cbs, label) {
  if (!ptr) { return false; }
  try { Interceptor.attach(ptr, cbs); hooked++; console.log('[+] hooked ' + label + '  @ ' + ptr); return true; }
  catch (e) { console.log('[-] ' + label + ' attach failed: ' + e.message); return false; }
}

// always-OK BoringSSL custom_verify callback (returns ssl_verify_ok = 0)
var okVerify = new NativeCallback(function (ssl, out_alert) { return 0; }, 'int', ['pointer', 'pointer']);

// --- 1. BoringSSL custom verify (the primary hook on iOS 11+) ---
['SSL_set_custom_verify', 'SSL_CTX_set_custom_verify'].forEach(function (name) {
  var p = findExp(name);
  if (!p) { console.log('[-] ' + name + ' not found'); return; }
  if (done[p.toString()]) { skipped++; return; }              // both names may share one addr
  var orig = new NativeFunction(p, 'void', ['pointer', 'int', 'pointer']);
  safeReplace(p, new NativeCallback(function (ssl, mode, cb) {
    orig(ssl, mode, okVerify);                                // swap app's pinning cb for ours
  }, 'void', ['pointer', 'int', 'pointer']), name);
});

// --- 2. SSL_get_verify_result -> X509_V_OK (0) ---
safeReplace(findExp('SSL_get_verify_result'),
  new NativeCallback(function (ssl) { return 0; }, 'long', ['pointer']),
  'SSL_get_verify_result->OK');

// --- 3. SecTrustEvaluateWithError -> true ---
safeReplace(findExp('SecTrustEvaluateWithError'),
  new NativeCallback(function (trust, errorRef) {
    if (errorRef && !errorRef.isNull()) errorRef.writePointer(NULL);
    return 1;
  }, 'bool', ['pointer', 'pointer']),
  'SecTrustEvaluateWithError->true');

// --- 4. legacy SecTrustEvaluate -> proceed (1), errSecSuccess (0) ---
safeAttach(findExp('SecTrustEvaluate'), {
  onEnter: function (a) { this.r = a[1]; },
  onLeave: function (ret) { if (this.r && !this.r.isNull()) this.r.writeU32(1); ret.replace(0); }
}, 'SecTrustEvaluate->proceed');

console.log('[*] SSL unpin loaded — ' + hooked + ' hooks active, ' + skipped + ' deduped.');
if (hooked === 0) {
  console.log('[!] NOTHING hooked. App likely statically links its own TLS.');
  console.log('    -> locate the bundled crypto lib and hook its verify fn by pattern.');
}
