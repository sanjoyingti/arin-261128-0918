#!/usr/bin/env bash
# Local static assessment of a user-selected APK. No exploit payloads or remote access.
set -u
APK="${1:?APK path required}"
OUT="${2:-/root/files/arin-apk-audit}"
mkdir -p "$OUT"
echo "ARIN_APK_AUDIT_BEGIN"
echo "Input: $APK"
echo "Output: $OUT"
if [ ! -s "$APK" ]; then echo "ERROR: APK missing or empty"; exit 2; fi
sha256sum "$APK" | tee "$OUT/SHA256.txt"
file "$APK" | tee "$OUT/file-type.txt"
if command -v aapt >/dev/null 2>&1; then
  aapt dump badging "$APK" > "$OUT/aapt-badging.txt" 2>&1 || true
  aapt dump permissions "$APK" > "$OUT/aapt-permissions.txt" 2>&1 || true
elif command -v apkanalyzer >/dev/null 2>&1; then
  apkanalyzer manifest print "$APK" > "$OUT/manifest.xml" 2>&1 || true
fi
if command -v apktool >/dev/null 2>&1; then
  apktool d -f -s "$APK" -o "$OUT/apktool" > "$OUT/apktool.log" 2>&1 || echo "apktool decode had errors; see log"
fi
if command -v jadx >/dev/null 2>&1; then
  jadx --no-res -d "$OUT/jadx" "$APK" > "$OUT/jadx.log" 2>&1 || echo "jadx decompile had errors; see log"
fi
if command -v androguard >/dev/null 2>&1; then
  androguard analyze "$APK" > "$OUT/androguard.txt" 2>&1 || echo "androguard CLI not compatible with this installed version; see output"
fi
# Scan only the locally decoded source/resources. Never upload findings.
if command -v semgrep >/dev/null 2>&1 && [ -d "$OUT/jadx" ]; then
  semgrep scan --config p/security-audit --config p/secrets --quiet "$OUT/jadx" > "$OUT/semgrep.txt" 2>&1 || true
fi
if command -v gitleaks >/dev/null 2>&1 && [ -d "$OUT/jadx" ]; then
  gitleaks dir "$OUT/jadx" --redact --no-banner --report-format json --report-path "$OUT/gitleaks.json" >/dev/null 2>&1 || true
fi
echo "Tool availability:"
for c in aapt apkanalyzer apktool jadx androguard semgrep gitleaks; do
  command -v "$c" >/dev/null 2>&1 && echo "AVAILABLE $c" || echo "MISSING $c"
done
echo "Reports saved under $OUT"
echo "ARIN_APK_AUDIT_END"
