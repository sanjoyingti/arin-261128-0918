#!/usr/bin/env bash
# Arin optional security toolkit installer for Ubuntu 24.04 ARM64 under PRoot.
# Only installs tools from Ubuntu repositories, official upstream release endpoints, or PyPI.
# No root privileges on Android are gained by PRoot; packet injection/live capture remain unavailable.
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
LOG=/root/.arin/security-toolkit-install.log
mkdir -p /root/.arin /opt/arin-security
exec > >(tee -a "$LOG") 2>&1
arch="$(dpkg --print-architecture 2>/dev/null || uname -m)"
echo "Arin security toolkit setup — $(date -u +%FT%TZ), architecture=$arch"
case "$arch" in arm64|aarch64) ;; *) echo "Warning: this installer is tuned for ARM64; some upstream binaries may be unavailable on $arch.";; esac
if [ -f /root/.arin/dpkg-repair.sh ]; then bash /root/.arin/dpkg-repair.sh || true; fi
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl wget git unzip zip xz-utils file binutils procps iproute2 dnsutils netcat-openbsd nmap ruby perl python3 python3-venv python3-dev build-essential libffi-dev libssl-dev libpcap0.8 libpcap0.8-dev yara tshark tcpdump nikto whatweb openssl golang-go
# Python tools are isolated from Ubuntu's externally-managed system Python.
python3 -m venv /opt/arin-security/venv
PIP=/opt/arin-security/venv/bin/pip
PY=/opt/arin-security/venv/bin/python
"$PIP" install --upgrade pip wheel setuptools
for package in androguard sslyze schemathesis checkov prowler semgrep; do
  echo "Installing Python tool: $package"
  "$PIP" install "$package" || echo "NOT INSTALLED: $package (Python dependency/wheel/resource issue)"
done
ln -sf /opt/arin-security/venv/bin/sslyze /usr/local/bin/sslyze || true
ln -sf /opt/arin-security/venv/bin/semgrep /usr/local/bin/semgrep || true
ln -sf /opt/arin-security/venv/bin/checkov /usr/local/bin/checkov || true
ln -sf /opt/arin-security/venv/bin/prowler /usr/local/bin/prowler || true
ln -sf /opt/arin-security/venv/bin/schemathesis /usr/local/bin/schemathesis || true
# Official testssl.sh source. It is a TLS diagnostic, not an exploit tool.
if [ ! -d /opt/arin-security/testssl.sh/.git ]; then git clone --depth 1 https://github.com/testssl/testssl.sh.git /opt/arin-security/testssl.sh; else git -C /opt/arin-security/testssl.sh pull --ff-only || true; fi
ln -sf /opt/arin-security/testssl.sh/testssl.sh /usr/local/bin/testssl.sh
# Official Go projects; compilation can be memory-intensive on a phone, so each is best-effort.
export GOPATH=/opt/arin-security/go GOBIN=/usr/local/bin
mkdir -p "$GOBIN"
install_go_tool() { name="$1"; pkg="$2"; if ! command -v "$name" >/dev/null 2>&1; then echo "Installing $name from $pkg"; timeout 25m go install "$pkg" || echo "NOT INSTALLED: $name (Go build/resource/network issue)"; fi; }
install_go_tool nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
install_go_tool trivy github.com/aquasecurity/trivy/cmd/trivy@latest
install_go_tool syft github.com/anchore/syft/cmd/syft@latest
install_go_tool osv-scanner github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
install_go_tool gitleaks github.com/zricethezav/gitleaks/v8@latest
# Gitleaks pip package may expose gitleaks; if not, keep the package result explicit.
cat > /root/.arin/security-toolkit-verify.sh <<'VERIFY'
#!/usr/bin/env bash
set +e
export PATH=/usr/local/bin:/opt/arin-security/venv/bin:$PATH
printf 'Arin security toolkit verification — %s\n' "$(date -u +%FT%TZ)"
for c in jadx apktool apkeditor nmap nc ip ss dig tshark tcpdump yara testssl.sh nikto whatweb sslyze androguard semgrep checkov prowler schemathesis nuclei trivy syft osv-scanner gitleaks; do
  if command -v "$c" >/dev/null 2>&1; then printf 'AVAILABLE  %-14s %s\n' "$c" "$(command -v "$c")"; else printf 'MISSING    %s\n' "$c"; fi
done
printf '\nPython packages:\n'
/opt/arin-security/venv/bin/python - <<'PY'
import importlib.util
for x in ['androguard','sslyze','schemathesis','checkov','prowler','semgrep']:
 print(('AVAILABLE  ' if importlib.util.find_spec(x) else 'MISSING    ')+x)
PY
printf '\nAndroid/PRoot limitations:\n- No Android host root is provided.\n- Raw packet capture, monitor mode, packet injection and tcpdump on protected interfaces are not guaranteed.\n- Frida server/runtime hooks require a separately prepared compatible test device or rooted test target.\n- MobSF, Docker-dependent workflows and full local Juice Shop/DVWA/WebGoat containers are not installed in PRoot.\n- OWASP ZAP desktop GUI is not a supported phone workflow; use a separate authorized ZAP host if needed.\n- Cloud tools require user-supplied scoped credentials and supported cloud APIs.\n'
VERIFY
chmod 700 /root/.arin/security-toolkit-verify.sh
printf '\nInstaller finished. Run: bash /root/.arin/security-toolkit-verify.sh\n'
