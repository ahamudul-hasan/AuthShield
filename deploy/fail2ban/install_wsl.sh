#!/usr/bin/env bash
# Install and verify AuthShield Fail2Ban configs on Ubuntu / WSL2 (Step 5.3)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LOG_PATH="$REPO_ROOT/logs/auth.log"

mkdir -p "$REPO_ROOT/logs"
touch "$LOG_PATH"

echo "[+] Installing Fail2Ban filter, action, and jail for AuthShield..."
sudo cp "$SCRIPT_DIR/filter.d/authshield.conf" /etc/fail2ban/filter.d/authshield.conf
sudo cp "$SCRIPT_DIR/action.d/authshield-event.conf" /etc/fail2ban/action.d/authshield-event.conf

sed "s|^logpath.*|logpath   = $LOG_PATH|" "$SCRIPT_DIR/jail.d/authshield.local" | sudo tee /etc/fail2ban/jail.d/authshield.local >/dev/null

echo "[+] Validating filter against $LOG_PATH with fail2ban-regex..."
fail2ban-regex "$LOG_PATH" /etc/fail2ban/filter.d/authshield.conf || true

echo "[+] Restarting Fail2Ban service..."
sudo systemctl restart fail2ban
sudo fail2ban-client status authshield
sudo iptables -L f2b-authshield -n || true
