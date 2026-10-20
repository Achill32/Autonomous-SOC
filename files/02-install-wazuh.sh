#!/bin/bash
# Step 2 of 2 — run this after reopening your Ubuntu WSL2 terminal
# (i.e. after 01-enable-systemd.sh restarted it).
set -e

echo "Checking systemd is active as PID 1..."
if [ "$(ps -p 1 -o comm=)" != "systemd" ]; then
  echo "ERROR: systemd is not running as PID 1."
  echo "Did you run 01-enable-systemd.sh and reopen a fresh Ubuntu window afterward?"
  exit 1
fi
echo "OK -- systemd is active."
echo ""

echo "Downloading and running the official Wazuh all-in-one installer..."
echo "(This installs the indexer, manager, and dashboard together. Takes a few minutes.)"
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a

echo ""
echo "!!! COPY THE ADMIN PASSWORD PRINTED ABOVE NOW -- it will not be shown again. !!!"
echo ""
read -p "Press Enter once you've saved the password, to continue with RAM tuning..."

echo ""
echo "Trimming the indexer's JVM heap from 4GB to 2GB (your laptop shares 16GB with Windows)..."
JVM_OPTS=/etc/wazuh-indexer/jvm.options
sudo sed -i 's/-Xms4g/-Xms2g/' "$JVM_OPTS"
sudo sed -i 's/-Xmx4g/-Xmx2g/' "$JVM_OPTS"

if grep -q -- '-Xms2g' "$JVM_OPTS" && grep -q -- '-Xmx2g' "$JVM_OPTS"; then
  echo "Heap trimmed to 2GB successfully."
else
  echo "WARNING: could not confirm the heap lines changed automatically."
  echo "Check it yourself: sudo nano $JVM_OPTS"
fi

sudo systemctl restart wazuh-indexer
sleep 5

echo ""
echo "Checking service status..."
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard --no-pager || true

echo ""
echo "Setup complete. Open https://localhost in your Windows browser for the dashboard."
echo "Login: admin / the password you saved above."
