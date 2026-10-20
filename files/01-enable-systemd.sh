#!/bin/bash
# Step 1 of 2 — run this inside your Ubuntu WSL2 terminal.
# It enables systemd (Wazuh's services need it) and sets the kernel
# parameter OpenSearch requires, then restarts WSL to apply both.
set -e

echo "Writing /etc/wsl.conf ..."
sudo tee /etc/wsl.conf > /dev/null <<'EOF'
[boot]
systemd=true
command="sysctl -w vm.max_map_count=262144"
EOF

echo "Done."
echo ""
echo "WSL is about to restart -- this terminal window will close in a few seconds."
echo "That is expected. Reopen 'Ubuntu' from your Start menu afterward, then run:"
echo "    bash 02-install-wazuh.sh"
echo ""
sleep 3
wsl.exe --shutdown
