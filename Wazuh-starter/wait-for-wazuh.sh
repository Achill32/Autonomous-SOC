#!/bin/bash
echo "Starting Wazuh -- this takes 60-90 seconds. Let it finish."

i=0
while [ "$i" -lt 18 ]; do
  STATUS=$(systemctl is-active wazuh-indexer)
  if [ "$STATUS" = "active" ]; then
    echo "Indexer is up."
    break
  fi
  echo "Still waiting on the indexer (status: $STATUS)..."
  sleep 5
  i=$((i+1))
done

echo "Giving the manager and dashboard a little more time..."
sleep 15

# AutoMemoryReclaim in .wslconfig automatically reclaims memory.
# Attempt drop_caches only if passwordless sudo is configured:
sudo -n sh -c 'echo 3 > /proc/sys/vm/drop_caches' 2>/dev/null || true

# WSL's idle-shutdown only looks for an active process owned by you, the
# user -- systemd's own services (wazuh-manager etc.) run as root and don't
# count, which is why vmIdleTimeout/instanceIdleTimeout alone weren't enough.
# A small detached tmux session owned by you gives WSL that "someone is
# using this" signal, so closing the terminal window no longer kills it.
if ! command -v tmux >/dev/null 2>&1; then
  echo "Installing tmux (one-time, keeps WSL alive without an open window)..."
  sudo apt-get install -y tmux >/dev/null 2>&1
fi
if ! tmux has-session -t keepalive 2>/dev/null; then
  tmux new-session -d -s keepalive
fi

echo ""
echo "Ready. Open https://localhost now."
echo "You can close this window -- Wazuh and the keepalive session will stay running."