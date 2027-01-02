#!/bin/bash
# Sets up a hub with deploy/csci-hub.service and deploy/csci-backup.timer, as the first lines of these files say, and checks that
# it runs, survives being killed, and can be backed up. Changes the computer it runs on, so use one that you can throw away:
#
#     sudo tests/deploy/systemd.sh DIRECTORY-WITH-THE-WHEEL
set -euo pipefail
release=$(realpath "$1")
cd "$(dirname "$0")/../.."

python3 -m venv /opt/csci
/opt/csci/bin/pip install --quiet --constraint "$release/constraints.txt" "$(ls "$release"/*.whl)[hub]"
useradd --system --home-dir /srv/csci csci
install -d -o csci -m 700 /srv/csci /srv/csci-backups
sudo -u csci CSCI_HOME=/srv/csci/operator /opt/csci/bin/csci hub init /srv/csci/hub
cp deploy/csci-hub.service deploy/csci-backup.service deploy/csci-backup.timer /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/csci-hub.service /etc/systemd/system/csci-backup.{service,timer}
systemctl daemon-reload
systemctl enable --now csci-hub csci-backup.timer

answers() {
    for _ in $(seq 100); do
        if curl -fsS "http://127.0.0.1:$1" 2>/dev/null; then return; fi
        sleep 0.3
    done
    systemctl status csci-hub --no-pager || true
    journalctl -u csci-hub --no-pager | tail -50
    return 1
}
answers 8765/healthz
grep -q '^csci_health{check="referee"} 1$' <<< "$(answers 9464/metrics)"

# The referee works inside of all these restrictions: it runs programs in its own sandbox.
sudo -u csci CSCI_HOME=/srv/csci/operator /opt/csci/bin/csci submit \
    "$(/opt/csci/bin/python -c 'import csci; print(csci.__path__[0])')/_examples/primes/graph.py" -p limit=1e6 \
    --hub http://127.0.0.1:8765 --yes
CSCI_HOME=/root/volunteer /opt/csci/bin/csci work http://127.0.0.1:8765 --cores 2 --until-idle
CSCI_HOME=/root/other-volunteer /opt/csci/bin/csci work http://127.0.0.1:8765 --cores 2 --until-idle
state=$(sudo -u csci CSCI_HOME=/srv/csci/operator /opt/csci/bin/csci status --hub http://127.0.0.1:8765)
echo "$state"
grep -q 'primes-1  succeeded' <<< "$state"

# How a web server of another user gets at the files, and at nothing else: see docs/operating-a-hub.md.
visible=$(systemd-run --quiet --wait --pipe --uid=nobody \
    --property=BindReadOnlyPaths=/srv/csci/hub/blobs:/run/csci/csci-files \
    sh -c 'cat /run/csci/csci-files/*/* | wc -c; ls /srv/csci/hub 2>&1 || true')
echo "$visible"
test "$(head -1 <<< "$visible")" -gt 100000
grep -q 'Permission denied' <<< "$visible"

before=$(systemctl show --property MainPID --value csci-hub)
kill -9 "$before"
sleep 6
answers 8765/healthz
test "$(systemctl show --property MainPID --value csci-hub)" != "$before"

systemctl start csci-backup.service
ls -l /srv/csci-backups
sudo -u csci /opt/csci/bin/csci hub restore /srv/csci-backups/*.tar /srv/csci/restored
systemctl list-timers csci-backup.timer --no-pager
systemctl stop csci-hub
grep -q '"message": "stopped"' <<< "$(journalctl -u csci-hub --no-pager --output cat | tail -3)"
echo "The systemd units work."
