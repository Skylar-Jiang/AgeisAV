#!/bin/bash
# Guest only. sudo prompts locally, without credentials in arguments or logs.
set -euo pipefail
umask 077
work=/home/malware/aegis-course-run
base=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
python=/opt/aegisav-course/.venv/bin/python
cd "$work"
/usr/local/bin/aegisav-isolation-check
cmp scan.py "$base/course-runtime/scan.py"
test -s control-status.json
test -s archives.json
test -f archive-password
mkdir -p results
sudo -- systemd-run --quiet --collect --wait --uid=malware --unit=aegisav-course-queue \
    --property=WorkingDirectory="$work" --property=CPUQuota=350% --property=CPUWeight=100 \
    --property=IOWeight=100 --property=Nice=0 --property=IOSchedulingClass=best-effort \
    --property=MemoryMax=3G --property=NoNewPrivileges=yes --property=PrivateDevices=yes \
    --property=PrivateTmp=yes --property=ProtectSystem=strict --property=ReadWritePaths="$work/results" \
    --property=UMask=0077 --property=IPAddressDeny=any --property=IPAddressAllow=127.0.0.1/32 \
    --property='RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET' \
    --setenv=OMP_NUM_THREADS=1 --setenv=OPENBLAS_NUM_THREADS=1 --setenv=PYTHONDONTWRITEBYTECODE=1 \
    --setenv=PYTHONPATH="$base/backend" --setenv=AEGISAV_SSDEEP_BACKEND=native \
    --setenv=AEGISAV_RULE_PROFILE=archive2025_candidates --setenv=AEGISAV_LARGE_FILES=1 \
    --setenv=AEGISAV_SCAN_WORKERS=4 \
    "$python" -B -u "$base/course-runtime/queue_scan.py"
