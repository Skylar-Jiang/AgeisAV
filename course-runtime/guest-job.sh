#!/bin/bash
set -euo pipefail
umask 077
work=/home/malware/aegis-course-run
stage=/mnt/aegisav-course-stage
python=/opt/aegisav-course/.venv/bin/python
profile=${AEGISAV_RULE_PROFILE:-public}
case "$profile" in
    public|course|report_candidates|multiformat|archive2025_candidates) ;;
    *) exit 2 ;;
esac
# Defaults keep the VM responsive. A dedicated VM can raise both, for example 200% with 2 workers.
workers=${AEGISAV_SCAN_WORKERS:-1}
cpu_quota=${AEGISAV_CPU_QUOTA:-30%}
large_files=${AEGISAV_LARGE_FILES:-0}
[[ $workers =~ ^[1-4]$ && $cpu_quota =~ ^[1-9][0-9]{1,2}%$ && $large_files =~ ^[01]$ ]] || exit 2
run_limited() {
    local credential=$1
    shift
    printf '%s\n' "$credential" | sudo -S -- systemd-run --quiet --uid=malware \
        --property=CPUQuota="$cpu_quota" --property=CPUWeight=25 --property=IOWeight=25 \
        --property=Nice=10 --property=IOSchedulingClass=idle --property=MemoryMax=3G \
        --property=NoNewPrivileges=yes --property=PrivateDevices=yes --property=ProtectSystem=strict \
        --property=ReadWritePaths="$work/results" --property=UMask=0077 \
        --setenv=OMP_NUM_THREADS=1 --setenv=OPENBLAS_NUM_THREADS=1 --setenv=AEGISAV_RULE_PROFILE="$profile" \
        --setenv=AEGISAV_SCAN_WORKERS="$workers" --setenv=AEGISAV_LARGE_FILES="$large_files" "$@"
}

# Prefer reviewed native SSDeep. The scanner verifies either library before loading it in a child.
ssdeep=python
libfuzzy=/usr/lib/x86_64-linux-gnu/libfuzzy.so.2.1.0
if [[ -r /opt/aegisav-course/native/manifest.json ]]; then
    ssdeep=native
elif [[ -r $libfuzzy ]] && sha256sum "$libfuzzy" | grep -q '^e3a2996c838cd256a8f3eef9fbaa655d72ecd90dee6e1de9c650b253e1b50d81 '; then
    ssdeep=linux-libfuzzy
fi

operation=$1
shift
case "$operation" in
    preflight)
        # Same interpreter and environment as a formal run. No archive is opened.
        copies=()
        [[ -r /opt/aegisav-course-run/scan.py ]] && copies=(/opt/aegisav-course-run/scan.py)
        exec env AEGISAV_RULE_PROFILE="$profile" AEGISAV_LARGE_FILES="$large_files" AEGISAV_SSDEEP_BACKEND="$ssdeep" \
            "$python" -B "$work/preflight.py" "${copies[@]}"
        ;;
    control)
        exec >"$work/control.log" 2>&1
        printf '%s\n' "$1" >"$work/archive-password"
        "$python" - "$work" <<'PY'
import io
from pathlib import Path
import sys
import zipfile

root = Path(sys.argv[1])
nested = io.BytesIO()
with zipfile.ZipFile(nested, 'w', zipfile.ZIP_DEFLATED) as inner:
    inner.writestr('plain.sh', '# benign control; static bytes only\n')
with zipfile.ZipFile(root / 'benign-control.zip', 'w', zipfile.ZIP_DEFLATED) as package:
    package.writestr('readme.txt', 'AegisAV benign course pipeline control')
    package.writestr('nested.zip', nested.getvalue())
    pe = Path.home() / 'aegisav-results/synthetic-control.exe'
    if pe.is_file():
        package.write(pe, 'synthetic-control.exe')
PY
        control_dir=$(mktemp -d "$work/results/control-XXXXXXXX")
        "$python" -B "$work/scan.py" "$work/benign-control.zip" "$control_dir/report" "$work/archive-password"
        cp -- "$control_dir/report/status.json" "$work/control-status.json"
        ;;
    control-unit)
        exec >"$work/control-unit.log" 2>&1
        control_dir=$(mktemp -d "$work/results/capped-control-XXXXXXXX")
        run_limited "$1" --wait --collect --unit=aegisav-course-control "$python" -B "$work/scan.py" \
            "$work/benign-control.zip" "$control_dir/report" "$work/archive-password"
        cat "$control_dir/report/status.json"
        ;;
    launch|resume)
        archive=$1
        expected=$2
        exec >"$work/launch-$archive.log" 2>&1
        trap 'printf "Guest launch command failed at line %s\n" "$LINENO"' ERR
        source="$stage/inbox/$archive.zip"
        [[ $archive =~ ^Malware(2023|2024|2025_[12])$ ]]
        if [[ ${4-} == optical ]]; then
            media=/mnt/aegisav-course-media
            [[ $(findmnt --mountpoint "$media" -n -o FSTYPE) == udf ]]
            [[ ,$(findmnt --mountpoint "$media" -n -o OPTIONS), == *,ro,* ]]
            source="$media/$archive.zip"
        else
            [[ $(findmnt --mountpoint "$stage" -n -o LABEL) == AEGISSTAGE ]]
        fi
        [[ $(stat -c %s -- "$source") == "$expected" ]]
        [[ ! -L $source ]]
        /usr/local/bin/aegisav-isolation-check
        scanner="$work/scan.py"
        expected_args=()
        native_env=()
        if [[ -n ${5-} ]]; then
            [[ $5 =~ ^[0-9a-f]{64}$ ]]
            scanner=/opt/aegisav-course-run/scan.py
            expected_args=("$5")
            # The control jobs exercise $work/scan.py. A formal run must use the same bytes.
            if ! cmp -s -- "$work/scan.py" "$scanner"; then
                echo 'Control and formal scan.py differ. Deploy one verified version first.' >&2
                exit 2
            fi
            native_env=(--setenv=AEGISAV_SSDEEP_BACKEND="$ssdeep")
            if [[ $ssdeep == native ]]; then
                printf 'Native SSDeep manifest: '
                cat /opt/aegisav-course/native/manifest.json
            fi
        fi
        if [[ $operation == resume ]]; then
            [[ -n ${5-} ]]
            result="$work/results/$archive"
            [[ -f "$result/members.jsonl" ]]
            "$python" - "$result/status.json" "$5" "$profile" <<'PY'
import json
from pathlib import Path
import sys

state = json.loads(Path(sys.argv[1]).read_text())
if state['state'] not in {'scanning', 'failed'} or state['archive_sha256'] != sys.argv[2]:
    raise SystemExit('Checkpoint state or archive digest mismatch.')
if state.get('scan_profile', {}).get('rule_profile') != sys.argv[3]:
    raise SystemExit('Checkpoint profile mismatch. Leave the existing run intact.')
PY
            unit="aegisav-course-$archive.service"
            service_state=$(systemctl show "$unit" -P ActiveState)
            case "$service_state" in
                active) echo 'Scan still running. Refusing to interrupt it.' >&2; exit 2 ;;
                failed) printf '%s\n' "$3" | sudo -S -- systemctl reset-failed "$unit" ;;
                inactive) ;;
                *) exit 2 ;;
            esac
            checkpoint="$(mktemp -d "$work/results/checkpoint-$archive-XXXXXXXX")/report"
            mv -T -- "$result" "$checkpoint"
            printf 'Saved checkpoint: %s\n' "$checkpoint"
            expected_args+=("$checkpoint")
        fi
        [[ ! -e "$work/results/$archive" ]]
        run_limited "$3" --unit="aegisav-course-$archive" "${native_env[@]}" \
            "$python" -B "$scanner" "$source" "$work/results/$archive" "$work/archive-password" "${expected_args[@]}"
        ;;
    state)
        systemctl show "aegisav-course-$1.service" -P ActiveState >"$work/service-state.txt"
        ;;
    prepare-retry)
        archive=$1
        [[ $archive =~ ^Malware(2023|2024|2025_[12])$ ]]
        service_state=$(systemctl show "aegisav-course-$archive.service" -P ActiveState || true)
        [[ $service_state == inactive || $service_state == failed ]]
        result="$work/results/$archive"
        if [[ -e $result ]]; then
            "$python" - "$result/status.json" <<'PY'
import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
if path.is_file() and json.loads(path.read_text()).get('state') == 'finished':
    raise SystemExit('Refusing to move an already completed report')
PY
            mv -- "$result" "$(mktemp -d "$work/results/interrupted-$archive-XXXXXXXX")/report"
        fi
        ;;
    reset-input|append-input)
        [[ $1 =~ ^Malware(2023|2024|2025_[12])$ ]]
        [[ $(findmnt --mountpoint "$stage" -n -o LABEL) == AEGISSTAGE ]]
        source="$stage/inbox/$1.zip"
        [[ ! -L $source ]]
        if [[ $operation == reset-input ]]; then
            : >"$source"
        else
            part="$stage/inbox/$1.chunk"
            [[ ! -L $part && $(stat -c %s -- "$part") == "$3" ]]
            [[ $(stat -c %s -- "$source") == "$2" ]]
            cat -- "$part" >>"$source"
            rm -- "$part"
        fi
        ;;
    *) exit 2 ;;
esac
