#!/usr/bin/env bash
# audit_setup.sh: host kernel audit log for the live-model test, plan v4 (section 13, 3e). LINUX TEST SERVER ONLY, root.
#
#   audit_setup.sh install            one time, inside a GCP setup window: apt-get install auditd (needs the archive)
#   audit_setup.sh configure          auditd.conf for the test: RAW format, large logs kept, never rotated away
#   audit_setup.sh lock               load exec_audit.rules (its last line is -e 2: immutable until reboot), BEFORE any
#                                     container starts; refuses when already locked with different rules
#   audit_setup.sh lock-or-verify     lock, or (already locked this boot by the same rules file) verify
#   audit_setup.sh verify             enabled 2, auditd registered and running, loaded rules == the locked listing
#   audit_setup.sh tamper-check       a rule change and a disable must both be refused by the kernel
#   audit_setup.sh status-json        {"enabled","lost","backlog","pid","auditd_alive"} for one window end
#   audit_setup.sh preflight PROJECT  uid 10001 unused on the host; no container mounts the audit paths; every
#                                     container of PROJECT has cap_drop ALL, no-new-privileges, and only the worker is 10001
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
rules=$here/exec_audit.rules
state=/run/slk-audit
die() { printf 'AUDIT SETUP REFUSED/FAILED: %s\n' "$*" >&2; exit 2; }
[[ $(uname -s) == Linux ]] || die 'Linux test server only'
[[ $EUID == 0 ]] || die 'run as root'

field() { auditctl -s | awk -v k="$1" '$1 == k {print $2; exit}'; }
listing() { auditctl -l | sed 's/[[:space:]]*$//'; }

cmd_install() {
    command -v auditctl >/dev/null && { printf 'auditd already installed: %s\n' "$(auditctl -v 2>&1)"; return 0; }
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends auditd
    auditctl -v
}

cmd_configure() {
    local conf=/etc/audit/auditd.conf k v
    [[ -f $conf ]] || die "no $conf (install first)"
    cp -n "$conf" "$conf.slk-orig" 2>/dev/null || true
    while read -r k v; do
        if grep -qE "^[[:space:]]*${k}[[:space:]]*=" "$conf"; then sed -i -E "s|^[[:space:]]*${k}[[:space:]]*=.*|$k = $v|" "$conf"; else printf '%s = %s\n' "$k" "$v" >> "$conf"; fi
    done <<'EOF'
log_format RAW
log_group root
write_logs yes
flush INCREMENTAL_ASYNC
freq 50
max_log_file 4096
num_logs 99
max_log_file_action KEEP_LOGS
space_left 4096
space_left_action SYSLOG
admin_space_left 2048
admin_space_left_action SUSPEND
disk_full_action SUSPEND
disk_error_action SUSPEND
EOF
    # Ubuntu's own rules file would re-run -D at an auditd restart; ours are loaded by `lock` instead.
    if [[ -f /etc/audit/rules.d/audit.rules ]]; then printf -- '-D\n-b 65536\n-f 1\n' > /etc/audit/rules.d/audit.rules; fi
    systemctl enable auditd >/dev/null 2>&1 || true
    service auditd restart >/dev/null 2>&1 || systemctl start auditd
    sleep 1
    [[ -n $(pidof auditd) ]] || die 'auditd is not running after configure'
    printf 'auditd configured (RAW, 4096 MB x 99 files kept, never rotated away), pid %s\n' "$(pidof auditd)"
}

cmd_lock() {
    [[ -f $rules ]] || die "no rules file $rules"
    [[ -n $(pidof auditd) ]] || die 'auditd is not running'
    if [[ $(field enabled) == 2 ]]; then
        die 'audit rules are already locked (enabled 2) this boot; use verify, or reboot to load new rules'
    fi
    # No container may exist yet: the lock comes before the first one.
    if command -v docker >/dev/null && [[ $(docker ps -aq | wc -l | tr -d ' ') != 0 ]]; then die 'containers exist; lock before any container starts'; fi
    auditctl -R "$rules" >/dev/null
    [[ $(field enabled) == 2 ]] || die 'rules loaded but not locked'
    mkdir -p "$state"; chmod 0700 "$state"
    sha256sum "$rules" | cut -c1-64 > "$state/rules.sha256"
    listing > "$state/listing.txt"
    date -u +%s > "$state/locked-at"
    printf 'audit rules locked (enabled 2) with %s rule(s); rules sha256 %s; auditd pid %s\n' \
        "$(grep -c . "$state/listing.txt")" "$(cat "$state/rules.sha256")" "$(field pid)"
}

cmd_verify() {
    [[ $(field enabled) == 2 ]] || die "audit rules are not locked (enabled $(field enabled))"
    local pid; pid=$(field pid)
    if ! { [[ $pid =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null; }; then die "no auditd registered with the kernel (pid $pid)"; fi
    [[ -f $state/rules.sha256 && -f $state/listing.txt ]] || die 'no lock record this boot (locked by something else?)'
    [[ $(sha256sum "$rules" | cut -c1-64) == "$(cat "$state/rules.sha256")" ]] || die 'the rules file changed since the lock'
    [[ $(listing) == "$(cat "$state/listing.txt")" ]] || die 'loaded rules differ from the locked listing'
    printf 'audit verify: locked (enabled 2), auditd pid %s, %s rule(s), rules sha256 %s, lost %s\n' \
        "$pid" "$(grep -c . "$state/listing.txt")" "$(cat "$state/rules.sha256")" "$(field lost)"
}

cmd_tamper_check() {
    local before after rc1=0 rc2=0
    before=$(listing)
    auditctl -D >/dev/null 2>&1 || rc1=$?
    auditctl -e 0 >/dev/null 2>&1 || rc2=$?
    after=$(listing)
    [[ $rc1 != 0 && $rc2 != 0 ]] || die "the kernel accepted a rule change (auditctl -D rc $rc1, -e 0 rc $rc2)"
    [[ $before == "$after" && $(field enabled) == 2 ]] || die 'rules changed after a refused change'
    printf 'audit tamper-check: rule delete refused (rc %s), disable refused (rc %s), rules unchanged, enabled 2\n' "$rc1" "$rc2"
}

cmd_status_json() {
    local s pid alive=false
    s=$(auditctl -s)
    pid=$(awk '$1 == "pid" {print $2}' <<<"$s")
    [[ $pid =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null && alive=true
    printf '{"enabled":%s,"lost":%s,"backlog":%s,"pid":%s,"auditd_alive":%s}\n' \
        "$(awk '$1 == "enabled" {print $2}' <<<"$s")" "$(awk '$1 == "lost" {print $2}' <<<"$s")" \
        "$(awk '$1 == "backlog" {print $2}' <<<"$s")" "${pid:-0}" "$alive"
}

cmd_preflight() {
    local project=${1:?project} id user caps nnp mounts name bad=0
    getent passwd 10001 >/dev/null && { printf 'PREFLIGHT: uid 10001 has a host account\n'; bad=1; }
    for id in $(docker ps -q --filter "label=com.docker.compose.project=$project"); do
        name=$(docker inspect --format '{{.Name}}' "$id")
        user=$(docker inspect --format '{{.Config.User}}' "$id")
        caps=$(docker inspect --format '{{json .HostConfig.CapDrop}}' "$id")
        nnp=$(docker inspect --format '{{json .HostConfig.SecurityOpt}}' "$id")
        mounts=$(docker inspect --format '{{range .Mounts}}{{.Source}} {{.Destination}}{{"\n"}}{{end}}' "$id")
        [[ $caps == *'"ALL"'* ]] || { printf 'PREFLIGHT: %s does not drop ALL capabilities (%s)\n' "$name" "$caps"; bad=1; }
        [[ $nnp == *no-new-privileges* ]] || { printf 'PREFLIGHT: %s lacks no-new-privileges\n' "$name"; bad=1; }
        if grep -Eq '(^|[[:space:]])/(var/log/audit|etc/audit)' <<<"$mounts"; then printf 'PREFLIGHT: %s mounts an audit path\n' "$name"; bad=1; fi
        if [[ ${user%%:*} == 10001 && $name != *-worker-* ]]; then printf 'PREFLIGHT: %s runs as uid 10001 but is not the worker\n' "$name"; bad=1; fi
    done
    [[ $bad == 0 ]] || die 'exec-log preflight failed'
    printf 'exec-log preflight: uid 10001 unused on the host; %s container(s) drop ALL, no-new-privileges, no audit mounts, only the worker is 10001\n' \
        "$(docker ps -q --filter "label=com.docker.compose.project=$project" | wc -l | tr -d ' ')"
}

case ${1:-help} in
    install) cmd_install ;;
    configure) cmd_configure ;;
    lock) cmd_lock ;;
    lock-or-verify) if [[ $(field enabled) == 2 ]]; then cmd_verify; else cmd_lock; fi ;;
    verify) cmd_verify ;;
    tamper-check) cmd_tamper_check ;;
    status-json) cmd_status_json ;;
    preflight) cmd_preflight "${2:-}" ;;
    *) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' ;;
esac
