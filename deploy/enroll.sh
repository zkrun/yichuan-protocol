set -eu
umask 077
IFS= read -r name
IFS= read -r client
IFS= read -r pin
IFS= read -r size
run_as=$(id -un)
case "$run_as" in ''|*[!a-zA-Z0-9_-]*) exit 2;; esac
case "$HOME" in *[!a-zA-Z0-9_./-]*) exit 2;; /*) ;; *) exit 2;; esac
addr=$(printf '%s\n' "$SSH_CONNECTION" | awk '{print $3}')
case "$addr" in '') exit 2;; *:*) addr="[$addr]";; esac
# `ych up --url`: a bearer listener on loopback instead, for the program that
# forwards the public address (spec §6.6).
listen="$addr:7022"
auth=key
flag=
if test "${YCH_UP_BEARER:-}" = 1; then
    listen=127.0.0.1:7023
    auth=bearer
    flag=--bearer
fi
mkdir -p "$HOME/.config/ych"
cd "$HOME/.config/ych"
exec 9>.enroll.lock
flock -w 10 9
tmp=$(mktemp -d .enroll.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/ych"
test "$(wc -c < "$tmp/ych")" = "$size"
chmod 700 "$tmp/ych"
"$tmp/ych" --version >/dev/null

# ---- Check phase: nothing outside "$tmp" is written until the commit phase.
# Refusals: 3 unit, 4 pin, 7 port held, 8 config invalid or not extendable,
# 9 unmanaged paths, 10 daemon.toml changed during enroll.

cat > "$tmp/unit" <<EOF
@UNIT@
EOF
unit=/etc/systemd/system/ychd.service
# The service as systemd loads it (drop-ins included) must run this binary
# with this config as this user, and keep jobs on restart (ADR-0005).
# ExecStart is read over D-Bus, where each argv element is quoted on its
# own: exactly one command, this executable, exactly these three arguments
# ($HOME holds no spaces or quotes, so the match is unambiguous).
unit_ok() {
    test "$(systemctl show -p KillMode --value ychd.service)" = process || return 1
    test "$(systemctl show -p User --value ychd.service)" = "$run_as" || return 1
    exec_start=$(busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/ychd_2eservice \
        org.freedesktop.systemd1.Service ExecStart) || return 1
    unit_bin="$HOME/.config/ych/ych"
    case "$exec_start" in
        "a(sasbttttuii) 1 \"$unit_bin\" 3 \"$unit_bin\" \"daemon\" \"$HOME/.config/ych/daemon.toml\" "*) ;;
        *) return 1;;
    esac
}
# An existing unit is never rewritten.
if test -e "$unit"; then
    sudo -n systemctl daemon-reload
    unit_ok || exit 3
fi

cat > "$tmp/config" <<EOF
name = "$name"
run_as = "$run_as"
state_dir = "state"
cert = "host.cert.pem"
key = "host.key.pem"
authorized_clients = "authorized_clients"
[[listen]]
addr = "$listen"
auth = "$auth"
EOF
if test "$auth" = bearer; then echo "tls = false" >> "$tmp/config"; fi
# An existing daemon.toml is kept: decide on a snapshot, keep it as is when
# a fitting listener is already there, else append one block.
if test -e daemon.toml; then
    cp -p daemon.toml "$tmp/orig"
    if ! cmp -s "$tmp/config" "$tmp/orig"; then
        rc=0
        "$tmp/ych" enroll-config $flag "$tmp/orig" "$listen" "$tmp/config" >/dev/null 2>&1 || rc=$?
        case "$rc" in 0) ;; 7|8|9) exit "$rc";; *) exit 8;; esac
    fi
fi

if test ! -e host.cert.pem && test ! -e host.key.pem; then
    test -z "$pin" || exit 4
    "$tmp/ych" keygen --name host --out "$tmp" >/dev/null
    cert="$tmp/host.cert.pem"
    new_keys=1
else
    test -s host.key.pem
    cert=host.cert.pem
    new_keys=0
fi
fp=$("$tmp/ych" fp "$cert")
test -z "$pin" || test "$pin" = "$fp" || exit 4

# `ych up` names no client: pairing adds it later (spec §6.7).
if test -z "$client"; then
    test -e authorized_clients || : > "$tmp/clients"
elif test ! -e authorized_clients || ! awk -v fp="$client" '$1 == fp { found=1 } END { exit !found }' authorized_clients; then
    if test -s authorized_clients; then
        cat authorized_clients > "$tmp/clients"
        printf '\n' >> "$tmp/clients"
    fi
    printf '%s role=admin\n' "$client" >> "$tmp/clients"
fi

# ---- Commit phase. daemon.toml must still be the checked snapshot (both
# for keep and replace). Writers that do not take .enroll.lock can still
# race with the steps below; enroll does not claim otherwise.
if test -e "$tmp/orig"; then
    cmp -s daemon.toml "$tmp/orig" || exit 10
else
    test ! -e daemon.toml || exit 10
fi
# A new unit is the first write; if systemd loads it differently (a drop-in
# already exists), remove it again and refuse.
if test ! -e "$unit"; then
    sudo -n sh -c 'set -C; umask 022; cat > /etc/systemd/system/ychd.service' < "$tmp/unit"
    sudo -n systemctl daemon-reload
    if ! unit_ok; then
        sudo -n rm -f "$unit"
        sudo -n systemctl daemon-reload
        exit 3
    fi
fi
if test "$new_keys" = 1; then mv "$tmp/host.key.pem" "$tmp/host.cert.pem" .; fi
if test ! -e "$tmp/orig"; then
    mv "$tmp/config" daemon.toml
elif ! cmp -s "$tmp/config" "$tmp/orig"; then
    cp -p "$tmp/orig" daemon.toml.before-enroll
    mv "$tmp/config" daemon.toml
fi
if test -e "$tmp/clients"; then mv "$tmp/clients" authorized_clients; fi
if ! cmp -s "$tmp/ych" ych; then mv -T "$tmp/ych" ych; fi
chcon_only=0
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
    bin=$(readlink -f "$HOME/.config/ych/ych") || exit 5
    escaped=$(printf '%s\n' "$bin" | sed 's/[][\.^$*+?(){}|]/\\&/g')
    if command -v semanage >/dev/null 2>&1; then
        if ! sudo -n semanage fcontext -a -t bin_t "$escaped" >/dev/null 2>/dev/null; then
            sudo -n semanage fcontext -m -t bin_t "$escaped" >/dev/null || exit 5
        fi
        sudo -n restorecon -F "$bin" >/dev/null || exit 5
    else
        sudo -n chcon -t bin_t "$bin" >/dev/null || exit 5
        chcon_only=1
    fi
    if test "$(stat -c %C "$bin" | cut -d: -f3)" != bin_t; then exit 5; fi
fi
sudo -n systemctl daemon-reload
sudo -n systemctl enable ychd.service >/dev/null
sudo -n systemctl restart ychd.service
printf '%s\n' "$fp"
if test "$chcon_only" = 1; then exit 6; fi
