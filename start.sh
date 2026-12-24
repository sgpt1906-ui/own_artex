#!/bin/sh
# ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >artex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to artex as-is
#
# It does exactly one thing: run artex and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

MAX_DELAY=60

child=0
stopping=0
hermes_pid=0
sshd_pid=0

# Forward stop signals to artex itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, artex never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
	if [ "$hermes_pid" -ne 0 ]; then
		touch /run/hermes.stopping 2>/dev/null || true
		kill -TERM "$hermes_pid" 2>/dev/null || true
	fi
	if [ "$sshd_pid" -ne 0 ]; then
		kill -TERM "$sshd_pid" 2>/dev/null || true
	fi
}
trap forward INT TERM

if [ "${HERMES_AUTOSTART:-0}" = "1" ] && [ -x /app/hermes-start.sh ]; then
	/app/hermes-start.sh &
	hermes_pid=$!
fi

# Emergency SSH (opt-in): key-only root shell on :22, reached only via the
# Tailscale sidecar TCP serve (scripts/tailscale-up.sh), never published on
# the runner. Enable with ARTEX_SSH_ENABLED=1 + ARTEX_SSH_AUTHORIZED_KEY
# holding an OpenSSH public key (one line). Password auth is always off.
if [ "${ARTEX_SSH_ENABLED:-0}" = "1" ] && [ -x /usr/sbin/sshd ]; then
	case "${ARTEX_SSH_AUTHORIZED_KEY:-}" in
		ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-nistp*\ *|sk-ssh-ed25519*\ *|sk-ecdsa-sha2-nistp256*\ *)
			mkdir -p /root/.ssh /run/sshd
			chmod 700 /root/.ssh
			printf '%s\n' "$ARTEX_SSH_AUTHORIZED_KEY" > /root/.ssh/authorized_keys
			chmod 600 /root/.ssh/authorized_keys
			# Debian slim ships root with a locked password (!), which sshd
			# rejects even for key auth; '*' = no password login, key OK.
			usermod -p '*' root 2>/dev/null || true
			[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null 2>&1 || true
			/usr/sbin/sshd -D -e -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
				-o PubkeyAuthentication=yes -o PermitRootLogin=prohibit-password \
				-o AuthenticationMethods=publickey -p 22 &
			sshd_pid=$!
			echo "[artex] emergency SSH enabled on :22 (key-only)"
			;;
		*)
			echo "[artex] ARTEX_SSH_AUTHORIZED_KEY is missing or not a recognised public key; SSH disabled" >&2
			;;
	esac
elif [ "${ARTEX_SSH_ENABLED:-0}" = "1" ]; then
	echo "[artex] ARTEX_SSH_ENABLED=1 but sshd is not installed; SSH disabled" >&2
fi

delay=1
while :; do
	# A stop that arrived after the last check (e.g. during the backoff below) must not start artex again.
	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			# Sleep in the background and wait on it: a trap runs only after a foreground command
			# returns, but it interrupts wait at once, and forward() kills the sleep. A stop during
			# the backoff (up to 60 seconds, past docker stop's 10-second grace period) then exits now.
			sleep "$delay" &
			child=$!
			wait "$child"
			child=0
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
