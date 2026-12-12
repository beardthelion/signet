#!/usr/bin/env bash
# The "Keychain smoke test" from README.md, run against a real OS keychain.
#
#   macOS: bash .github/scripts/keychain-smoke.sh
#   Linux: dbus-run-session -- bash .github/scripts/keychain-smoke.sh
#
# The Linux run needs `dbus`, `gnome-keyring` and `libsecret-tools`. The script
# starts a Secret Service inside the caller's D-Bus session, so it must run
# under `dbus-run-session`. Each numbered step matches the README, in order.

set -euo pipefail

fail() {
  printf 'keychain smoke: %s\n' "$*" >&2
  exit 1
}

os=$(uname -s)
case "$os" in
  Darwin) tool=security ;;
  Linux) tool=secret-tool ;;
  *) fail "unsupported platform $os" ;;
esac

# 1. The OS tool is on PATH.
command -v "$tool" >/dev/null 2>&1 || fail "$tool is not on PATH"

# Linux: start a Secret Service in the caller's D-Bus session.
if [ "$os" = Linux ]; then
  command -v gnome-keyring-daemon >/dev/null 2>&1 || fail 'gnome-keyring-daemon is not installed'
  printf %s "${KEYCHAIN_SMOKE_PASSWORD:-signet-ci}" |
    gnome-keyring-daemon --unlock --components=secrets --daemonize >/dev/null 2>&1 ||
    fail 'could not start gnome-keyring-daemon'
  # Wait for the service to answer on the session bus. A store/clear pair is
  # the cheapest call that proves the daemon is up and writable.
  ready=
  for _ in $(seq 1 50); do
    if printf %s probe |
      secret-tool store --label=signet-smoke-probe service signet-smoke-probe account probe \
        2>/dev/null; then
      secret-tool clear service signet-smoke-probe account probe 2>/dev/null || true
      ready=1
      break
    fi
    sleep 0.2
  done
  if [ -z "$ready" ]; then
    # Retry once without hiding stderr, so the log names the real failure.
    printf %s probe |
      secret-tool store --label=signet-smoke-probe service signet-smoke-probe account probe ||
      fail 'Secret Service did not answer on the D-Bus session'
  fi
fi

# 2. A scratch home, so real custody is not touched. The keychain account is
# sha256 of the state dir's absolute path (src/client/custody.ts).
SIGNET_HOME=$(mktemp -d)
export SIGNET_HOME
BUNDLE=$SIGNET_HOME/smoke.json
if command -v sha256sum >/dev/null 2>&1; then
  ACCT=$(printf %s "$SIGNET_HOME" | sha256sum | cut -d' ' -f1)
else
  ACCT=$(printf %s "$SIGNET_HOME" | shasum -a 256 | cut -d' ' -f1)
fi
[ -n "$ACCT" ] || fail 'could not hash SIGNET_HOME'

item_exists() {
  if [ "$tool" = security ]; then
    security find-generic-password -s signet -a "$ACCT" >/dev/null 2>&1
  else
    secret-tool lookup service signet account "$ACCT" >/dev/null 2>&1
  fi
}

clear_item() {
  if [ "$tool" = security ]; then
    security delete-generic-password -s signet -a "$ACCT" >/dev/null 2>&1 || true
  else
    secret-tool clear service signet account "$ACCT" >/dev/null 2>&1 || true
  fi
}

cleanup() {
  set +e
  [ -n "${ACCT:-}" ] && clear_item
  [ -n "${SIGNET_HOME:-}" ] && rm -rf "$SIGNET_HOME"
}
trap cleanup EXIT

# 3. init stores custody in the keychain, not in a file.
init_out=$(bun run bin/signet.ts init 2>&1) || fail "signet init failed: $init_out"
printf '%s\n' "$init_out"
printf '%s\n' "$init_out" |
  grep -Eq '^custody: +(macos-keychain|libsecret) \(account [0-9a-f]+\)$' ||
  fail 'init did not report a keychain backend'

# 4. No plaintext custody file is left behind.
[ ! -e "$SIGNET_HOME/custody.json" ] ||
  fail "custody file $SIGNET_HOME/custody.json must be gone after the keychain write"

# 5. The item is there.
item_exists || fail 'the keychain item for the scratch home is missing'

# 6. A read works: export loads custody back out of the keychain.
SIGNET_EXPORT_PASSPHRASE=smoke bun run bin/signet.ts export "$BUNDLE" ||
  fail 'export failed'
[ -s "$BUNDLE" ] || fail 'export wrote no bundle'
grep -q '"kind": "signet-custody"' "$BUNDLE" || fail 'bundle is not a custody bundle'

# 7. A second init refuses with exit code 1.
set +e
second=$(bun run bin/signet.ts init 2>&1)
code=$?
set -e
[ "$code" -eq 1 ] || fail "second init exited $code, expected 1"
case "$second" in
  *'custody already exists'*) ;;
  *) fail "second init did not say custody already exists: $second" ;;
esac

# 8. Delete the item, then init succeeds again.
clear_item
item_exists && fail 'the keychain item survived removal'
again=$(bun run bin/signet.ts init 2>&1) || fail "init after item removal failed: $again"
printf '%s\n' "$again" | grep -q 'genesis DID:' || fail 'init after item removal printed no DID'

# 9. cleanup runs on exit.
printf 'keychain smoke: pass (%s, %s)\n' "$os" "$tool"
