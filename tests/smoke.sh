#!/bin/sh
# Isolated application and browser verification. The executor has no network.
set -eu
umask 077
cd "$(dirname "$0")/.."
mkdir -p .work
run_dir="$(mktemp -d "$PWD/.work/smoke.XXXXXXXX")"
export COMPOSE_PROJECT_NAME="opsguard_isolated_$(basename "$run_dir" | tr '[:upper:].' '[:lower:]_')"
export COMPOSE_FILE="compose.yaml:tests/compose.test.yaml"
export OPSGUARD_IMAGE="opsguard-local:it-${COMPOSE_PROJECT_NAME}"
export OPSGUARD_STATE="$run_dir/runtime"
export OPSGUARD_PREVIEWS="$run_dir/screens"
# Root-owned checkouts created with umask 077 are unreadable to the test containers.
# Stage only the two public scripts, leaving the checkout and test secrets private.
export OPSGUARD_FIXTURES="$run_dir/fixtures"
install -d -m 0755 "$OPSGUARD_FIXTURES"
install -m 0644 tests/fixtures/executor.py tests/fixtures/provider.py "$OPSGUARD_FIXTURES/"
export OPSGUARD_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export OPSGUARD_HTTPS=0
echo "Isolated run: $run_dir"
python3 -c 'import secrets;print("operator");print(secrets.token_urlsafe(30))' > "$run_dir/user"
cleanup_fixture() {
    docker compose down --timeout 5
}
trap cleanup_fixture EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
./opsctl init --stdin < "$run_dir/user"
# Test the complete installer over stdio with no network, host credentials or listening daemon.
docker build --build-arg IMAGE="$OPSGUARD_IMAGE" -t "$OPSGUARD_IMAGE-ssh" - < tests/fixtures/openssh.Dockerfile
docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m "$OPSGUARD_IMAGE-ssh" python - < tests/fixtures/openssh.py
docker run --rm --network none --read-only --cap-drop ALL --mount "type=bind,src=$OPSGUARD_STATE/ssh,dst=/fixtures" "$OPSGUARD_IMAGE" \
    python -c 'import os;os.umask(0o077);open("/fixtures/monitor_demo","x").write("fixture-only")'
# Emulate an upgrade from a pre-enrollment data directory without touching any live storage.
mv "$OPSGUARD_STATE/managed-ssh" "$run_dir/init-managed-ssh"
mv "$OPSGUARD_STATE/keybus" "$run_dir/init-keybus"
./opsctl up
docker compose exec -T executor sh -ec '
    test "$(id -u)" -ne 0
    test ! -e /state/db && test ! -e /run/secrets/sign && test ! -e /run/secrets/sre
    test ! -e /run/secrets/history && test ! -e /run/secrets/review && test -r /run/secrets/verify
    test -w /state/managed-ssh && test -S /state/keybus/service.sock
    test "$(stat -c %a /state/managed-ssh)" = 700 && test "$(stat -c %a /state/keybus)" = 700
    test "$(stat -c %a /state/keybus/service.sock)" = 600
    test ! -w /state/ssh && test ! -w / && test ! -w /state/policy
    ssh -G -T -F /dev/null -oStrictHostKeyChecking=yes example.invalid | grep -Eq "^stricthostkeychecking (true|yes)$"
'
docker compose exec -T web sh -ec 'test ! -e /state/managed-ssh && test -S /state/keybus/service.sock && test ! -w /state/keybus && test ! -e /state/ssh && test ! -e /run/secrets/sign'
docker compose exec -T reviewer sh -ec 'test ! -e /state/keybus && test ! -e /state/managed-ssh && test ! -e /state/db && test ! -e /state/ssh && test ! -e /run/secrets/sre && test -r /run/secrets/sign'
docker compose exec -T worker sh -ec 'test ! -e /state/keybus && test ! -e /state/managed-ssh && test ! -e /state/ssh && test ! -e /run/secrets/review && test ! -e /run/secrets/sign && test ! -w /state/policy'
python3 -B tests/browser_check.py < "$run_dir/user"
docker compose exec -T executor python -c 'from pathlib import Path; assert Path("/state/execdb/probes.txt").read_text().splitlines()==["health","cpu","health"]'
docker compose exec -T executor python -c 'from ops import sshkeys; assert len(sshkeys.names())==3; assert len(list(sshkeys._store().iterdir()))==2'
snapshot="$(./opsctl backup)"
docker compose exec -T web python manage.py shell -c "from panel.models import Preferences; assert Preferences.load().steps==8; Preferences.objects.update(steps=3)"
./opsctl stop
stub_exit="$(docker inspect --format '{{.State.ExitCode}}' "$(docker compose ps --all --quiet modelstub)")"
test "$stub_exit" != 137
./opsctl restore "$snapshot"
./opsctl up
docker compose exec -T web python manage.py shell -c "from panel.models import Preferences,Host,Event; from django.contrib.sessions.models import Session; assert Preferences.load().steps==8 and Host.objects.count()==1 and Session.objects.count()==0; assert Event.objects.filter(kind='report').first().payload['evidence']==['E1','E2']"
docker compose exec -T executor python -c 'from ops import sshkeys; assert len(sshkeys.names())==3; [sshkeys.location(n) for n in sshkeys.names()]'
echo 'Browser, isolated services, denied paths and restore verified.'
