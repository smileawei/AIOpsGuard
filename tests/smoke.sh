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
./opsctl init --stdin < "$run_dir/user"
docker run --rm --network none --read-only --cap-drop ALL --mount "type=bind,src=$OPSGUARD_STATE/ssh,dst=/fixtures" "$OPSGUARD_IMAGE" \
    python -c 'import os;os.umask(0o077);open("/fixtures/monitor_demo","x").write("fixture-only")'
./opsctl up
docker compose exec -T executor sh -ec '
    test "$(id -u)" -ne 0
    test ! -e /state/db && test ! -e /run/secrets/sign && test ! -e /run/secrets/sre
    test ! -e /run/secrets/history && test ! -e /run/secrets/review && test -r /run/secrets/verify
    test ! -w /state/ssh && test ! -w / && test ! -w /state/policy
    ssh -G -T -F /dev/null -oStrictHostKeyChecking=yes example.invalid | grep -Eq "^stricthostkeychecking (true|yes)$"
'
docker compose exec -T web sh -ec 'test ! -e /state/ssh && test ! -e /run/secrets/sign'
docker compose exec -T reviewer sh -ec 'test ! -e /state/db && test ! -e /state/ssh && test ! -e /run/secrets/sre && test -r /run/secrets/sign'
docker compose exec -T worker sh -ec 'test ! -e /state/ssh && test ! -e /run/secrets/review && test ! -e /run/secrets/sign && test ! -w /state/policy'
python3 -B tests/browser_check.py < "$run_dir/user"
docker compose exec -T executor python -c 'from pathlib import Path; assert Path("/state/execdb/probes.txt").read_text().splitlines()==["health","cpu","health"]'
snapshot="$(./opsctl backup)"
docker compose exec -T web python manage.py shell -c "from panel.models import Preferences; assert Preferences.load().steps==8; Preferences.objects.update(steps=3)"
./opsctl stop
./opsctl restore "$snapshot"
./opsctl up
docker compose exec -T web python manage.py shell -c "from panel.models import Preferences,Host,Event; from django.contrib.sessions.models import Session; assert Preferences.load().steps==8 and Host.objects.count()==1 and Session.objects.count()==0; assert Event.objects.filter(kind='report').first().payload['evidence']==['E1','E2']"
echo 'Browser, isolated services, denied paths and restore verified.'
