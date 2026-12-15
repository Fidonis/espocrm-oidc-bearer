#!/bin/bash
# Integration test of the OidcBearer module against a real EspoCRM.
# Usage: tests/run.sh   (needs docker, openssl, curl, python3)
set -uo pipefail
cd "$(dirname "$0")" || exit 1
U=http://127.0.0.1:18080/api/v1
ISS=https://kc.example/realms/papaia; AUD=mcp-espocrm
fails=0
mkdir -p work
openssl genrsa -out work/key.pem 2048 2>/dev/null
openssl genrsa -out work/other.pem 2048 2>/dev/null
N=$(openssl rsa -in work/key.pem -noout -modulus | cut -d= -f2 | xxd -r -p | base64 | tr '+/' '-_' | tr -d '=\n')
printf '{"keys":[{"kty":"RSA","kid":"test","use":"sig","alg":"RS256","n":"%s","e":"AQAB"}]}' "$N" > work/jwks.json

docker compose down -v -t 5 >/dev/null 2>&1
docker compose up -d >/dev/null 2>&1
for _ in $(seq 1 90); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' -u admin:test-admin-pw $U/App/user)" = 200 ] && break; sleep 4
done
docker compose cp ../src/custom/Espo/Modules/OidcBearer espocrm:/var/www/html/custom/Espo/Modules/ >/dev/null 2>&1
docker compose exec -T espocrm sh -c 'chown -R www-data:www-data custom/Espo/Modules && su www-data -s /bin/sh -c "php command.php rebuild"' >/dev/null

post(){ curl -sf -u admin:test-admin-pw -H 'Content-Type: application/json' -X POST "$U/$1" -d "$2"; }
ROLE=$(post Role '{"name":"Reader","data":{"Account":{"create":"no","read":"all","edit":"no","delete":"no"}}}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
post User "{\"userName\":\"anna.test\",\"lastName\":\"Anna\",\"type\":\"regular\",\"isActive\":true,\"rolesIds\":[\"$ROLE\"]}" >/dev/null
post User '{"userName":"nora.test","lastName":"Nora","type":"regular","isActive":true}' >/dev/null
post User '{"userName":"boss.test","lastName":"Boss","type":"admin","isActive":true}' >/dev/null
post User '{"userName":"gone.test","lastName":"Gone","type":"regular","isActive":false}' >/dev/null
post User "{\"userName\":\"service-account-flow-engine\",\"lastName\":\"Flow\",\"type\":\"regular\",\"isActive\":true,\"rolesIds\":[\"$ROLE\"]}" >/dev/null
post Account '{"name":"Test Account"}' >/dev/null

now=$(date +%s); exp=$((now+300))
b64(){ openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# pl USER [AUD_JSON] [ISS] [EXP] [TYP]
pl(){ printf '{"iss":"%s","aud":%s,"sub":"s-%s","typ":"%s","preferred_username":"%s","exp":%s,"iat":%s}' \
  "${3:-$ISS}" "${2:-\"$AUD\"}" "$1" "${5:-Bearer}" "$1" "${4:-$exp}" "$now"; }
tok(){ ./mint.sh "${2:-work/key.pem}" "$1" "${3:-RS256}"; }
call(){ curl -s -o work/body -w '%{http_code}' -H "X-Oidc-Token: $1" "$U/${2:-App/user}"; }
check(){ if [ "$3" = "$2" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi; printf '%-4s %-52s want %s got %s\n' "$r" "$1" "$2" "$3"; }
who(){ python3 -c 'import json;print(json.load(open("work/body"))["user"]["userName"])' 2>/dev/null; }
pause(){ sleep 62; }  # EspoCRM blocks an IP after more than 10 refusals within 60 s

T=$(tok "$(pl anna.test)")
c=$(call "$T"); check "person token, regular user" 200 "$c"; [ "$(who)" = anna.test ] || { echo "FAIL acting user $(who)"; fails=$((fails+1)); }
c=$(call "$T" Account); check "role allows reading accounts" 200 "$c"
c=$(curl -s -o work/body -w '%{http_code}' -H "X-Oidc-Token: $T" -H 'Content-Type: application/json' -X POST "$U/Account" -d '{"name":"x"}'); check "role refuses create" 403 "$c"
c=$(call "$(tok "$(pl nora.test)")" Account); check "user without role" 403 "$c"
c=$(call "$(tok "$(pl anna.test "[\"$AUD\"]")")"); check "aud as one-element array" 200 "$c"
c=$(call "$(tok "$(pl service-account-flow-engine)")" Account); check "service account user" 200 "$c"
c=$(call "$(tok "$(pl boss.test)")"); check "admin, allowAdmin on" 200 "$c"
B=$(tok "$(pl boss.test)")
c=$(curl -s -o work/body -w '%{http_code}' -H "X-Oidc-Token: $B" -H 'Content-Type: application/json' -X POST "$U/Account" -d '{"name":"Created over the API"}'); check "admin creates a record" 200 "$c"
by=$(python3 -c 'import json;print(json.load(open("work/body"))["createdByName"])' 2>/dev/null); [ "$by" = Boss ] && echo "PASS author is the person ($by)" || { echo "FAIL author $by"; fails=$((fails+1)); }
n=$(curl -s -u admin:test-admin-pw "$U/AuthToken?maxSize=1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])'); check "no session token created" 0 "$n"

c=$(call "$(tok "$(pl gone.test)")"); check "inactive user" 401 "$c"
c=$(call "$(tok "$(pl nobody.test)")"); check "unknown user" 401 "$c"
c=$(call "$(tok "$(pl anna.test "\"$AUD\"" "$ISS" $((now-120)))")"); check "expired" 401 "$c"
c=$(call "$(tok "$(printf '{"iss":"%s","aud":"%s","sub":"s","typ":"Bearer","preferred_username":"anna.test","iat":%s}' $ISS $AUD $now)")"); check "no exp" 401 "$c"
c=$(call "$(tok "$(pl anna.test "\"$AUD\"" "$ISS" $exp ID)")"); check "ID token (typ ID)" 401 "$c"
c=$(call "$(tok "$(pl anna.test "[\"$AUD\",\"account\"]")")"); check "several audiences" 401 "$c"
c=$(call "$(tok "$(pl anna.test '"account"')")"); check "foreign audience" 401 "$c"
c=$(call "$(tok "$(pl anna.test "\"$AUD\"" https://evil.example/realms/papaia)")"); check "foreign issuer" 401 "$c"
pause
c=$(call "$(tok "$(pl anna.test)" work/other.pem)"); check "foreign key" 401 "$c"
P=$(pl anna.test | b64)
c=$(call "$(printf '{"alg":"none","typ":"JWT"}' | b64).$P."); check "alg none" 401 "$c"
c=$(call "$(printf '{"alg":"HS256","typ":"JWT"}' | b64).$P.AAAA"); check "alg HS256" 401 "$c"
IFS=. read -r h _ s <<<"$T"; c=$(call "$h.$(pl boss.test | b64).$s"); check "payload swapped" 401 "$c"
c=$(call garbage); check "malformed" 401 "$c"
c=$(curl -s -o /dev/null -w '%{http_code}' "$U/App/user"); check "no credentials" 401 "$c"

# User type and teams from the sign-in groups (RoleUserProvider), in the container.
docker compose cp role-sync.php espocrm:/tmp/role-sync.php >/dev/null 2>&1
docker compose exec -T espocrm su www-data -s /bin/sh -c "php /tmp/role-sync.php" || fails=$((fails+1))
# role-sync.php put boss.test on oidcRoleKeepUserNames: no bearer sign-in either.
sleep 3  # the web server's opcache rereads data/config.php after 2 s
c=$(call "$(tok "$(pl boss.test)")"); check "bearer refused for a kept user name" 401 "$c"

[ "${KEEP:-0}" = 1 ] || docker compose down -v -t 5 >/dev/null 2>&1
rm -rf work
echo "failures: $fails"; exit $((fails > 0))
