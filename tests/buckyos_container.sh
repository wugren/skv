#!/usr/bin/env bash
# T-02. Requires local Linux Docker and permission to join test network namespaces.
# This checks the packaged image and synthetic App bootstrap, not a Zone installation.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ -n ${SKV_DOCKER_ENV:-} ]]; then
    source "$SKV_DOCKER_ENV"
fi
image=ghcr.io/wugren/skv-server:latest
package=${SKV_PIKG:-.harness/artifacts/062/skv-0.1.0-skvtest.pikg}
test -s "$package"
digest=$(docker image inspect --format '{{.Id}}' "$image")

# Read the actual Docker payload without unpacking files or replacing local tags.
python3 -I - "$package" "$digest" "$image" <<'PY'
import hashlib, io, json, sys, tarfile, zipfile

path, digest, image = sys.argv[1:]
def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

with zipfile.ZipFile(path) as package:
    app = json.loads(package.read("APPDOC.json"))
    assert app["did"] == "did:bns:skv.skvtest"
    ref = app["pkg_list"]["amd64_docker_image"]
    assert ref["docker_image_digest"] == digest and ref["docker_image_name"] == image
    endpoint = app["service_config_tips"]["service_endpoints"]["www"]
    assert endpoint["inner_port"] == 8080 and endpoint["expose"]["allow_guest"] is True
    [payload] = json.loads(package.read("PACKAGE_META.json"))["content_index"].values()
    data = package.read(payload["path"])
    assert sha(data) == payload["digest"]

with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
    [entry] = json.load(archive.extractfile("manifest.json"))
    config = archive.extractfile(entry["Config"]).read()
    assert sha(config) == digest
    document = json.loads(config)
    assert (document["os"], document["architecture"]) == ("linux", "amd64")
    settings = document["config"]
    assert settings["Entrypoint"] == ["/usr/local/bin/skv-server"]
    assert not settings.get("Cmd")
    assert settings["User"] == "10001:10001"
    assert "8080/tcp" in settings["ExposedPorts"]
    assert "SKV_CONTAINER=1" in settings["Env"]
    assert all(value.split("=", 1)[0] in ("PATH", "SKV_CONTAINER") for value in settings["Env"])
    assert b"BUCKYOS_APP_TOKEN=" not in config
    paths = set()
    # Ubuntu 24.04 has one base layer. Inspect every subsequent layer, including
    # files that would otherwise be hidden by a delete in a later layer.
    for index, (name, expected) in enumerate(zip(entry["Layers"], document["rootfs"]["diff_ids"], strict=True)):
        layer = archive.extractfile(name).read()
        assert sha(layer) == expected
        with tarfile.open(fileobj=io.BytesIO(layer)) as contents:
            for item in contents:
                if item.isdir():
                    continue
                filename = item.name.removeprefix("./")
                assert not filename.endswith((".sqlite3", ".skv", "admin-signing.der", "config.yaml"))
                if index:
                    assert item.isfile()
                    paths.add(filename)
    assert paths == {"usr/local/bin/skv-server"}, paths
print("Verified PIKG Docker payload", digest)
PY

umask 077
work=$(mktemp -d)
containers=()
fixture=
cleanup() {
    if [[ -n $fixture ]]; then
        kill "$fixture" 2>/dev/null || true
        wait "$fixture" 2>/dev/null || true
    fi
    for ((i=${#containers[@]}-1; i>=0; i--)); do
        docker rm -f "${containers[i]}" >/dev/null || true
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
start() {
    current=$(docker run --pull never -d "$@")
    containers+=("$current")
    [[ $(docker inspect -f '{{.Image}}' "$current") == "$digest" ]]
    [[ $(docker inspect -f '{{len .HostConfig.PortBindings}}' "$current") == 0 ]]
    pid=$(docker inspect -f '{{.State.Pid}}' "$current")
    [[ $pid -gt 0 && $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/self/ns/net)" ]]
    [[ $(awk -F: 'NR>2 {gsub(/ /,"",$1);print $1}' "/proc/$pid/net/dev") == lo ]]
}
check_mode() {
    local result
    for attempt in {1..100}; do
        if result=$(nsenter -t "$pid" -n curl --noproxy '*' -fs --max-time 1 \
            http://127.0.0.1:8080/account/auth_config); then
            python3 -I -c 'import json,sys; assert json.loads(sys.argv[1]) == json.loads(sys.argv[2])' "$result" "$1"
            echo "Container $digest returned $result on isolated loopback"
            return
        fi
        [[ $(docker inspect -f '{{.State.Running}}' "$current") == true ]] || break
        sleep 0.1
    done
    echo "No auth_config response for $1" >&2
    return 1
}

mkdir "$work/local" "$work/app"
cat > "$work/local/config.yaml" <<'YAML'
account: {username: synthetic, password: only-for-local-container-test}
login_rate_limit: {window_seconds: 60, max_attempts: 5}
YAML
chown 10001:10001 "$work/local" "$work/local/config.yaml" "$work/app"
start --network none -v "$work/local:/data" "$digest" --config /data/config.yaml
check_mode '{"mode":"local"}'

start --network none --entrypoint /bin/sleep "$digest" 180
holder=$current
nsenter -t "$pid" -n python3 -I - "$work/ready" <<'PY' &
import base64, http.server, json, pathlib, sys, time

app = "skv.skvtest.bns.did"
instance = app + "@alice"
target = {"kind": "app", "app_instance_id": instance}
claims = dict(iss="verify-hub", zone="did:web:zone.test", token_use="session", target_kind="app",
              appid=app, app_instance_id=instance, app_owner_user_id="alice", sub="alice",
              principal_kind="app", exp=int(time.time()) + 180)
token = "test." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".test"

class Hub(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert self.path == "/kapi/verify-hub" and len(request["sys"]) == 1
        if request["method"] == "login_by_jwt":
            assert request["params"] == dict(type="jwt", jwt="fixture-only", target=target)
            result = {"session_token": token, "refresh_token": "fixture-refresh"}
        else:
            assert request["method"] == "verify_token"
            assert request["params"] == dict(session_token=token, expected_target=target)
            result = True
        body = json.dumps({"sys": request["sys"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

with http.server.HTTPServer(("127.0.0.1", 3180), Hub) as server:
    pathlib.Path(sys.argv[1]).touch()
    server.serve_forever()
PY
fixture=$!
for attempt in {1..100}; do
    [[ -f $work/ready ]] && break
    kill -0 "$fixture"
    sleep 0.05
done
test -f "$work/ready"
start --network "container:$holder" -v "$work/app:/data" \
    -e BUCKYOS_APP_DID=did:bns:skv.skvtest -e BUCKYOS_APP_ID=skv.skvtest.bns.did \
    -e BUCKYOS_APP_INSTANCE_ID=skv.skvtest.bns.did@alice -e BUCKYOS_OWNER_USER_ID=alice \
    -e BUCKYOS_APP_TOKEN=fixture-only -e BUCKYOS_HOST_GATEWAY=127.0.0.1 -e BUCKYOS_DATA_DIR=/data \
    -e 'BUCKYOS_ZONE_CONFIG={"zone_document":"{\"id\":\"did:web:zone.test\",\"hostname\":\"zone.test\"}"}' \
    "$digest"
check_mode '{"mode":"buckyos","app_id":"skv.skvtest.bns.did"}'
test -s "$work/app/users/.instance"
test ! -e "$work/app/config.yaml.sqlite3"
test -s "$work/app/admin-signing.der"
test ! -e "$work/app/vault/vault.skv"
