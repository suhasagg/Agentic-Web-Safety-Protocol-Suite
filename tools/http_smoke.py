"""Drive a real Uvicorn listener on loopback using temporary identities and state."""
import http.client
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from awsp.models import Revoke
from awsp.sdk import Client
from awsp.wire import digest, encode
from awsp.errors import Denied
from examples.environment import Scenario, environment, uid


def main():
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        keys, policy = environment(int(time.time()))
        scenario = Scenario(keys, policy, uid())
        path = Path(tmp)
        (path/"policy.json").write_bytes(encode(policy))
        key = path/"service.seed"
        key.touch(mode=0o600)
        key.write_bytes(keys["service"].private_bytes_raw())
        env = dict(os.environ, AWSP_DATABASE=str(path/"state.db"), AWSP_SEED=str(key),
                   AWSP_POLICY=str(path/"policy.json"))
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "awsp.server:factory",
                                 "--factory", "--fd", str(sock.fileno()), "--no-access-log"],
                                pass_fds=[sock.fileno()], env=env)

        def send_http(body=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                if body is None:
                    conn.request("GET", "/readyz")
                else:
                    conn.request("POST", "/v1/commands", body, {"Content-Type": "application/json"})
                response = conn.getresponse()
                if response.status != 200:
                    raise RuntimeError(f"unexpected HTTP status {response.status}")
                return response.read()
            finally:
                conn.close()

        def client(role):
            return Client(policy.audience, keys[role], keys["service"].public_key(), send_http,
                          digest(policy))

        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError("server stopped")
                try:
                    send_http()
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("startup timeout")
            client("operator").issue(scenario.trust())
            client("alice").issue(scenario.grant())
            client("edge").issue(scenario.execute())
            client("alice").issue(Revoke(kind="revoke", target="grant", identifier=scenario.grant_id))
            try:
                client("edge").issue(scenario.execute())
            except Denied as exc:
                if exc.code != "revoked_grant":
                    raise
            else:
                raise RuntimeError("revocation was ineffective")
            print("HTTP smoke passed")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
