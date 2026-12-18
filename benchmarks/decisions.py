"""Measure in-process, sequential, signed read decisions with a temporary SQLite file."""
import argparse
import json
import math
import platform
import sqlite3
import tempfile
import time

from awsp.engine import Engine
from awsp.sdk import verify_reply
from awsp.storage import Store
from examples.environment import Scenario, environment, uid


def run(count: int):
    if not 1 <= count <= 100000:
        raise ValueError("count must be in 1..100000")
    keys, policy = environment(int(time.time()), agent_rpm=count, origin_rpm=count)
    scenario = Scenario(keys, policy, uid())
    public = keys["service"].public_key()
    with tempfile.TemporaryDirectory() as directory:
        service = Engine(policy, Store(directory+"/bench.db"), keys["service"])
        for name, body in [("operator", scenario.trust(rpm=count)), ("alice", scenario.grant())]:
            message = scenario.signed(name, body)
            verify_reply(service.process(message), message, public, int(time.time()), service.policy_hash)
        elapsed = []
        start = time.perf_counter()
        for _ in range(count):
            before = time.perf_counter()
            cmd = scenario.execute(scenario.proposal("catalog"), source="web")
            message = scenario.signed("edge", cmd)
            verify_reply(service.process(message), message, public, int(time.time()), service.policy_hash)
            elapsed.append((time.perf_counter()-before)*1000)
        duration = time.perf_counter()-start
    elapsed.sort()
    def percentile(q):
        return round(elapsed[math.ceil(q*count)-1], 3)
    return dict(workload="serial signed read with receipt verification, local SQLite, no HTTP",
                python=platform.python_version(), sqlite=sqlite3.sqlite_version, decisions=count,
                seconds=round(duration, 4), decisions_per_second=round(count/duration, 2),
                p50_ms=percentile(.5), p95_ms=percentile(.95), p99_ms=percentile(.99))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=100)
    print(json.dumps(run(parser.parse_args().count), indent=2))
