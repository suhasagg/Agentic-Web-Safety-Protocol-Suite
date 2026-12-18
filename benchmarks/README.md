# Local decision benchmark

Run `python -m benchmarks.decisions --count 100` from the repository root. Each sample creates a signed agent proposal and gateway envelope, executes the decision against a temporary SQLite database and verifies the returned receipt and its audit event. The setup trust and grant commands are outside the measured loop. Every operation must succeed for the command to emit results.

One development run used CPython 3.12.16 and SQLite 3.55.0. The 100 sequential read decisions took 0.8324 seconds in total.

| Metric | Observed |
| --- | ---: |
| Decisions per second | 120.13 |
| p50 | 7.041 ms |
| p95 | 16.199 ms |
| p99 | 20.178 ms |

This small sample includes local file commits and Python signing. It excludes HTTP, TLS, PostgreSQL, gateway-to-merchant time and traffic from other clients. Filesystem, CPU scheduling, saturation and database contention can substantially change these numbers. Do not use this result as a service-level objective. Measure the complete deployment under representative load, especially the serialized database section.
