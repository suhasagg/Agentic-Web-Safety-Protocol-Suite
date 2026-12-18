# Validation record

The following checks were run on the initial AWSP/1 implementation in a local test workspace. The results apply only to the tested environment.

| Check | Result | Reproduce |
| --- | --- | --- |
| Python and SQLite | 94 tests passed with CPython 3.12.16 and SQLite 3.55.0 | `python -m unittest discover -v` |
| TypeScript | Three Node 24.24.0 tests passed, including byte-identical signing against Python | `node --test sdks/typescript/index.test.ts` |
| HTTP | A Uvicorn process on loopback accepted signed trust, grant, execution and revocation. A later request was denied. | `python -m tools.http_smoke` |
| HTTPS | Three local TLS tests passed, including body and order binding, hostname mismatch and redirect rejection. Included in the 94 tests. | `python -m unittest tests.test_tls -v` |
| Portable contract | Generated schemas and fixtures matched the repository. The three schemas also passed Draft 2020-12 validation against their examples. | `python -m tools.export_spec --check` |
| Packaging | Built the wheel, checked its archive integrity, and verified inclusion of all runtime Python modules. | `python -m pip wheel . --no-deps --no-build-isolation -w dist` |
| Example | One simulated delivery, replay denied, subsequent grant use denied, six chained records verified. | `python -m examples.demo` |
| Benchmark | 100 signed read decisions with local persistence. See [method and results](../benchmarks/README.md). | `python -m benchmarks.decisions --count 100` |

## Concurrency observations

The [atomicity suite](../tests/test_storage.py) races requests over four independent service instances using the same database. Fifteen orders of 100,000 minor units under a 500,000-unit grant produced five reservations and ten budget denials. Ten requests for one order ID yielded one reservation. Twelve read requests against a three-per-minute pair limit yielded three admissions. An injected audit append failure left the balance, order and traffic tables unchanged.

## Additional release checks

Run the Go client suite, PostgreSQL suite and container build in an environment with those dependencies before release. The workflow defines these checks. Do not infer a pass from the workflow file. Local integration tests used synthetic credentials and a loopback merchant. Real provider signatures, payment settlement, production network controls, disaster recovery and independent security review require separate validation in the deployment environment.
