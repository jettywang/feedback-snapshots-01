# Offline lab verification harness

These files are **not part of the gem** and are not used by the normal
`rake test` suite (which uses `megatest`). They exist so the change can be
verified inside the offline Linux lab image, which ships `minitest` but not
`megatest`.

- `megatest_shim.rb` — minimal `Megatest::Test` base backed by minitest.
- `run_unit.rb` / `run_unit_baseline.rb` — run the existing
  `test/unit` and `test/slow` suites against `/work/lib` or the pristine
  installed gem respectively.
- `test_soft_timeout_phases.rb`, `test_timeout_handler.rb` — unit tests for
  the pause/resume timeout clock and the three request phases.
- `test_integration.rb` — slow-upload digest, 408 on stall, process survival,
  phase titles and the mixed 16+16 workload.
- `test_edge_cases.rb` — chunked slow upload and that a hanging application
  is still killed by the soft timeout while the pool recovers.
- `test_fd_release.rb` — stresses stalled and large uploads to prove no fd or
  temporary-file descriptors leak.
- `bench_p95.rb` — short-request P95 under the mixed workload, comparable
  across the baseline gem and the patched library.
