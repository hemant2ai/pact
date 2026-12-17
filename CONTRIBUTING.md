# Contributing to `pact`

1. Fork the repository and create a feature branch.
2. Keep changes small and add both positive and negative (adversarial) tests.
3. Run all verification suites before opening a PR:
   ```bash
   python -m unittest discover -s tests -v
   node tests/test_browser_parity.mjs
   python benchmarks/run_benchmark.py
   cd pact-rs && cargo test
   ```
4. Never claim simulated behavior as real OS/network execution.
