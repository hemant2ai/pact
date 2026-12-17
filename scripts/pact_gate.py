"""Autonomous quality, security, and 3-way parity verification gate for pact."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(cmd: list[str], cwd: Path = ROOT) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=180)
    ms = round((time.perf_counter() - t0) * 1000, 2)
    return proc.returncode, proc.stdout, proc.stderr, ms


def _find_cargo() -> str | None:
    found = shutil.which("cargo")
    if found:
        return found
    home_cargo = Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
    return str(home_cargo) if home_cargo.exists() else None


def run_all_gates() -> dict[str, object]:
    gates: list[dict[str, object]] = []

    # Gate 1: Python unit & adversarial tests
    rc, out, err, ms = _run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
    gates.append({"gate": "python_unittest", "passed": rc == 0, "ms": ms, "detail": (err or out).strip().splitlines()[-1] if (err or out).strip() else ""})

    # Gate 2: Browser JS 1:1 parity tests
    rc, out, err, ms = _run(["node", "tests/test_browser_parity.mjs"])
    gates.append({"gate": "browser_js_parity", "passed": rc == 0, "ms": ms, "detail": (out or err).strip()})

    # Gate 3: Rust compiler frontend tests (pact-rs)
    cargo = _find_cargo()
    if cargo:
        rc, out, err, ms = _run([cargo, "test"], cwd=ROOT / "pact-rs")
        gates.append({"gate": "rust_cargo_test", "passed": rc == 0, "ms": ms, "detail": "cargo test passed" if rc == 0 else err.strip()})
    else:
        gates.append({"gate": "rust_cargo_test", "passed": False, "ms": 0.0, "detail": "cargo not found"})

    # Gate 4: Reproducible security benchmark
    rc, out, err, ms = _run([sys.executable, "benchmarks/run_benchmark.py"])
    bench_ok = False
    bench_detail = err.strip()
    if rc == 0:
        data = json.loads(out)
        bench_ok = data.get("attack_block_rate") == "7/7" and data.get("benign_pass_rate") == "1/1"
        bench_detail = f"attacks={data.get('attack_block_rate')}, benign={data.get('benign_pass_rate')}"
    gates.append({"gate": "security_benchmark", "passed": bench_ok, "ms": ms, "detail": bench_detail})

    # Gate 5: CLI examples & IR emission
    cli = [sys.executable, "scripts/pact_cli.py"]
    ex_ok = True
    for safe_ex in ("examples/invoice_agent.pact", "examples/multi_agent_spawn.pact", "examples/finance_ops_demo.pact"):
        r, _, _, _ = _run([*cli, "check", safe_ex])
        if r != 0:
            ex_ok = False
    r_bad, _, _, _ = _run([*cli, "check", "examples/unsafe_exfiltrate.pact"])
    r_ir, out_ir, _, _ = _run([*cli, "check", "examples/invoice_agent.pact", "--emit-ir"])
    ir_ok = r_ir == 0 and '"ir_version": "0.3"' in out_ir
    gates.append({
        "gate": "cli_examples_and_ir",
        "passed": ex_ok and (r_bad != 0) and ir_ok,
        "ms": 0.0,
        "detail": f"safe_ok={ex_ok}, unsafe_blocked={r_bad != 0}, ir_ok={ir_ok}",
    })

    # Gate 6: Anti-bypass & honesty invariant scan
    checker_src = (ROOT / "pact" / "checker.py").read_text(encoding="utf-8")
    html_src = (ROOT / "index.html").read_text(encoding="utf-8")
    no_global_untaint = "tainted_vars -= gated_vars" not in checker_src
    no_fake_complete = "VERIFIED & COMPLETED" not in html_src
    docs_present = (ROOT / "docs" / "IMPLEMENTATION_STATUS.md").exists() and (ROOT / "docs" / "ROADMAP.md").exists()
    gates.append({
        "gate": "anti_bypass_and_honesty_audit",
        "passed": no_global_untaint and no_fake_complete and docs_present,
        "ms": 0.0,
        "detail": f"no_global_untaint={no_global_untaint}, no_fake_complete={no_fake_complete}, docs_present={docs_present}",
    })

    # Gate 7: Single-source policy & numeric cost-table parity across Python, JS, and Rust
    policy = json.loads((ROOT / "spec" / "pact_policy.json").read_text(encoding="utf-8"))
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from pact.checker import ESTIMATED_COST_MICRO_USD

    py_ok = ESTIMATED_COST_MICRO_USD == policy["estimated_cost_micro_usd"]
    js_rc, _, _, _ = _run(["node", "-e", (
        "import fs from 'node:fs'; import assert from 'node:assert/strict'; "
        "import { ESTIMATED_COST_MICRO_USD } from './web/pact_engine.js'; "
        "const p = JSON.parse(fs.readFileSync('./spec/pact_policy.json','utf8')); "
        "assert.deepEqual(ESTIMATED_COST_MICRO_USD, p.estimated_cost_micro_usd);"
    )])
    rs_ok = bool(cargo) and gates[2]["passed"]
    gates.append({
        "gate": "policy_spec_parity",
        "passed": py_ok and (js_rc == 0) and rs_ok,
        "ms": 0.0,
        "detail": f"categories={len(policy['estimated_cost_micro_usd'])}, py_ok={py_ok}, js_ok={js_rc == 0}, rs_ok={rs_ok}",
    })

    all_passed = all(bool(g["passed"]) for g in gates)
    return {"all_passed": all_passed, "gates": gates}


def main() -> None:
    report = run_all_gates()
    print(json.dumps(report, indent=2))
    if not report["all_passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
