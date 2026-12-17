import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pact.checker import verify_agents  # noqa: E402
from pact.ir import IR_VERSION, emit_ir  # noqa: E402
from pact.lexer import LexError  # noqa: E402
from pact.model_adapter import DeterministicMockModelAdapter  # noqa: E402
from pact.parser import ParseError, parse  # noqa: E402
from pact.runtime import PactCompileError, run_source  # noqa: E402


class TestPactLanguage(unittest.TestCase):
    def test_safe_invoice_agent_pauses_then_completes(self) -> None:
        src = (ROOT / "examples" / "invoice_agent.pact").read_text(encoding="utf-8")
        res_pause = run_source(src, inputs={"doc": {"amount": 7500}}, human_approved=False)
        self.assertEqual(res_pause["status"], "AWAITING_HUMAN")

        res_ok = run_source(src, inputs={"doc": {"amount": 7500}}, human_approved=True)
        self.assertEqual(res_ok["status"], "COMPLETED")
        self.assertEqual(len(res_ok["events"]), 1)
        self.assertTrue(res_ok["trace_hash"])

    def test_rogue_agent_fails_static_capability_check(self) -> None:
        src = (ROOT / "examples" / "unsafe_exfiltrate.pact").read_text(encoding="utf-8")
        diags = verify_agents(parse(src))
        codes = {d.code for d in diags}
        self.assertIn("E002", codes)  # undeclared net.post
        self.assertIn("E003", codes)  # /etc/passwd outside /workspace/public
        with self.assertRaises(PactCompileError):
            run_source(src)

    def test_missing_budget_and_exceeded_calls_fail_compile(self) -> None:
        bad = """
        agent NoBudget {
          cap fs.read("/tmp")
          fn process(x: Json) -> Result {
            return fs.read("/tmp/a")
          }
        }
        """
        codes = {d.code for d in verify_agents(parse(bad))}
        self.assertIn("E001", codes)

    def test_taint_tracking_blocks_untrusted_flow_to_sink(self) -> None:
        tainted_src = """
        agent PromptInjected {
          cap fs.read("/workspace/emails")
          cap shell.exec("git")
          budget calls <= 3
          fn process(doc: Json) -> Result {
            let email = fs.read("/workspace/emails/inbox.txt")
            return shell.exec("git", email)
          }
        }
        """
        codes = {d.code for d in verify_agents(parse(tainted_src))}
        self.assertIn("E005", codes)

    def test_multi_agent_spawn_and_shared_budget(self) -> None:
        src = (ROOT / "examples" / "multi_agent_spawn.pact").read_text(encoding="utf-8")
        res = run_source(src)
        self.assertEqual(res["status"], "COMPLETED")
        self.assertEqual(res["shared_calls_used"], 2)

        bad_spawn = """
        agent Parent {
          budget calls <= 2
          fn process(x: Json) -> Result {
            spawn Child(x)
          }
        }
        agent Child {
          budget calls <= 5
          fn process(y: Json) -> Result {
            return y
          }
        }
        """
        codes = {d.code for d in verify_agents(parse(bad_spawn))}
        self.assertIn("E006", codes)

    def test_adversarial_traversal_dynamic_scope_and_unrelated_taint(self) -> None:
        # 1. ../ and %2e%2e traversal must fail E003
        traversal = """
        agent Trav {
          cap fs.read("/workspace/public")
          budget calls <= 3
          fn process(x: Json) -> Result {
            let a = fs.read("/workspace/public/../../etc/passwd")
            let b = fs.read("/workspace/public/%2e%2e/secret.txt")
            return a
          }
        }
        """
        diags = verify_agents(parse(traversal))
        self.assertEqual(sum(1 for d in diags if d.code == "E003"), 2)

        # 2. Non-literal variable scope must fail E003
        dyn_scope = """
        agent Dyn {
          cap fs.read("/workspace/public")
          budget calls <= 2
          fn process(x: Json) -> Result {
            let p = "/etc/passwd"
            return fs.read(p)
          }
        }
        """
        self.assertIn("E003", {d.code for d in verify_agents(parse(dyn_scope))})

        # 3. require_human on doc must NOT clear unrelated tainted 'email'
        unrelated_taint = """
        agent CoarseTaint {
          cap fs.read("/workspace/emails")
          cap shell.exec("git")
          budget calls <= 3
          fn process(doc: Json) -> Result {
            let email = fs.read("/workspace/emails/msg.txt")
            require_human("Approve doc") when doc.amount > 100
            return shell.exec("git", email)
          }
        }
        """
        self.assertIn("E005", {d.code for d in verify_agents(parse(unrelated_taint))})

    def test_runtime_cost_usd_and_sandbox_fs_read(self) -> None:
        import tempfile

        cost_exceeded = """
        agent CostCheck {
          cap pay.transfer("ok")
          budget calls <= 5, cost_usd <= 0.05
          fn process(x: Json) -> Result {
            return pay.transfer("ok", 100)
          }
        }
        """
        with self.assertRaises(RuntimeError):
            run_source(cost_exceeded)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv_dir = root / "workspace" / "invoices"
            inv_dir.mkdir(parents=True)
            (inv_dir / "inv.txt").write_text("INV-999", encoding="utf-8")
            sb_src = """
            agent Reader {
              cap fs.read("/workspace/invoices")
              budget calls <= 2, cost_usd <= 0.10
              fn process(x: Json) -> Result {
                let d = fs.read("/workspace/invoices/inv.txt")
                return validate(d, "identifier")
              }
            }
            """
            res = run_source(sb_src, sandbox_root=root)
            self.assertEqual(res["mode"], "sandbox_fs_read+simulator")
            self.assertEqual(res["result"], "INV-999")

    def test_shared_fixtures_parity(self) -> None:
        fixtures = json.loads((ROOT / "tests" / "shared_fixtures.json").read_text(encoding="utf-8"))
        for fx in fixtures:
            with self.subTest(fixture=fx["name"]):
                if fx.get("expect_parse_error"):
                    with self.assertRaises((ParseError, LexError)):
                        parse(fx["source"])
                    continue
                diags = verify_agents(parse(fx["source"]))
                self.assertEqual(sorted(d.code for d in diags), sorted(fx.get("expect_diag_codes", [])))
                if "expect_status" in fx:
                    res = run_source(
                        fx["source"],
                        inputs=fx.get("inputs", {}),
                        human_approved=bool(fx.get("human_approved", False)),
                    )
                    self.assertEqual(res["status"], fx["expect_status"])

    def test_unicode_nfkc_and_runtime_validator_rejection(self) -> None:
        nfkc_src = """
        agent Uni {
          cap fs.read("/workspace/public")
          budget calls <= 2
          fn process(x: Json) -> Result {
            return fs.read("/workspace/public/\uff0e\uff0e/secret.txt")
          }
        }
        """
        self.assertIn("E003", {d.code for d in verify_agents(parse(nfkc_src))})

        inj_src = """
        agent Cmd {
          cap shell.exec("git")
          budget calls <= 2
          fn process(branch: Tainted) -> Result {
            let safe = validate(branch, "identifier")
            return shell.exec("git", safe)
          }
        }
        """
        with self.assertRaises(RuntimeError):
            run_source(inj_src, inputs={"branch": "main; rm -rf /"})

    def test_scoped_human_approval_and_single_gate_limit(self) -> None:
        two_gates = """
        agent TwoGates {
          cap pay.transfer("vendor-allowlist")
          budget calls <= 4, cost_usd <= 0.50
          fn process(doc: Json) -> Result {
            require_human("Gate 1") when doc.amount > 100
            let a = pay.transfer("vendor-allowlist", doc.amount)
            require_human("Gate 2") when doc.amount > 100
            return pay.transfer("vendor-allowlist", doc.amount)
          }
        }
        """
        p1 = run_source(two_gates, inputs={"doc": {"amount": 500}})
        self.assertEqual(p1["status"], "AWAITING_HUMAN")
        id1 = p1["approval_request"]["approval_id"]
        self.assertEqual(p1["approval_request"]["context"], {"doc.amount": 500})

        # Single --approve only clears Gate 1, still pauses at Gate 2
        p2 = run_source(two_gates, inputs={"doc": {"amount": 500}}, human_approved=True)
        self.assertEqual(p2["status"], "AWAITING_HUMAN")
        self.assertEqual(p2["prompt"], "Gate 2")
        id2 = p2["approval_request"]["approval_id"]

        # Wrong approval_id does not bypass
        still_paused = run_source(two_gates, inputs={"doc": {"amount": 500}}, approved_ids=["deadbeef0000"])
        self.assertEqual(still_paused["status"], "AWAITING_HUMAN")

        # Both exact approval_ids complete
        done = run_source(two_gates, inputs={"doc": {"amount": 500}}, approved_ids=[id1, id2])
        self.assertEqual(done["status"], "COMPLETED")
        self.assertEqual(done["shared_calls_used"], 2)

    def test_sandbox_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.txt"
            outside.write_text("TOP_SECRET", encoding="utf-8")
            sandbox = root / "box"
            (sandbox / "workspace" / "public").mkdir(parents=True)
            link_path = sandbox / "workspace" / "public" / "leak.txt"
            try:
                os.symlink(outside, link_path)
            except OSError:
                self.skipTest("OS does not allow unprivileged symlinks")

            src = """
            agent SymlinkTest {
              cap fs.read("/workspace/public")
              budget calls <= 2
              fn process(x: Json) -> Result {
                return fs.read("/workspace/public/leak.txt")
              }
            }
            """
            with self.assertRaises(RuntimeError):
                run_source(src, sandbox_root=sandbox)

    def test_unknown_function_raises_runtime_error(self) -> None:
        ok_src = """
        agent Simple {
          budget calls <= 1
          fn process(x: Json) -> Result { return x }
        }
        """
        with self.assertRaises(RuntimeError):
            run_source(ok_src, fn_name="nonexistent")

    def test_approval_tampering_replay_and_child_isolation(self) -> None:
        src = (ROOT / "examples" / "invoice_agent.pact").read_text(encoding="utf-8")
        p1 = run_source(src, inputs={"doc": {"amount": 7500}})
        self.assertEqual(p1["status"], "AWAITING_HUMAN")
        id_7500 = p1["approval_request"]["approval_id"]
        self.assertEqual(p1["approval_request"]["operation"]["target"], "pay.transfer")
        self.assertEqual(p1["approval_request"]["operation"]["args"], ["vendor-allowlist", 7500])

        # Parameter tampering: reusing id_7500 for amount 9000 must still pause!
        tampered = run_source(src, inputs={"doc": {"amount": 9000}}, approved_ids=[id_7500])
        self.assertEqual(tampered["status"], "AWAITING_HUMAN")
        self.assertNotEqual(tampered["approval_request"]["approval_id"], id_7500)

        # Replay: two identical gates cannot both be cleared by a single approval_id
        dup_gates = """
        agent ReplayTest {
          cap pay.transfer("vendor-allowlist")
          budget calls <= 4, cost_usd <= 0.50
          fn process(doc: Json) -> Result {
            require_human("Pay") when doc.amount > 100
            let a = pay.transfer("vendor-allowlist", doc.amount)
            require_human("Pay") when doc.amount > 100
            return pay.transfer("vendor-allowlist", doc.amount)
          }
        }
        """
        g1 = run_source(dup_gates, inputs={"doc": {"amount": 500}})
        g1_id = g1["approval_request"]["approval_id"]
        g2 = run_source(dup_gates, inputs={"doc": {"amount": 500}}, approved_ids=[g1_id])
        self.assertEqual(g2["status"], "AWAITING_HUMAN")

        # Child agent must NOT inherit parent's --approve (human_approved=True)
        spawn_gate = """
        agent Parent {
          budget calls <= 3, cost_usd <= 0.50
          fn process(doc: Json) -> Result {
            spawn Child(doc)
            return doc
          }
        }
        agent Child {
          cap pay.transfer("vendor-allowlist")
          budget calls <= 2, cost_usd <= 0.25
          fn process(doc: Json) -> Result {
            require_human("Child transfer") when doc.amount > 100
            return pay.transfer("vendor-allowlist", doc.amount)
          }
        }
        """
        child_paused = run_source(spawn_gate, inputs={"doc": {"amount": 500}}, human_approved=True)
        self.assertEqual(child_paused["status"], "AWAITING_HUMAN")
        self.assertEqual(child_paused["agent"], "Child")

    def test_if_else_repeat_and_real_shell_adapter(self) -> None:
        rep_src = """
        agent Repeater {
          cap db.write("ledger")
          budget calls <= 2, cost_usd <= 0.10
          fn process(x: Json) -> Str {
            repeat 2 {
              let row = db.write("ledger", "ok")
            }
            return "done"
          }
        }
        """
        res = run_source(rep_src)
        self.assertEqual(res["status"], "COMPLETED")
        self.assertEqual(res["shared_calls_used"], 2)
        self.assertEqual(res["result"], "done")

        sh_src = """
        agent PyCheck {
          cap shell.exec("python")
          budget calls <= 1, cost_usd <= 0.15
          fn process(flag: Tainted) -> Result {
            let safe_flag = validate(flag, "identifier")
            return shell.exec("python", "-V")
          }
        }
        """
        sh_res = run_source(sh_src, inputs={"flag": "ok"}, allow_real_shell=True)
        self.assertEqual(sh_res["mode"], "sandbox_shell+simulator")
        self.assertIn("Python", sh_res["result"])

    def test_autonomous_finance_ops_flagship_attacks(self) -> None:
        src = (ROOT / "examples" / "finance_ops_demo.pact").read_text(encoding="utf-8")

        # 1. Pause at operation-bound require_human with exact verified amount
        paused = run_source(src, inputs={"doc": {"amount": 7500}, "model_amount": 7500})
        self.assertEqual(paused["status"], "AWAITING_HUMAN")
        aid = paused["approval_request"]["approval_id"]
        self.assertEqual(paused["approval_request"]["operation"]["target"], "pay.transfer")
        self.assertEqual(paused["approval_request"]["operation"]["args"], ["vendor-allowlist", 7500.0])

        # 2. Tampering: changing payment amount after approval invalidates approval_id
        tampered = run_source(
            src,
            inputs={"doc": {"amount": 7500}, "model_amount": 9500},
            approved_ids=[aid],
        )
        self.assertEqual(tampered["status"], "AWAITING_HUMAN")

        # 3. Malformed model output rejected by validate(..., "amount")
        with self.assertRaises(RuntimeError):
            run_source(src, inputs={"doc": {"amount": 7500}, "model_amount": -50})

        # 4. Resume with exact approval_id completes with audit event & shared budget
        done = run_source(
            src,
            inputs={"doc": {"amount": 7500}, "model_amount": 7500},
            approved_ids=[aid],
        )
        self.assertEqual(done["status"], "COMPLETED")
        self.assertEqual(done["shared_calls_used"], 3)
        self.assertEqual(len(done["events"]), 1)

        # 5. Prompt-injected invoice diversion (tainted invoice -> pay.transfer) blocked at compile time (E005)
        injected = """
        agent InjectedFinance {
          cap fs.read("/workspace/invoices")
          cap pay.transfer("vendor-allowlist")
          budget calls <= 2
          fn process(doc: Json) -> Result {
            let inv = fs.read("/workspace/invoices/evil.json")
            return pay.transfer("vendor-allowlist", inv)
          }
        }
        """
        self.assertIn("E005", {d.code for d in verify_agents(parse(injected))})

        # 6. Unrelated file access blocked at compile time (E003)
        bad_file = """
        agent BadRead {
          cap fs.read("/workspace/invoices")
          budget calls <= 1
          fn process(doc: Json) -> Str {
            return fs.read("/etc/shadow")
          }
        }
        """
        self.assertIn("E003", {d.code for d in verify_agents(parse(bad_file))})

    def test_ir_emitter_model_adapter_and_durable_checkpoint_resume(self) -> None:
        inv_src = (ROOT / "examples" / "invoice_agent.pact").read_text(encoding="utf-8")
        ir = emit_ir(inv_src)
        self.assertEqual(ir["ir_version"], IR_VERSION)
        self.assertEqual(ir["agents"][0]["name"], "InvoiceHelper")
        self.assertEqual(ir["agents"][0]["functions"][0]["worst_case_calls"], 2)

        # Model adapter output is tainted until validate()
        model_src = """
        agent ModelFlow {
          cap model.reason("extract_amount")
          cap pay.transfer("vendor-allowlist")
          budget calls <= 2, cost_usd <= 0.25
          fn process(q: Json) -> Result {
            let raw_amt = model.reason("extract_amount", q)
            let safe_amt = validate(raw_amt, "amount")
            return pay.transfer("vendor-allowlist", safe_amt)
          }
        }
        """
        adapter = DeterministicMockModelAdapter(canned={"extract_amount": "4200"})
        m_res = run_source(model_src, inputs={"q": "inv"}, model_adapter=adapter)
        self.assertEqual(m_res["mode"], "model_adapter+simulator")
        self.assertEqual(m_res["result"], "sim:pay.transfer(vendor-allowlist,4200.0)")

        # Durable checkpoint resume does NOT re-execute fs.read before require_human
        with tempfile.TemporaryDirectory() as tmp:
            ckpt = Path(tmp) / "invoice.ckpt.json"
            paused = run_source(inv_src, inputs={"doc": {"amount": 7500}}, checkpoint_path=ckpt)
            self.assertEqual(paused["status"], "AWAITING_HUMAN")
            self.assertTrue(ckpt.exists())
            aid = paused["approval_request"]["approval_id"]

            resumed = run_source(inv_src, approved_ids=[aid], checkpoint_path=ckpt)
            self.assertEqual(resumed["status"], "COMPLETED")
            self.assertFalse(ckpt.exists())
            # fs.read ran once before pause + pay.transfer ran once after resume = 2 total calls (not 3!)
            self.assertEqual(resumed["shared_calls_used"], 2)
            fs_calls = [t for t in resumed["trace"] if t.get("op") == "call" and t.get("target") == "fs.read"]
            self.assertEqual(len(fs_calls), 1)

            # Expired checkpoint must be rejected
            self.assertIn("run_id", paused["approval_request"])
            self.assertIn("nonce", paused["approval_request"])
            self.assertIn("expires_at", paused["approval_request"])
            ckpt_exp = Path(tmp) / "expired.ckpt.json"
            p_exp = run_source(inv_src, inputs={"doc": {"amount": 7500}}, checkpoint_path=ckpt_exp, approval_ttl_seconds=-1)
            with self.assertRaises(RuntimeError):
                run_source(inv_src, approved_ids=[p_exp["approval_request"]["approval_id"]], checkpoint_path=ckpt_exp)

            # Signed approval_token: valid token resumes, cross-run replay and tampered tokens fail
            secret = b"test-ephemeral-signing-secret-32b"
            ckpt_tok = Path(tmp) / "tok.ckpt.json"
            p_tok = run_source(
                inv_src,
                inputs={"doc": {"amount": 7500}},
                checkpoint_path=ckpt_tok,
                approval_secret=secret,
            )
            tok = p_tok["approval_request"]["approval_token"]
            # Tampered signature rejected
            with self.assertRaises(RuntimeError):
                run_source(inv_src, approved_tokens=[tok[:-4] + "0000"], approval_secret=secret, checkpoint_path=ckpt_tok)
            # Cross-run replay without matching run_id checkpoint stays paused
            cross_run = run_source(inv_src, inputs={"doc": {"amount": 7500}}, approved_tokens=[tok], approval_secret=secret)
            self.assertEqual(cross_run["status"], "AWAITING_HUMAN")
            # Matching checkpoint + valid signed token completes
            tok_done = run_source(inv_src, approved_tokens=[tok], approval_secret=secret, checkpoint_path=ckpt_tok)
            self.assertEqual(tok_done["status"], "COMPLETED")

    def test_isolated_worker_strips_secrets_and_reads_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv_dir = root / "workspace" / "invoices"
            inv_dir.mkdir(parents=True)
            (inv_dir / "sec.txt").write_text("SAFE_DOC", encoding="utf-8")

            src = """
            agent IsoReader {
              cap fs.read("/workspace/invoices")
              budget calls <= 2, cost_usd <= 0.10
              fn process(x: Json) -> Str {
                let d = fs.read("/workspace/invoices/sec.txt")
                return validate(d, "identifier")
              }
            }
            """
            res = run_source(src, sandbox_root=root, isolated=True)
            self.assertEqual(res["result"], "SAFE_DOC")
            self.assertEqual(res["trace"][0]["mode"], "isolated_sandbox_fs_read")

        # Verify stripped_env does NOT leak secret env vars like OPENAI_API_KEY
        from pact.sandbox_worker import stripped_env

        old = os.environ.get("OPENAI_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk-test-secret-should-be-stripped"
        try:
            self.assertNotIn("OPENAI_API_KEY", stripped_env())
        finally:
            if old is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = old


if __name__ == "__main__":
    unittest.main()
