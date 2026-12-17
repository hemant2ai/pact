import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pact.checker import verify_agents  # noqa: E402
from pact.parser import parse  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
