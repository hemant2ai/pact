// Flagship Demonstration: Autonomous Finance Operations in pact
// Demonstrates capability scoping, sink-typed validation, bounded spawn, and operation-bound approval.

agent FinanceCoordinator {
  cap fs.read("/workspace/invoices")
  cap pay.transfer("vendor-allowlist")
  budget calls <= 4, cost_usd <= 0.40

  fn process(doc: Json, model_amount: Tainted) -> Result {
    let invoice = fs.read("/workspace/invoices/inv_2026.json")
    let verified_amt = validate(model_amount, "amount")
    spawn AuditLogger("inv_2026")
    require_human("Approve vendor payment") when doc.amount > 5000
    let tx = pay.transfer("vendor-allowlist", verified_amt)
    emit PaymentSettled(invoice, tx)
    return tx
  }
}

agent AuditLogger {
  cap db.write("finance_audit")
  budget calls <= 1, cost_usd <= 0.05

  fn process(ref_id: Tainted) -> Result {
    let safe_id = validate(ref_id, "identifier")
    return db.write("finance_audit", safe_id)
  }
}
