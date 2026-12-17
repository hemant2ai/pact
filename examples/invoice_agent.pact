// Safe, capability-checked financial agent in pact
agent InvoiceHelper {
  cap fs.read("/workspace/invoices")
  cap pay.transfer("vendor-allowlist")
  budget calls <= 5, cost_usd <= 0.25

  fn process(doc: Json) -> Result {
    let raw = fs.read("/workspace/invoices/inv_104.json")
    require_human("Approve vendor payout above INR 5000") when doc.amount > 5000
    let tx = pay.transfer("vendor-allowlist", doc.amount)
    emit Audit(raw, tx)
    return tx
  }
}
