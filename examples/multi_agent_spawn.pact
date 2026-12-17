// Multi-agent orchestration in pact with shared budget & sanitized data flow
agent Coordinator {
  cap fs.read("/workspace/invoices")
  budget calls <= 6, cost_usd <= 0.50

  fn process(doc: Json) -> Result {
    let raw = fs.read("/workspace/invoices/inv_205.json")
    let clean = validate("inv_205", "identifier")
    spawn LedgerWorker(clean)
    emit PipelineDone(clean)
    return clean
  }
}

agent LedgerWorker {
  cap db.write("ledger")
  budget calls <= 2

  fn process(payload: Json) -> Result {
    let row = db.write("ledger", payload)
    return row
  }
}
