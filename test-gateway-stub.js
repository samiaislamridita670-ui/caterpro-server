/**
 * Local SSLCommerz stand-in used ONLY by test-api.js to exercise the payment
 * verification plumbing when real sandbox credentials are absent.
 *
 * It mimics the two gateway endpoints CaterPro talks to:
 *   POST /gwprocess/v4/api.php                    -> session initialization
 *   ANY  /validator/api/validationserverAPI.php   -> transaction validation
 *
 * val_id conventions interpreted by the validator:
 *   VALID-<tranId>       -> { status: "VALID",  amount: stored amount, BDT }
 *   MISMATCH-<tranId>    -> { status: "VALID",  amount: stored amount + 1 }
 *   FAIL-<tranId>        -> { status: "FAILED" }
 *   CURRENCY-<tranId>    -> { status: "VALID",  correct amount, currency USD }
 *   WRONGTRAN-<tranId>   -> { status: "VALID",  correct amount, foreign tran_id
 *                                              (replay of another transaction)
 *
 * This is a test double - it is never used unless SSLCOMMERZ_BASE_URL points
 * at it (set only while running the test suite).
 */
const http = require("http");

const PORT = Number(process.env.STUB_PORT || 5099);
const amounts = new Map(); // tran_id -> total_amount

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => { data += chunk; });
    req.on("end", () => resolve(data));
  });
}

function parseForm(raw) {
  const out = {};
  for (const [key, value] of new URLSearchParams(raw)) out[key] = value;
  return out;
}

function json(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const raw = req.method === "POST" ? await readBody(req) : "";
  const params = { ...Object.fromEntries(url.searchParams), ...parseForm(raw) };

  // ---- Payment session initialization ----
  if (url.pathname === "/gwprocess/v4/api.php") {
    const { tran_id, total_amount, store_id, store_passwd } = params;
    if (!tran_id || !total_amount || !store_id || !store_passwd) {
      return json(res, 400, { status: "ERROR", failedreason: "Missing required parameters" });
    }
    amounts.set(tran_id, Number(total_amount));
    return json(res, 200, {
      status: "SUCCESS",
      sessionkey: `stub-${tran_id}`,
      tran_id,
      GatewayPageURL: `http://localhost:${PORT}/paypage?tran_id=${encodeURIComponent(tran_id)}`
    });
  }

  // ---- Transaction validation (server-to-server) ----
  if (url.pathname === "/validator/api/validationserverAPI.php") {
    const valId = String(params.val_id || "");
    const match = valId.match(/^(VALID|MISMATCH|FAIL|CURRENCY|WRONGTRAN)-(.+)$/);
    if (!match) return json(res, 200, { status: "FAILED", error: "Unknown val_id" });

    const [, kind, tranId] = match;
    const amount = amounts.get(tranId);
    if (amount === undefined) {
      return json(res, 200, { status: "FAILED", error: "Unknown transaction" });
    }
    if (kind === "FAIL") {
      return json(res, 200, {
        status: "FAILED",
        tran_id: tranId,
        error: "Validation failed (stub)"
      });
    }
    return json(res, 200, {
      status: "VALID",
      // WRONGTRAN simulates a val_id belonging to a different transaction
      tran_id: kind === "WRONGTRAN" ? `SOMEONE-ELSE-${tranId}` : tranId,
      amount: kind === "MISMATCH" ? amount + 1 : amount,
      currency: kind === "CURRENCY" ? "USD" : "BDT",
      bank_tran_id: `BANK${tranId}`,
      cardType: "VISA",
      bank_name: "Stub Test Bank",
      val_id: valId
    });
  }

  // ---- Fake hosted payment page (what the browser would be sent to) ----
  if (url.pathname === "/paypage") {
    res.writeHead(200, { "Content-Type": "text/html" });
    return res.end("<!doctype html><title>Stub Gateway</title><p>Sandbox payment page (test stub).</p>");
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ status: "ERROR", failedreason: "Not found" }));
});

server.listen(PORT, () => {
  console.log(`SSLCommerz test stub listening on http://localhost:${PORT}`);
});
