# Native mining pool · Build 23

The Rust `oth` executable can run an authenticated mining pool on one computer without Node.js. It verifies a local validator's chain, assigns disjoint work to registered workers, checks submitted shares and prepares a claim and full payout for the operator's approval. It has no wallet key and cannot sign either transaction.

This is a development coordinator for a disposable Devnet. It uses memory for outstanding assignments, credit and the latest receipt. Stop only after recording each confirmed settlement. Restarting discards open work and its accounting. Use one coordinator per dedicated claimant, keep it on loopback and do not accept deposits. The existing persistent TypeScript coordinator and its worker API are separate. The native coordinator shares their public work ticket and solution packet formats.

## Prepare identities

1. Start a four- or seven-seat native cluster. Save the independently authenticated **genesis** hash and one **validator RPC port**. The roster commitment passed to `oth cluster serve` is a different value. A read-only gateway cannot submit the mining claim.
2. Create a fresh Suite 04 wallet for the pool. Keep the direct signing keys offline. Use a non-treasury address with zero spendable balance. Keep payout addresses distinct from the claimant and validate their mixed-case checksums.
3. In a private directory outside your checkout, create a new token file for each role. On Windows restrict the directory to your user before creating credentials. Each command writes a new 32-byte random capability as 64 lowercase hex characters and prints only its SHA-256 digest. A file that already exists is rejected.

```powershell
$operatorDigest = oth pool credential .\operator.token
$workerDigest = oth pool credential .\cpu.token
```

4. Create `pool.json` encoded as UTF-8 without a byte-order mark. Replace all placeholders. Hashes are over the exact ASCII token text without a newline. Only the digests belong in this file. Protect its integrity. The payout address and share target come from this file, never from a submitted packet.

```json
{
  "format": "OTH-NATIVE-POOL-1",
  "genesis": "<64 lowercase hex digits>",
  "from": "<dedicated claimant address>",
  "operatorSha256": "<operator digest>",
  "workers": [
    {
      "name": "cpu",
      "tokenSha256": "<worker digest>",
      "payout": "<worker payout address>",
      "shareBits": 14
    }
  ]
}
```

The pool permits 1–64 workers. Names must be 1–32 ASCII letters, digits, hyphens or underscores. Every name and credential must be unique. Multiple workers can earn units for the same payout address. Changing the roster requires a new session. To revoke a capability, stop the service and replace its credential digest before restarting.

## Start and request work

```powershell
$pin = (Get-Content -LiteralPath .\pool.json -Raw | ConvertFrom-Json).genesis
oth pool serve $pin 22010 19854 .\pool.json
```

Replace `22010` with your actual native validator RPC port. The second port is the listening port. Use `0` for an ephemeral listener and read the chosen port from the ready record. The server binds to `127.0.0.1` after validating the pinned genesis and replaying the source. It serializes requests to keep each ticket and settlement under one owner.

In a second PowerShell 7 terminal, set the loopback URL to match your listener. Keep the token out of process arguments, logs and source control.

```powershell
$uri = 'http://127.0.0.1:19854/rpc'
$worker = @{ Authorization = 'Bearer ' + (Get-Content -LiteralPath .\cpu.token -Raw) }
function Invoke-LocalPool($credential, $packet) {
    $payload = $packet | ConvertTo-Json -Depth 16 -Compress
    (Invoke-RestMethod -Uri $uri -Method Post -NoProxy -MaximumRedirection 0 `
      -Headers $credential -ContentType 'application/json' -Body $payload).result
}

$status = Invoke-LocalPool $worker @{ method = 'status' }
if ($status.canIssue) {
    $ticket = Invoke-LocalPool $worker @{ method = 'job' }
    $ticket | ConvertTo-Json -Compress | Set-Content -LiteralPath .\work.json -Encoding utf8NoBOM
    $packet = oth proof .\work.json 2 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Could not solve work ticket' }
    Invoke-LocalPool $worker @{ method = 'submit'; packet = $packet }
}
```

Each ticket covers 65,536 consecutive candidates. An outstanding ticket is returned again if a worker repeats `job`. The service validates the round, assigned range, share target, strict ascending candidate order and network solution. It accepts at most 256 submitted candidates. A second copy of that worker's most recent accepted packet returns the same acknowledgement without adding credit. An accepted network solution closes assignments for everyone. Repeat while `status.canIssue` is true. A share alone earns no on-chain currency.

| Method | Role | Input and result |
|---|---|---|
| `status` | Both | Verified head, source port, round, epoch, difficulty, available reward, next unlock, applicable workers, credit, latest settlement and reconciliation flag |
| `job` | Worker | Returns one `OTH-POOL-1` or `OTH-POOL-2` ticket |
| `submit` | Worker | Pass `packet` containing exactly `round`, `start`, `shares`. Returns credited share count, work units and solution if found |
| `orders` | Operator | Returns the tip, reward and two unsigned `OTH-REQUEST-1` wallet orders |
| `settle` | Operator | Pass the reviewed `tip` and both signed `transactions` in claim-then-payout order. Returns a verified receipt on confirmation |

Use HTTP/1.1 POST `/rpc` with JSON, content length and an `Authorization: Bearer <token>` header. No forwarding proxies, browser origins, redirects, WebSockets or public exposure. Requests use the method objects above with a 160 KiB body limit. HTTP 403 indicates missing or invalid credentials. HTTP 400 includes stale, mistyped and role-inappropriate requests. Inspect `status` before requesting new work. A new epoch, difficulty or claimant nonce invalidates open assignments.

## Review and settle

In the operator's private session use the same `Invoke-LocalPool` function with the operator credential.

```powershell
$operator = @{ Authorization = 'Bearer ' + (Get-Content -LiteralPath .\operator.token -Raw) }
$review = Invoke-LocalPool $operator @{ method = 'orders' }
$review.orders | ConvertTo-Json -Depth 16
```

Review the full addresses, pinned network, reward, solution, expected nonces and amounts. The first order claims the proof. The second sends the full nominal reward to worker payout addresses via `multiTransfer`. A 13-bit share earns one work unit. Targets 14, 15 and 16 earn 2, 4 and 8 units. The coordinator combines units by destination, uses integer micro-OTH and allocates leftover units to the largest fractional remainders, breaking ties in ASCII address order. It collects no pool fee. It waits for the full nominal reward when the unlocked budget is smaller.

Use an independent Suite 04 signer supporting `orethium_local::wallet::DeviceOrder`. For each order, display `review(&claimant_address)` on the trusted device, obtain consent, then call `approve(&key, &reviewed_text)` with the exact reviewed text. Export only the two signed transactions in order as a JSON array. The pool service never receives private key material. Keep signed files private since the underlying ledger accepts signed transactions independently of the pool's local tip check.

```powershell
$signed = Get-Content -LiteralPath .\signed-pair.json -Raw | ConvertFrom-Json
$receipt = Invoke-LocalPool $operator @{
    method = 'settle'
    tip = $review.tip
    transactions = @($signed)
}
$receipt | ConvertTo-Json -Depth 16
```

The coordinator checks both signatures on each transaction, compares both actions with its own computed orders and submits them together to the native validator. It verifies the returned block, votes, post-state, claimant balance, issued reward and next nonce. Save the claim ID, payout ID, recipient amounts and certified head.

**If a response is lost, do not send a second settlement blindly.** An ambiguous upstream response pauses further work. Use `status.lastSettlement` and the signed IDs to reconcile against the certified chain. HTTP 503 indicates a pending reconciliation. Check both IDs and the actual claimant balances before restarting. The ephemeral pool stores no recovery journal. No unattended signature, public mining protocol, external operator guarantee or independent hardware test is implied.

## Reproduce locally

From the `rust` directory with the default node feature enabled, run the checks below. The integration test creates disposable identities and a fresh four-validator cluster. It uses direct Rust wallet approvals only for test fixtures.

```sh
cargo test --locked --lib pool::tests
cargo test --locked --test pool
```
