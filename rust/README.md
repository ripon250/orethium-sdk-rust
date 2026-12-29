# Orethium Rust node tools

Build 23 includes a standalone loopback validator network, durable vote journals, authenticated peer sessions, offline wallet bindings and a native GPU search tool. The library supports offline signing, certified replay, native OTH execution and CPU mining. The CLI can also follow a pinned chain and submit candidate proofs to a previously paired local wallet. See the [Build 23 guide](../docs/BUILD-23.md) for instructions, supported actions and limits. Legacy compatibility APIs remain separate from the Suite 04 validator and replica.

## Build and run

Run these commands in this directory with stable Rust and Cargo. The build was tested on Windows x64 with Rust 1.101.0. Keep `Cargo.lock` to reproduce the dependency versions. The first build downloads crates. Later builds can use `--offline` once the cache is populated.

The local Windows GNU test toolchain lacked the assembler needed to generate an import library for the default Windows randomness provider. To reproduce this test build on that toolchain, set `$env:RUSTFLAGS='--cfg getrandom_backend="windows_legacy"'` in a fresh PowerShell session before running Cargo. This selects the documented `RtlGenRandom` backend for that build. A complete toolchain can use the platform default. [getrandom backend documentation](https://docs.rs/getrandom/latest/getrandom/)

```sh
cargo test --locked
cargo build --release --locked
cargo run --release --locked -- to-units 12.000001
cargo run --release --locked -- from-units 12000001
```

Start the application network from the project root with `npm run preview`. For `npm start` the standalone Rust operator API defaults to port 23810. Follow docs/BUILD-23.md for native RPC on that separate ledger. In a second terminal, return to this Rust directory and run these PowerShell commands.

```powershell
$oth = '.\target\release\oth.exe'
& $oth status
& $oth verify
$status = Invoke-RestMethod 'http://127.0.0.1:19748/api/status'
& $oth address $status.treasury
& $oth account $status.treasury
& $oth account --show $status.treasury
```

On Linux or macOS the default executable path is `./target/release/oth`. A custom `CARGO_TARGET_DIR` changes the output directory. The node defaults to port 19748. Set `OTH_PORT` in both processes to use a different port. The client disables proxies and redirects and uses a ten-second timeout per request. Account responses can contain an unfinished payment plan, so their limit is 8 MiB. The limit for other responses is 4 MiB.

## Commands

| Command | Result |
|---|---|
| `oth status [GENESIS_HASH]` | Profile, chain ID, tip, height, cap, issued amount, mined amount, era, reward, treasury, committee size and quorum. Readiness is shown when the endpoint supplies validator rows. |
| `oth account ADDRESS [GENESIS_HASH]` | Check the account response and print a fixed confirmation. The default output contains no address or account data. |
| `oth account --show ADDRESS [GENESIS_HASH]` | In an interactive terminal, display spendable balance, stake, delegation rewards, cumulative mining receipts and the current nonce. The reward field excludes validator self-bond rewards. A valid unused account returns zeroes. |
| `oth verify` | Consistency check using the node's own genesis and committee |
| `oth verify GENESIS_HASH` | The same check with an expected lowercase 64-digit hexadecimal genesis commitment |
| `oth address ADDRESS` | Offline validation of the uppercase OTH prefix, strict mixed-case Base32 spelling and SHA3 checksum |
| `oth to-units 12.000001` | Prints `12000001` |
| `oth from-units 12000001` | Prints `12.000001` |

One OTH has 1,000,000 atomic units. The hard cap is 1,000,000,000 OTH. Genesis issues 200,000,000 OTH. The other 800,000,000 OTH require mining proofs within the [50-year reward schedule](../ledger/README.md#reward-slots-and-halvings). Amount parsing uses checked bounds and integer arithmetic. The CLI rejects negative values, precision beyond six decimals, exponent notation and inputs above the supply. Failures return a nonzero exit code.

### Account privacy in Build 15

Use `--show` only on a private, unrecorded terminal. The command refuses to send details to a pipe or redirected file. A terminal can retain scrollback. The address passed on the command line can still appear in process listings, shell history and the local node’s request logs. Account data is public on the ledger. This control reduces incidental exposure in logs.

For scripts that used to parse the command output, switch to `Client::account_pinned` and consume the typed fields in memory. Formatting an `Account` with Rust's debug formatter now hides the fields.

## Read a verified local explorer

Run `oth explorer GENESIS_PIN SOURCE_PORTS LISTEN_PORT [--supervised]` against one to four loopback validator APIs. Obtain the trusted genesis commitment separately from the endpoints. This example uses development validators on ports 23810 and 23811. Change these values to match your own network.

~~~powershell
$oth = '.\target\release\oth.exe'
$pin = Read-Host 'Independently verified genesis hash'
& $oth explorer $pin '23810,23811' 23940
~~~

After the process prints its ready record, open [the local explorer](http://127.0.0.1:23940/) directly in a browser tab on the same machine. Use the numeric loopback address. A listen port of `0` requests an available port, returned as `port` in the ready record. A supervisor can keep the standard input pipe open with `--supervised` and close it to stop the process.

The native application replays the pinned chain before listening. Each page load refreshes one verified replica and renders a consistent snapshot of its head, seat quorum, projected next leader, OTH issuance, estimated mining reward and up to 12 recent certified blocks. Mining projections depend on the local clock. Select **Refresh** to check for new certificates. If no verified source is available at the accepted tip, the server returns HTTP 503. A lagging source cannot roll back the accepted head.

The explorer serves a single HTML document at `GET /`. It rejects queries, writes, RPC requests, cross-origin browser calls and frame loads. A restrictive content security policy allows only the bundled stylesheet by hash. The page has no scripts, external fonts, wallet access or transaction submission. Use `oth reader` separately for programmatic reads. Keep validator APIs and the explorer bound to loopback.

Run `cargo test --release --locked --lib rpc::dashboard` in this directory to check request filtering, response policy, escaping and exact OTH amounts.

## Pin a testnet gateway

Point the client at a local gateway with an independently obtained genesis hash. The example assumes a running gateway on port 19760. Substitute the port assigned to your own gateway. Supply the genesis block hash separately from the operator plan pin.

```powershell
$env:OTH_PORT = '19760'
$pin = Read-Host 'Trusted 64-digit lowercase genesis hash'
& $oth status $pin
& $oth verify $pin
$address = Read-Host 'Mixed-case OTH address'
& $oth account $address $pin
```

In the library, use `Client::new(port)` followed by `status_pinned(&pin)`, `verify(Some(&pin))` and `account_pinned(&address, &pin)`. Pinned status and account reads check the network ID, committee, genesis state and block zero against the pin. A balance remains a separate RPC observation without an inclusion proof. Run `verify` to check the chain of signatures through the observed tip. An empty validator list on a gateway or reader means individual readiness is unknown. Its provider count has no effect on quorum.

## Case-sensitive addresses

Copy the complete address exactly as the wallet displays it. The Rust client validates all 61 ASCII characters before asking the node for an account. The same check applies to the treasury address and transaction sender. It rejects all-uppercase legacy addresses. The CLI does not migrate backups.

| Field | Encoding |
|---|---|
| Prefix | Exactly `OTH` in uppercase |
| Payload | 52 unpadded Base32 characters representing a 32-byte digest. Alphabetic characters alternate uppercase and lowercase starting with uppercase. Digits 2–7 do not advance the alternation. |
| Checksum | Six Base32 characters from the SHA3-256 digest of the domain `OTH/v1/checksum`, one zero byte and the original 55-character mixed-case body including `OTH`. Letter alternation restarts with uppercase here, ignoring digits. |

The complete address must contain both letter cases. For example, a payload that begins with `2Ab3Cd` counts only the letters A, b, C and d when deciding the next letter's case. Do not uppercase addresses for display, indexing or comparison. The checksum only validates the address format and cannot identify the intended recipient.

## Wallet signatures

Both `verify_transaction` and `authenticated_signer` check the transaction ID and the wallet signatures. The latter returns the signer’s case-sensitive address. A rotated account can have a signer different from `from`. Check authorization against the current ledger before treating any signature as permission to spend.

The `publicKey` and `signature` fields use canonical Base64. For a tagged wallet, the first decoded byte of both fields must match. Sizes include that byte.

| Tag | Required signatures | Public key bytes | Signature bytes |
|---|---|---:|---:|
| Legacy DER | ML-DSA-65, canonical SPKI key and untagged signature | 1,974 | 3,309 |
| `0x01` | ML-DSA-65 | 1,953 | 3,310 |
| `0x02` | SLH-DSA-SHA2-128s | 33 | 7,857 |
| `0x03` | ML-DSA-65 followed by SLH-DSA-SHA2-128s | 1,985 | 11,166 |
| `0x04` | ML-DSA-65 followed by SLH-DSA-SHA2-192f | 2,001 | 38,974 |

For `0x03` and `0x04` each algorithm signs the same canonical transaction bytes, including the full public key bundle. Both signatures must verify. The client rejects truncated fields, mismatched tags, unknown algorithms and the reserved `0xFF` tag. Address derivation hashes `OTH/v1/address`, one zero byte and the complete decoded public key with SHA3-256. Switching the key encoding changes the address.

## Verification scope

The client reads the status, public committee and genesis data. It checks the reported premine, mining budget, current reward and issuance arithmetic. It recomputes the genesis state and committee commitments, then checks predecessor links, timestamps, canonical SHA3-256 block hashes, transaction IDs, wallet signatures and votes through the tip observed at startup.

Each non-genesis block must satisfy the threshold for its enrolled committee. The table shows the initial treasury after setting aside 50 million OTH in the reward reserve and 10,000 OTH per validator in self-bonds.

| Profile | Required distinct votes | Validator suite | Genesis treasury | Network ID domain |
|---|---|---|---:|---|
| Devnet | 3 of 4 | Uniform `0x04`, `0x03` or legacy SPKI for compatibility | 149,960,000 OTH | `OTH/EMISSION/3` |
| Testnet | 5 of 7 | `0x04` only | 149,930,000 OTH | `OTH/EMISSION/3/testnet/7/v1` |

Hybrid committees require distinct ML and SLH components. Each hybrid vote must carry both signatures over the same validator ID and block hash. The client rejects mixed committees, single-algorithm tags for validators, mismatches with the advertised committee suite and mismatches between enrolled keys and validator addresses. History verification uses the original genesis keys throughout. Operator handoffs that replace those keys require a separate lineage verifier.

The history check follows each account's signer and next nonce from genesis, including rotations, cancellations, guardian ballots and the 24-hour recovery wait. A `0x04` committee accepts only `0x03` and `0x04` wallet transactions. An account using `0x03` can upgrade to `0x04`. Once an account uses `0x04`, future signatures for that account require `0x04`. This rule also covers replacement controllers, guardian approvals, grant spending and sponsored relays. The client checks the expiry, revocation, recipient authorization and spending budget of those permissions.

A `multiTransfer` transaction needs a hybrid signer. The client checks the 256 KiB signed message limit, 1–2,048 unique non-self recipients, positive integer amounts and aggregate supply bound. It checks the 4,096-recipient limit across each block. One transaction uses one nonce regardless of the number of recipients.

Payment memos allow up to 120 UTF-16 code units. The client rejects nonempty whitespace-only memos, controls, formatting marks, line separators and paragraph separators. It checks the deadline and previous height of atomic payments and allows at most one plan to settle per block. Validators still perform the complete plan and balance checks. During an emergency freeze the history verifier also checks delegated spending, sponsored relays and token allowances against the debited account's freeze window.

During `Client::verify` the client records each savings deposit’s public SLH-DSA key. It checks the separate SLH-DSA proof on each deposit and withdrawal, binding the network, owner, controller, nonce, amount and destination. The outer wallet must include ML-DSA. The standalone transaction helpers only check the outer envelope because withdrawals refer to a key registered in an earlier transaction.

The verifier uses the RustCrypto `ml-dsa` and `slh-dsa` libraries. The latter reports no independent audit. [RustCrypto SLH-DSA documentation](https://docs.rs/slh-dsa/latest/slh_dsa/)

For a meaningful trust anchor, supply a genesis hash obtained separately from a trusted operator. A hash fetched from the same node only checks consistency with that node. A new disposable network generates different keys and a different genesis hash.

The client checks selected authorization rules. It does not replay all balance changes, daily limits, contract execution, mining, staking or multisig rules. It cannot recompute post-genesis ledger state or prove that a node is showing the newest tip. A valid standalone envelope signature proves only that the matching signing key authorized those bytes. Full validators execute and authorize the ledger transitions. Local test results do not establish public network decentralization or production security.

## Use the SDK in another crate

Add the relative directory as a path dependency, adjusting the path for your layout.

```toml
[dependencies]
orethium-local = { path = "../orethium/rust" }
```

```rust
use orethium_local::{Client, Result, next_transaction_sequence};

fn main() -> Result<()> {
    let node = Client::default();
    let status = node.status()?;
    let account = node.account(&status.treasury)?;
    let _next = next_transaction_sequence(account.nonce)?;
    let report = node.verify(None)?;
    println!("{} transaction signatures checked", report.transactions);
    Ok(())
}
```

## Offline transfer signing

Use [HybridSigningKey](src/transfer.rs) to sign a direct transfer from a `0x04` wallet. The RustCrypto ML-DSA-65 and SLH-DSA-SHA2-192f keys both sign the same transaction using fresh operating-system randomness. The helper verifies both signatures before returning the public envelope. The Rust client never sends either secret to RPC.

```rust
use orethium_local::{HybridSigningKey, Result, authenticated_signer, next_transaction_sequence};

fn local_demo(network: &str, recipient: &str) -> Result<()> {
    let key = HybridSigningKey::generate()?;
    let address = key.address()?;
    let first = next_transaction_sequence(0)?;
    let signed = key.sign_transfer(network, first, recipient, 1_000_004, "Rust test")?;
    assert_eq!(authenticated_signer(&signed)?, address);
    println!("{signed}");
    Ok(())
}
```

The example signs 1.000004 test OTH using the first nonce of a disposable account. `generate()` makes a fresh pair kept only in memory. It creates no backup. Do not fund a disposable address with assets you need to recover. For an existing account, provision independent keys in your own secure storage and pass the recovered RustCrypto signing keys to `HybridSigningKey::from_keys(ml, slh)`. Check the resulting address, recipient, amount and available balance before signing. Pin the intended genesis before trusting the network ID and use the account’s next nonce. Simulate the signed transaction before submission.

The wire field `nonce` carries the account’s consecutive transaction number. The first transaction after a confirmed count of zero uses sequence one. For an existing account, call `next_transaction_sequence(account.nonce)` after obtaining a current, trusted account response. The helper rejects exhausted counters at the wire format’s maximum safe integer. Serialize submissions by sender and reconcile any pending transaction before retrying. The signature algorithms obtain their own randomness independently.

On a legacy network, the separate `signing_address` and `sign_transfer` functions accept a `ml_dsa::SigningKey<MlDsa65>` and produce SPKI wallet envelopes. The `0x04` committee requires hybrid transactions. Neither helper signs arbitrary actions.

The [interop example](examples/interop.rs) generates an ephemeral pair locally in `--hybrid` mode and outputs only the signed public transaction. The legacy test mode reads a fresh, disposable 32-byte seed from the test pipe. Never use a persistent wallet seed for these tests.

## Cross-language integration test

This test requires Node.js 24.21 or newer and the accompanying Orethium source directories. With the release executable already built, run this from the Rust directory.

```powershell
cargo build --release --locked --examples
node envelope-check.mjs .\target\release\examples\wallet_verify.exe
node interop.mjs .\target\release\oth.exe .\target\release\examples\interop.exe
node testnet-interop.mjs .\target\release\oth.exe
```

`testnet-interop.mjs` starts seven disposable local validators and a gateway. It submits one payment with all validators running, stops two and submits another with the remaining five. Rust checks the pinned status, account responses and both certificates. The test also checks wrong pins, mismatched profile, suite, genesis and membership, insufficient or duplicate votes, invalid seat IDs and changes to each hybrid signature component. This fixture uses loopback on one host.

With the second executable present, the test checks admission of a Rust-signed 1.000003 OTH payment into the Node mesh. The script creates a disposable four-validator network on a random loopback port. It checks the exact mixed-case spelling of three freshly generated addresses against both the Node.js ledger and Rust CLI. Case changes in the prefix, payload or checksum must be rejected. It confirms the cap, initial issuance, first era and reward, obtains test funds and stops one validator. The remaining three certify a block containing a transfer with a Unicode memo, a staking action, a WebAssembly deployment and a negative integer contract call. The first checkpoint checks five transaction signatures and seven validator votes. A wrong genesis pin must fail.

The fixture creates a token with a signed two-wallet split, opens a tiered market and submits a rate-capped purchase. With the interop executable supplied, this compatibility network covers ten transaction signatures and sixteen validator votes.

The script then starts a second disposable network with a `0x04` committee. With the interop executable supplied, Rust generates a fresh hybrid address and signs 1.000004 test OTH offline. Node verifies both signatures, rejects changes to either one, funds the test sender, simulates the transfer and confirms the resulting balances and four votes. The script also rotates a `0x03` account to a `0x04` controller and uses the new key to sign a single payment instruction to 2,048 recipients. The final Rust check covers six transactions and twenty-four votes. The script closes both networks and removes temporary data without opening the user's existing ledger.

`envelope-check.mjs` compares wallet addresses from Node and Rust for all five encodings. It checks rejection after changing the signature tag, either component or the total length. The test exchanges only public data with the example executable.

To test in Chrome, install the project's development dependencies and Chrome. The browser test uses independent profiles and two temporary networks. It creates and restores `0x04` and `0x03` wallets on the default committee, then checks `0x03`, `0x01` and `0x02` wallets on a compatibility committee. It funds each account, sends one transfer per wallet and checks both restarted chains with Rust. Run this in the Rust directory.

```powershell
$env:OTH_QA_RUST = (Resolve-Path '.\target\release\oth.exe').Path
node ..\tools\hybrid-ui.mjs
```
