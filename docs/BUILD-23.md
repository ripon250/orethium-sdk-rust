# Build 23 · Operating Orethium locally

Orethium and OTH are working names for an experimental chain. Use isolated test data and disposable keys. Keep local RPC ports private. No external audit, monetary value, public genesis or production approval is implied.

## What changed

* Start a [Rust wallet portal](PORTAL-23.md) that serves the browser client, checks a pinned history and accepts only signed transactions. Mining uses either a browser worker or an explicitly paired local Rust miner.
* Use a [native private pool](POOL-23.md) to issue work tickets and check mining proofs. The claimant approves a signed claim and distribution together.
* Use the SDK submitActions method for a bounded batch of transfers, multi-recipient payments, staking, reward claims, token transfers and mining. The old submission method remains restricted to transfers.
* The validator sends peer proposals after its durable reservation while it signs its own vote. The final certificate still requires the full hybrid quorum.


* Run the validator supervisor, local treasury transfer, archive comparison and browser explorer in Rust without a Node runtime. The existing npm launchers keep their sealed enrollments.
* The [admission procedure](ADMISSION-23.md) binds incoming and incumbent signatures to one replacement plan and motion. Operators must explicitly issue permits. The handoff still needs its own certified block.
* Nine GET routes expose verified views on the Rust reader and gateway. The SDK reconciles up to 28 original transaction IDs in one history scan. Each signed payment remains separately verifiable.
* The [compiler guide](TYPESCRIPT.md) covers strict checking for the application and tooling, including browser scenarios, wallet tests and release checks.
* Check Windows application integrity offline and verify Android qualification inputs. A new [review command](REVIEW-23.md#check-the-reviewed-downloads) checks every payload against the catalog the reviewers signed.

## Choose one ledger

| Start | Consensus | Intended use |
|---|---|---|
| oth cluster serve | Four or seven separate Rust processes | Direct local enrollment without a Node runtime |
| npm start or Start-Orethium.cmd | Four native Rust validators by default, seven with OTH_SEATS=7 | Local operator lab with its own genesis, sealed enrollment, native RPC and head events |
| npm run preview or Start-Preview.cmd | The application network requires Rust execution checks for its four TypeScript validators running on Node.js | Website, wallet, miner pairing, reader and pool dashboard |
| npm run start:web | As above, without the independent reader or pool | Application development |
| oth node serve | One standalone operator process without a Node.js supervisor | Independent enrollment, handoff and recovery rehearsal |

These ledgers have different genesis hashes, treasuries and storage. A credit on one is never imported into another. The application starting point for server-side tests remains the programmatic start function. The CLI launchers require an authenticated Rust binary and refuse to fall back silently.

## Install a trusted executable

Use the full Build 23 source checkout and Node.js 24.21 or newer. On Windows x64 obtain the signed catalog and the Rust tools ZIP from the [same release](https://github.com/ripon250/orethium/releases/tag/v0.11.0-dev.23). Keep the original archives in a separate directory. Verify the files from a trusted checkout before extracting them. For a complete catalog place all sixteen original release assets together.

```powershell
node tools/verify-downloads.mjs C:\Downloads\Orethium23
npm run install:native -- C:\OrethiumTools\oth.exe
npm start
```

The installer compares the executable with the digest included in network/release-pin.mjs and writes only to a new rust/target/release/oth.exe. Use a fresh checkout if a different binary occupies that path. Never source a pin from an unauthenticated server.

For source builds use stable Rust with Cargo, and the locked files in the project. Review the source, dependency set and compiler first. Use this only for a binary you compiled and trust. These commands assume the default target directory.

```sh
npm ci --ignore-scripts
cargo build --locked --release --manifest-path rust/Cargo.toml --bin oth --examples
export OTH_RUST_SHA256="$(node --input-type=module -e "import{createHash}from'node:crypto';import{readFileSync}from'node:fs';console.log(createHash('sha256').update(readFileSync('rust/target/release/oth')).digest('hex'))")"
```

On Windows set the digest for your own trusted build in the current shell.

```powershell
$env:OTH_RUST_SHA256=(Get-FileHash rust/target/release/oth.exe -Algorithm SHA256).Hash.ToLowerInvariant()
```

The supervisor uses current-user DPAPI on Windows by default. Other platforms require OTH_KEY_PASSWORD set to a fresh secret of at least 16 characters before first launch. Use a trusted local secret manager. Keep the password out of source, shell history and logs. An environment variable may be visible to processes with sufficient privileges. The supervisor sends derived bytes through private stdin pipes and omits the password from Rust child environments. Direct operator mode reads a separate 20–1024 byte secret via stdin and does not use this supervisor.

## Run a local committee entirely in Rust

Use a new private directory and a trusted executable. The commands below show arguments. For each key operation, feed one line of 20–1024 passphrase bytes from a trusted secret manager through standard input. Keep secrets out of command arguments. Use the same passphrase for initialization, service and local funding. Each vault is encrypted separately under a shared administrative secret. One host controls every process.

~~~text
oth node init lab23 4 23800
oth cluster serve lab23 COMMITMENT
~~~

Record the enrollment commitment and genesis digest printed by initialization separately. Substitute the first in cluster commands and the second for GENESIS_HASH. To run seven seats, specify 7 at initialization. Reserve base through base+6 for peers and base+10 through base+16 for RPC. Never copy a live signer into another directory.

The supervisor checks each seat number, port and genesis before declaring readiness. Loss of the supervisor closes the private child pipes. For integration, append --supervised and keep the supervisor's own stdin pipe open after the password line. Closing that pipe stops the group. Loss of the 3-of-4 or 5-of-7 process quorum also stops it. The supervisor never recreates failed journals or substitutes a key. Process counts cannot establish peer health.

Run these separately in a second terminal. Only the first needs the passphrase. Funding signs exactly 1,000 test OTH. Supply the next treasury sequence after the address. The transaction ID appears on stderr before submission for reconciliation after interruption. JSON success requires verified finality.

~~~text
oth cluster fund lab23 COMMITMENT RECIPIENT_ADDRESS 1
oth cluster audit lab23 COMMITMENT
oth explorer GENESIS_HASH 23810,23811 19778
~~~

Pause submissions for the audit. It replays every archive against the pinned genesis, checks supply and state roots and compares the results. A moving tip can cause disagreement. Investigate any mismatch after a quiet retry. This local consistency check cannot substitute for independent code and economic reviews.

Open http://127.0.0.1:19778/ directly in a browser for the native explorer. It serves the head, committee, supply, mining information and recent blocks without scripts. Refresh to query again. Failure to refresh verified state returns HTTP 503. The explorer accepts no credentials or signing commands.

## Start and exercise native consensus

Run npm start in a private working directory. The default home is data-local-native-19. OTH_NATIVE_HOME, OTH_SEATS and OTH_PEER_PORT select storage, committee size (4 or 7) and the first peer port (23800). RPC begins ten ports higher. Record the genesis hash, network ID and enrollment commitment separately. A single local administrative secret controls the supervised processes. An outage or compromise of this host can affect them all.

A second terminal in the same checkout, with the same vault settings, can issue exactly 1,000 test OTH per explicit local treasury command. Supply the full mixed-case address and the next treasury sequence. At genesis that sequence is 1. The command signs inside the native treasury, replays the pinned ledger and checks finality before returning the receipt ID. There is no network-accessible treasury signing endpoint. If delivery is uncertain, look up the original ID before retrying. Do not increase the sequence merely to retry.

```sh
npm run fund -- RECIPIENT_ADDRESS 1
```

Ctrl+C requests a clean stop. Keep the entire data directory together for restart. A missing enrollment, changed port configuration or wrong credentials stop startup. Preserve the files and investigate interrupted initialization offline. Never delete a journal or vote reservation to restart a validator. Read the [operator guide](NATIVE-23.md) for separately administered seats. They use explicit enrollment rather than the shared supervisor.

## Local native RPC

Send JSON-RPC 2.0 over HTTP POST to http://127.0.0.1:23810/rpc with Content-Type application/json. Use a numeric ID and positional parameters. Direct browser origins and remote clients are refused. The operator API has a different surface from the [application API](../API.md). Amounts are integer micro-OTH unless a token defines its own quantity.

```json
{"jsonrpc":"2.0","id":1,"method":"oth_getHead","params":[]}
```

| Method | Parameters | Result and interpretation |
|---|---|---|
| oth_getHead | [] | Genesis, tip, state root, height, vote count and proposer order |
| oth_getValidators | [] | Quorum, seat count, required signature suites and transition count |
| oth_getStake | [] or [address] | Operator and bond owner, active and queued delegation, weight, reserve and optional account positions |
| oth_getPeerHealth | [] | Authenticated peer progress, quorum and reservation diagnostics |
| oth_getOperators | [] | Current operator commitment and public keys |
| oth_getBlock | [height] | Certified block or genesis at zero |
| oth_getTransaction | [uppercaseID] or [uppercaseID,height] | Latest 8,192 transaction locators or one exact archive height. outsideRecentIndex cannot establish absence. Verify the complete block for independent settlement. |
| oth_getActivity | [address,height] | Activity in one block by sender, explicit recipient or payment list. Derived pool and reward events need the original state transition. |
| oth_getAccounts | [[addresses]] | Up to 16 unique addresses in request order |
| oth_getToken | [symbol] | Asset metadata and fee vault |
| oth_getContract | [id] | Owner, call count and state value |
| oth_listNfts | [owner,afterID,limit] | Owned items with a continuation cursor |
| oth_getAccount | [address] | Balance, stake, rewards, mining credits and confirmed sequence |
| oth_portfolio | [address,afterSymbol,limit] | Same locked head, native account and positive fungible token balances |
| oth_listTokens | [afterSymbol,limit] | Symbols, supply, owner and fee metadata |
| oth_getSupply | [] | Cap, issued amount and decimals |
| oth_getMining | [] | Emission, epoch and current work difficulty |
| oth_submit | [[signedTransaction,...]] | Submit signed operations. Verify the returned certificate and all recipient details. |
| oth_sync | [] | Recover certified blocks from authenticated peers |

For token pages start with an empty string and a limit from 1 to 100. Continue from next until null. Recheck the tip across pages and restart on a tip change for a consistent snapshot. For WebSocket, recovery and handoff operations see [native operators](NATIVE-23.md).

## Run a separate verified reader

Run this from the directory containing the verified Rust binary. Replace GENESIS_HASH with the 64-character lowercase hash you recorded independently at enrollment. The second argument lists one to four distinct loopback source ports. Set the last argument to zero to have the operating system select the reader port.

```sh
oth reader GENESIS_HASH 23810,23811,23812,23813 19779
```

Read the ready record on stdout. Use POST /rpc at 127.0.0.1 on the selected port with a nonnegative 32-bit numeric ID. The request body must fit in 2,047 bytes. A read-only connection to ws://127.0.0.1:19779/ws emits oth_head notifications. Local browser-origin requests are rejected. An unreachable or conflicting source cannot authorize a rollback. A reader with no usable verified source fails the read. It cannot vote, unlock a wallet or submit payments.

The reader accepts oth_getHead, oth_getAccount, oth_getAccounts, oth_getSupply, oth_getValidators, oth_getStake, oth_getMining, oth_portfolio, oth_listTokens, oth_getToken, oth_getContract and oth_listNfts with the parameters above. Additional history methods use a local index built from certified replay. Up to 128 blocks, 8,192 transactions and 32,768 batch destinations are retained. Whole blocks leave the index together. These summaries omit key material, signatures and attachment contents.

| Reader method | Parameters | Result |
|---|---|---|
| oth_recentBlocks | [limit] | Newest first, 1 to 50 block headers |
| oth_reconcileTransfers | [[uppercaseID,...]] | 1–28 distinct IDs, in caller order at one verified tip |
| oth_getReceiptSummary | [uppercaseID] | Transaction summary and certified block header when retained |
| oth_getActivity | [address,height] | Sender, direct recipient or batch recipient matches at one height |

An outsideRecentIndex response cannot establish that a transaction failed. Check a full archival validator before retrying. A receipt summary alone cannot prove settlement to a third party.

Import NativeReader from sdk/native.ts in a local TypeScript client. Construct it with the trusted genesis hash and port. Call accounts, recentBlocks, receiptSummary, activity, portfolio, tokens or validators. Each response includes a head. Reject a mismatched network, stale tip or invalid signature. The SDK trusts the local Rust process for certificate verification.

The optional Node supervisor is `node tools/native-rpc.mjs GENESIS_HASH 23810,23811 19779`. Set OTH_RUST_SHA256 for a trusted executable first. The supervisor checks the digest and the enrollment response, and the child closes its listener when the parent pipe closes.

The standalone reader and signed gateway also serve GET requests from local programs. The routes are /api/head, /api/validators, /api/supply, /api/mining, /api/blocks, /api/tokens, /api/account/ADDRESS, /api/portfolio/ADDRESS and /api/receipt/ID. Each result includes its verified head. Block and token pages contain up to 25 entries. Use JSON-RPC for cursors. A missing verified source produces HTTP 503. These routes do not unlock a wallet, create sessions or allow browser origins.

## Submit through an independent Rust gateway

Start the native committee. Verify the binary and obtain the genesis hash independently before starting a second process. Choose up to four local sources from the same network.

```
oth gateway GENESIS_PIN 23810,23811 19780
```

Send JSON-RPC 2.0 requests to the loopback /rpc endpoint. The gateway exposes the reader methods and one additional method, **oth_submitVerified**. Supply [preflightTip, signedTransfers]. Send 1 to 48 individually signed Suite 04 transfers in a request of at most 3 MiB. Keep private keys, passphrases, recovery material and unsigned plans off the wire. The gateway performs one submission at most. It returns head, previousTip and ordered ids only after verification. A stale preflight returns -32003. An unconfirmed submission returns -32004. A transport failure can also leave the outcome uncertain.

```ts
import { NativeGateway } from './sdk/native.ts';
import { signTransfers04, type Address, type Wallet } from './sdk/index.mjs';

async function send(pin:string, wallet:Wallet, destination:Address) {
  const gateway = new NativeGateway(pin, 19780);
  const {head, account} = await gateway.account(wallet.address);
  const signed = await signTransfers04(wallet, head.network, account.nonce + 1,
    [{to:destination, amount:1000000}]);
  // Save the intent IDs locally before submission. Show the original amounts
  // and full destination for approval before calling this function.
  console.log(signed.map(tx => tx.id));
  return gateway.submitVerified(head, signed);
}
```

Amounts use integer micro-OTH. The preflight tip is checked before forwarding and is not a signed expiration condition. In a race, a different block can finalize first. Reconcile each original ID with receiptSummary and the full certified history before any retry. An ID outside the recent index can still have finalized.

For an external signer, call approveTransfer04 with only the address and public key, the pinned network, nonce, payment and an approval callback. The device must compare the canonical bytes against its own trusted display and return a Suite 04 signature. The SDK reconstructs the transaction and verifies both signatures locally. A test callback does not prove physical key isolation or secure hardware.

## Storage and safety

Native validators verify ML-DSA-65 and SLH-DSA-SHA2-192f on Suite 04 transactions, votes and peer authentication. The transport binds the application proof to TLS 1.3 with pinned identities and X25519MLKEM768. Voting reservations are synced before signature release. The durable journal packs long canonical Base64 fields as binary and reuses repeated fields within one frame. Checksums cover stored bytes. Decoding enforces a strict expansion bound, then the original JSON is verified normally. Old plain records and new frames may coexist. Older executables cannot read packed frames. Never downgrade a live voting directory.

The receipt index retains bounded ID-to-height hints. It rebuilds on verified replay. A lookup checks the ID against the stored block. Independent witnesses are still needed to detect complete storage rollback. Failover tests on a single machine cannot establish independence across operators or networks.

## Reproduce the checks

```sh
npm run typecheck
npm test
cargo test --release --locked --manifest-path rust/Cargo.toml
cargo test --release --locked --manifest-path rust/mobile/Cargo.toml --features android
cargo test --release --locked --manifest-path rust/mobile/gpu/Cargo.toml
node tools/native-check.mjs
node tools/gateway-check.mts
node tools/cluster-check.mts
node rust/operator-interop.mjs rust/target/release/oth --load
npm run benchmark:native -- 60
```

For Windows use the .exe suffix with the operator test. Native benchmarks use fresh disposable accounts, local listeners and genuine hybrid signatures. One 32-transfer warm-up precedes the requested number of measured blocks. With-signing throughput includes preparation and signing of every individual transfer. Use the additional --serial argument to measure the original serial signer. Pre-signed timing starts at submission. Both stop at receipt. Every active tip and balance is checked separately. These measurements exclude WAN latency and are unsuitable as public capacity estimates.

### Historical short Build 22 measurements

On a single Windows computer with eight libuv workers we measured eight blocks after a warm-up, with 32 separately signed payments per block. The time includes payment preparation, signing and a receipt. For comparison the serial signer used the same workload. These figures describe this setup only. Median pre-signed throughput omits wallet signing.

| Validators | Median end-to-end TPS | Serial signing control TPS | Median pre-signed TPS |
|---:|---:|---:|---:|
| 4 | 84.78 | 31.62 | 128.58 |
| 7 | 78.29 | 30.00 | 113.48 |

### Historical measurements from Builds 20 and 21

One Windows host, Node 24.21, eight libuv workers, release binaries, eight measured blocks per committee. Set UV_THREADPOOL_SIZE to 8 before starting Node and run npm run benchmark:native -- 8. The same machine ran the previous release first, followed by the new parallel signer and the serial control. Each run used 256 individually signed transfers and a separate warm-up. The harness submits directly to a validator. The additional gateway replay and network latency beyond this computer are outside the timed path.

| Build | Seats | Median signing ms | 95th percentile receipt ms | Median TPS including signing | Median pre-signed TPS |
|---|---:|---:|---:|---:|---:|
| 20 | 4 | 1015 | 374 | 23.15 | 91.59 |
| 20 | 7 | 913 | 431 | 22.88 | 79.84 |
| 21 | 4 | 179 | 382 | 59.90 | 92.84 |
| 21 | 7 | 155 | 357 | 64.07 | 93.55 |
| 21 serial | 4 | 795 | 395 | 27.90 | 94.21 |
| 21 serial | 7 | 849 | 565 | 23.90 | 69.33 |

Each median is the lower middle of eight rates. These short local runs primarily show the effect of overlapping signing work. They cannot establish sustained capacity, the rate for a single phone or an advantage over another network.

## Release boundaries

The [TypeScript pipeline](TYPESCRIPT.md) builds the browser, SDK, backend and tooling. The tooling project requires strict checking across its complete module list. Generated JavaScript runs on Node.js for the application network, gateway, explorer and compatibility execution. The native and application networks keep separate ledgers. Device projects use platform languages alongside the [Rust wallet](../rust/mobile/README.md). Native transfer approval does not cover every wallet action. Android builds are debug packages, Windows builds lack publisher signing and iOS ships as source. Physical-device qualification, independently operated fault testing and external protocol and wallet audits remain open. Keep public launch disabled.
