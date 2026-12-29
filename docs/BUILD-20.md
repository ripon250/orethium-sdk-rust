# Build 20 · Operating Orethium locally

Orethium and OTH are working names for an experimental chain. Use isolated test data and disposable keys. Keep local RPC ports private. No external audit, monetary value, public genesis or production approval is implied.

## What changed

* The backend, browser and SDK build with strict TypeScript. The compatibility and checked-in output tests run separately. See [the compiler guide](TYPESCRIPT.md).
* New Rust projections use one certified state for batch reads, balances, token metadata and voting seats. The standalone reader also maintains a bounded history of payment summaries.
* [Operator transitions](OPERATORS-20.md) replace individual signing identities while retaining seat bonds. Operators can authenticate a proposed roster, compare signed readiness reports and check peer progress before authorizing a handoff. Membership size stays fixed at genesis.
* The Rust reader below exposes verified state directly over HTTP and WebSockets. The application server and its compatibility APIs continue to run on Node.js.
* [Wallet adapters](../rust/mobile/README.md) validate 30 specific transaction types. A review is bound to the exact action, network and sequence. Unsupported actions stop at the native boundary.
* The QKD rehearsal now checks each distinct sender during a re-key failure. Closed connections and cancellation release event listeners immediately. Hardware certification remains external.

## Choose one ledger

| Start | Consensus | Intended use |
|---|---|---|
| npm start or Start-Orethium.cmd | Four native Rust validators by default, seven with OTH_SEATS=7 | Local operator lab with its own genesis, sealed enrollment, native RPC and head events |
| npm run preview or Start-Preview.cmd | The application network requires Rust execution checks for its four TypeScript validators running on Node.js | Website, wallet, miner pairing, reader and pool dashboard |
| npm run start:web | As above, without the independent reader or pool | Application development |
| oth node serve | One standalone operator process without a Node.js supervisor | Independent enrollment, handoff and recovery rehearsal |

These ledgers have different genesis hashes, treasuries and storage. A credit on one is never imported into another. The application starting point for server-side tests remains the programmatic start function. The CLI launchers require an authenticated Rust binary and refuse to fall back silently.

## Install a trusted executable

Use the full Build 20 source checkout and Node.js 24.21 or newer. On Windows x64 obtain the signed catalog and the Rust tools ZIP from the [same release](https://github.com/ripon250/orethium/releases/tag/v0.11.0-dev.20). Keep the original archives in a separate directory. Verify the files from a trusted checkout before extracting them. For a complete catalog place all sixteen original release assets together.

```powershell
node tools/verify-downloads.mjs C:\Downloads\Orethium20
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

## Start and exercise native consensus

Run npm start in a private working directory. The default home is data-local-native-19. OTH_NATIVE_HOME, OTH_SEATS and OTH_PEER_PORT select storage, committee size (4 or 7) and the first peer port (23800). RPC begins ten ports higher. Record the genesis hash, network ID and enrollment commitment separately. A single local administrative secret controls the supervised processes. An outage or compromise of this host can affect them all.

A second terminal in the same checkout, with the same vault settings, can issue exactly 1,000 test OTH per explicit local treasury command. Supply the full mixed-case address and the next treasury sequence. At genesis that sequence is 1. The command signs inside the native treasury, replays the pinned ledger and checks finality before returning the receipt ID. There is no network-accessible treasury signing endpoint. If delivery is uncertain, look up the original ID before retrying. Do not increase the sequence merely to retry.

```sh
npm run fund -- RECIPIENT_ADDRESS 1
```

Ctrl+C requests a clean stop. Keep the entire data directory together for restart. A missing enrollment, changed port configuration or wrong credentials stop startup. Preserve the files and investigate interrupted initialization offline. Never delete a journal or vote reservation to restart a validator. Read the [operator guide](NATIVE-20.md) for separately administered seats. They use explicit enrollment rather than the shared supervisor.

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

For token pages start with an empty string and a limit from 1 to 100. Continue from next until null. Recheck the tip across pages and restart on a tip change for a consistent snapshot. For WebSocket, recovery and handoff operations see [native operators](NATIVE-20.md).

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
| oth_getReceiptSummary | [uppercaseID] | Transaction summary and certified block header when retained |
| oth_getActivity | [address,height] | Sender, direct recipient or batch recipient matches at one height |

An outsideRecentIndex response cannot establish that a transaction failed. Check a full archival validator before retrying. A receipt summary alone cannot prove settlement to a third party.

Import NativeReader from sdk/native.ts in a local TypeScript client. Construct it with the trusted genesis hash and port. Call accounts, recentBlocks, receiptSummary, activity, portfolio, tokens or validators. Each response includes a head. Reject a mismatched network, stale tip or invalid signature. The SDK trusts the local Rust process for certificate verification.

The optional Node supervisor is `node tools/native-rpc.mjs GENESIS_HASH 23810,23811 19779`. Set OTH_RUST_SHA256 for a trusted executable first. The supervisor checks the digest and the enrollment response, and the child closes its listener when the parent pipe closes.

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
node rust/operator-interop.mjs rust/target/release/oth --load
npm run benchmark:native -- 60
```

For Windows use the .exe suffix with the operator test. Native benchmarks use fresh disposable accounts, local listeners and genuine hybrid signatures. One 32-transfer warm-up precedes the requested number of measured blocks. With-signing throughput includes the serial signer. Pre-signed timing starts at submission. Both stop at receipt. Every active tip and balance is checked separately. These measurements exclude WAN latency and are unsuitable as public capacity estimates.

## Release boundaries

The [TypeScript pipeline](TYPESCRIPT.md) owns browser, SDK and backend application sources. Generated JavaScript runs on Node.js for the application network, gateway, explorer and compatibility execution. The native and application networks keep separate ledgers. Device projects use platform languages alongside the [Rust wallet](../rust/mobile/README.md). Native transfer approval does not cover every wallet action. Android builds are debug packages, Windows builds lack publisher signing and iOS ships as source. Physical-device qualification, independently operated fault testing and external protocol and wallet audits remain open. Keep public launch disabled.
