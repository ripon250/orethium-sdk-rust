# Build 22 · Private Rust validator network

Orethium and OTH are working names. Use disposable identities, private networks and test assets. Public launch remains disabled. This guide applies to the standalone Rust chain. Keep the application Devnet ledger and its keys separate. Every operator must run a compatible native build before a transition.

## Reproduce on one machine

From the source checkout, run these commands in PowerShell with the release toolchain in your path. The executable itself runs independently of the test driver.

~~~powershell
npm ci --ignore-scripts
cargo test --manifest-path rust/Cargo.toml --locked --release
cargo build --manifest-path rust/Cargo.toml --locked --release --bin oth
node rust/node-interop.mjs rust/target/release/oth.exe
node rust/operator-interop.mjs rust/target/release/oth.exe --stake --load
node rust/operator-interop.mjs rust/target/release/oth.exe --seven --stake
~~~

The first exercise checks four and seven seats, proposer interruption, quorum loss, mining, payments and restart. The operator exercise uses four loopback addresses by default or seven with **--seven**. Each run replaces the whole committee, replays its public snapshot, replaces one more seat, tests signed readiness and confirms that the retained seats keep their original vaults and journals. It also checks the WebSocket feed, continues payments with only a quorum online and replays the chain from genesis. Add **--stake** to exercise delegation, epoch activation, reward claims and withdrawal. Add **--load** for a further 1,024 payments.

The load test submits 64 batches of 16 individually signed Suite 04 payments, takes seat 1 offline for 16 batches and checks its recovered tip before continuing. It verifies every active peer's account balance and head after each batch. The wall-clock rate includes restart and extra checks. The per-phase rates time through the confirmed RPC receipt, separately including and excluding sequential wallet signing. No result from this single machine establishes capacity across multiple physical servers.

## Enrollment and trust

Choose four or seven operators. Generate the signing, transport and vault keys on each operator's own machine. Keep the treasury separate from voting seats. Protect each data directory under a dedicated operating-system account. Store a distinct high-entropy passphrase per directory in a trusted secret manager. The key commands read a single line of 20 to 1,024 bytes from standard input and refuse a terminal. The examples use **Read-OperatorSecret** as a placeholder for your secret manager's command. No such utility is bundled. Keep secrets out of arguments, history and logs.

1. Choose an unused base port. With base 24000 and four seats, seat 1 uses peer port 24000 and seat 4 uses 24003. RPC ports are 24010 through 24013 on 127.0.0.1 only. Allow the peer port only from the enrolled hosts on a private network.
2. Choose an IPv4 address bound to each operator machine. Use private IPv4 or loopback. The last octet must be between 1 and 254. Route traffic with a matching source address and avoid address translation. Proxies, public addresses, wildcard binds and DNS names are unsupported. Keep clocks synchronized.
3. Generate the treasury with ID 0. Each operator independently registers one ordered ID, starting at 1. The following lines illustrate two different hosts.

~~~powershell
Read-OperatorSecret treasury | oth node register treasury 0 127.0.0.1
Read-OperatorSecret seat1 | oth node register seat1 1 10.42.0.11
~~~

Only exchange the **public** registration.json files. Never send enrollment.oth, identity.oth, votes.oth or passphrases to a coordinator. The treasury registration reveals only the payment address. Each seat registration binds its operator ID, IP address and transport public key to its Suite 04 public key with both ML-DSA-65 and SLH-DSA-SHA2-192f signatures. The live handshake also authenticates the transport key. Confirm registrations with the individual operators through independent trusted channels. A signature by itself cannot identify an operator's real-world owner.

4. Combine the four or seven seat registrations into one ordered UTF-8 JSON array. Supply the treasury address separately. The following commands show PowerShell 7.

~~~powershell
$treasury = (Get-Content -Raw treasury-registration.json | ConvertFrom-Json).treasury
$entries = 1..4 | ForEach-Object { Get-Content -Raw "operator-$_.json" | ConvertFrom-Json }
ConvertTo-Json -InputObject @($entries) -Depth 8 | Set-Content -Encoding utf8NoBOM registrations.json
oth node assemble roster 24000 $treasury registrations.json
~~~

5. Exchange the public roster/committee.json file. Independently confirm its returned commitment, genesis hash, network ID and each seat's IP and keys. Operators can repeat assembly in a fresh directory to reproduce the pins. A commitment learned solely from the same party that supplied the files cannot establish their authenticity.
6. Enroll each local directory with its verified commitment. Enrollment consumes the encrypted temporary key file and refuses to overwrite a prior identity. Keep the treasury offline.

~~~powershell
Read-OperatorSecret treasury | oth node enroll treasury roster $commitment
Read-OperatorSecret seat1 | oth node enroll seat1 roster $commitment
Read-OperatorSecret seat1 | oth node serve seat1 $commitment
~~~

Start each remaining operator on its own host in the same way. The local RPC service has access to public account data and accepts signed batches. Keep the listener private. Apply host-level access controls. A process running on the same computer could submit transactions that have already been signed.

The peer handshake requires TLS 1.3, X25519MLKEM768, AES-256-GCM, the enrolled raw transport identity and two post-quantum signatures bound to that TLS session and the ordered roster. A transport key alone cannot authorize a vote. Enrollment and handoff are permissioned operations for this experimental network.

## Local RPC and WebSocket heads

Send JSON-RPC 2.0 over HTTP/1.1 to the chosen operator's loopback port, with an unsigned integer ID, JSON content type, explicit length and positional parameters. Browser-originated requests are rejected. This PowerShell function issues public calls on seat 1.

~~~powershell
function Invoke-OrethiumLocalRpc {
    param([string]$Method, [object[]]$Arguments = @())
    $body = @{jsonrpc='2.0'; id=1; method=$Method; params=$Arguments} | ConvertTo-Json -Depth 64 -Compress
    $reply = Invoke-RestMethod -Uri 'http://127.0.0.1:24010/rpc' -Method Post -ContentType 'application/json' -Body $body
    if ($reply.error) { throw $reply.error.message }
    $reply.result
}
Invoke-OrethiumLocalRpc oth_getHead
Invoke-OrethiumLocalRpc oth_getValidators
Invoke-OrethiumLocalRpc oth_getOperators
~~~

| Call | Positional arguments | Interpretation |
|---|---|---|
| oth_getOperators | [] | Current signing keys, activation height, roster commitment and whether this service is still active |
| oth_getPeerHealth | [] | Authenticated peer observations, compatible reservations, available voters and handoff status |
| oth_getStake | [] or [address] | Bond owners, active signing addresses, delegated stake, proposer weights, rewards and optional per-address positions |
| oth_getValidators | [] | Seat count, full quorum, required signatures and transition count |
| oth_getHead | [] | Latest local finalized height, tip, state root and proposer order |
| oth_getBlock | [height] | Full certificate or genesis |
| oth_submit | [[signedTransactions...]] | Propose a bounded batch and return its certificate |
| oth_sync | [] | Request up to 128 missing links from enrolled peers |
| oth_recover | [] | Reconcile reservations and attempt a justifiable certificate |
| oth_handoff | [targetCommitment] | Request a dedicated transition with prior offline approvals |

For a read-only feed, connect a local native client to ws://127.0.0.1:24010/ws. The server sends the current head and then JSON-RPC notifications named oth_head with the head in params.head. No subscription message is required. The feed is limited to four connections and accepts ping, pong and close control frames. Browser origins and application messages are rejected. A stalled client may miss intermediate heights. Read missing certificates in order, starting from an independently pinned genesis. Use the CLI for replay when possible.

~~~powershell
$env:OTH_PORT = '24010'
oth validate $genesis
~~~

## Rotate signing operators

A dedicated transition block commits the target enrollment and signing keys under the **old** committee's certificate. The new operators sign from the following height. Stake and reward ownership remain with the original bonded seats. Historical evidence is checked against the key active at its reported height. The roster size stays fixed and history is capped at 64 transitions. Every replaced seat needs two fresh signing components and a new transport identity. For individual replacements, signed readiness checks and the new attendance policy, read the [Build 22 operator procedure](OPERATORS-22.md). The steps below rotate all seats.

1. Have all incoming operators run register with fresh directories, passphrases and operator identities. Collect and authenticate the new registrations as above. Check every host can reach its intended peers over the private network.
2. Build the new public configuration using the active roster. The treasury and genesis remain unchanged. Distribute next-roster/committee.json and verify the returned target commitment independently.
3. Enroll the new seats. They cannot serve before a certified transition is replayed.

~~~powershell
oth node successor next-roster 24000 roster $commitment next-registrations.json
Read-OperatorSecret incoming1 | oth node enroll incoming1 next-roster $target
~~~

4. Pause submissions and synchronize the old committee. Check every old seat agrees on the same tip and has no pending vote. Stop the old services and inspect their journals. Prefer [signed readiness and authorize-checked](OPERATORS-22.md#verify-readiness-before-authorizing) across hosts. The manual authorize command below assumes the operators already verified the same head and target independently. Use only one authorization method per seat. A permit is signed, persisted and tied to that exact parent. It restricts the seat's next vote. Inconsistent permits can halt the network. There is no operator override to erase a permit or a reservation.

~~~powershell
Read-OperatorSecret seat1 | oth node inspect seat1 $commitment
Read-OperatorSecret seat1 | oth node authorize seat1 $commitment next-roster $target
Read-OperatorSecret seat1 | oth node serve seat1 $commitment
~~~

5. Start all authorized old peers. Request the transition once. Verify the returned hash, target and height on every old seat. Each voter checks its own permit. Three votes out of four seats or five out of seven remain necessary, with both component signatures on every vote.

~~~powershell
Invoke-OrethiumLocalRpc oth_handoff @($target)
Invoke-OrethiumLocalRpc oth_getOperators
~~~

6. Stop the old services. Export the certified public snapshot, verify the expected tip and relay only that snapshot and its independently authenticated digest. Import it into all incoming directories. Start the new services and compare active status, state roots and voting keys. Keep old machines offline and preserve their audit journals.

~~~powershell
Read-OperatorSecret seat1 | oth node snapshot seat1 $commitment transition.oth
Read-OperatorSecret incoming1 | oth node bootstrap incoming1 $target transition.oth $snapshotDigest
Read-OperatorSecret incoming1 | oth node inspect incoming1 $target
Read-OperatorSecret incoming1 | oth node serve incoming1 $target
~~~

A new seat may import earlier checkpoints before the transition to shorten its final catch-up. A pre-transition snapshot alone cannot activate its replacement keys. Successful journal replay never restores a key's eligibility after its recorded retirement.

## Snapshot verification and recovery

The portable snapshot contains public certificates, pinned genesis, height and tip. The SHA3-256 digest covers its exact bytes. Import replays every transition and hybrid vote from genesis, checks the current local prefix, rejects rollback, rejects trailing bytes, then verifies each frame again during append. This format preserves full history. It does not trust an arbitrary state dump or accelerate validation by skipping signatures. Limits are one million blocks and four MiB per encoded block. A partial local write must be handled as an integrity incident. Never truncate an ambiguous journal tail.

If submissions stall, first request oth_sync from each available seat and compare their certified tips. After restoring the required connectivity, request oth_recover. The proposer compares authenticated reservations on the same parent, tries a quorum-capable candidate and preserves prior locks. A conflicting leader may relay a valid result without signing it. An isolated stale reservation can be superseded only by enough unlocked operators. If neither candidate can obtain a valid certificate, such as a fully locked two-against-two split, the service halts. Do not erase a reservation, clone an identity, restore an older disk image or reinitialize a lost journal to obtain another vote.

The local tests cover minority conflicts, safe halting, certified replay, wrong pins, altered snapshots, offline seats and independent operator handoff. They cannot demonstrate physical host independence, protection against complete disk rollback or liveness under every Byzantine partition. Separate server testing, external rollback witnesses, independent security review and public-network readiness assessment remain outstanding.

## Additional Build 22 commands

For private replacement, review the [signed admission plan](ADMISSION-22.md) before authorizing a handoff. The governed procedure is optional. Participants must agree to use it. For local testing with one administrative password, see [direct Rust supervision](BUILD-22.md#run-a-local-committee-entirely-in-rust). Never give the local supervisor an independently administered operator vault.
