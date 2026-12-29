# Build 22 · Replace a signing operator

Use this procedure only on the standalone private Rust network. Start with [independent enrollment](NATIVE-22.md#enrollment-and-trust). Keep all hosts on a mutually reachable private IPv4 network. Keep each RPC listener on loopback. Use the same compatible binary on every validator and reader before issuing the first Build 22 handoff.

| Fixed rule | Four seats | Seven seats |
|---|---:|---:|
| Valid signatures required on each vote | Both Suite 04 components | Both Suite 04 components |
| Distinct votes for finality | 3 | 5 |
| Concurrent unavailable seats tolerated with all other seats agreeing | 1 | 2 |
| Genesis bond per seat | 10,000 test OTH | 10,000 test OTH |
| Reward interval | 10 blocks | 10 blocks |

The bond, its penalties and its accrued owner rewards stay in the same seat. The operator receives signing authority only. A rotation does not issue OTH, collect a second genesis bond or transfer a wallet balance. Anyone considering a replacement should review the existing bond owner's continued exposure to penalties. Keep the owner's original keys protected offline. Public admission, changing the seat count and transferring bond ownership are outside this private protocol.

## Check the running network

Run the following on each machine with the local RPC helper from the [native guide](NATIVE-22.md#local-rpc-and-websocket-heads). Change its loopback port to the one assigned to that seat. Every probe contacts only the configured peers.

~~~powershell
Invoke-OrethiumLocalRpc oth_sync
$health = Invoke-OrethiumLocalRpc oth_getPeerHealth
$health.peers | Format-Table id,status,height,tip,reservation,permit
$stake = Invoke-OrethiumLocalRpc oth_getStake
$stake.seats | Format-Table id,operator,bondOwner,selfStake,active,queued,proposerWeight
~~~

Compare the commitment, genesis, height, tip and state root independently. A healthy full mesh reports every seat in **synced** from each host. Each row describes a direct authenticated observation or an unreachable host. The local seat uses its journal. An unavailable host may be offline, blocked, misconfigured or failing authentication. Resolve disagreements before rotation. **availableForNewBatch** counts synchronized seats with neither a vote reservation nor a permit. **reservationCandidates** counts only locks that could reach quorum with compatible free voters. Both are point-in-time estimates. Neither can authorize a transaction.

## Prepare one replacement

This example replaces seat 4 and leaves the remaining seats in place. Use a new directory and secret on the incoming machine. The commands use the same secret-manager placeholder as the native guide. Exchange only the signed public registration and verify the operator's identity independently.

~~~powershell
Read-OperatorSecret incoming4 | oth node register incoming4 4 10.42.0.24
~~~

On a coordinating machine, put the new public registration file in the working directory as incoming4.json. In PowerShell 7 create a JSON array even for a single seat. Set **$pin** to the independently verified current enrollment commitment. The current public configuration is in roster/committee.json.

~~~powershell
$entry = Get-Content -Raw incoming4.json | ConvertFrom-Json
ConvertTo-Json -InputObject @($entry) -Depth 8 | Set-Content -Encoding utf8NoBOM replacements.json
$plan = oth node replace next-roster roster $pin replacements.json | ConvertFrom-Json
$target = $plan.commitment
$plan.retained
~~~

To replace several seats, supply their fresh registrations once each in ascending ID order. To replace every seat, use **oth node successor**. Each retained seat keeps its exact hybrid signing key, transport identity, IP address and port. A new operator cannot reuse a retired signing component or a key from another seat. The certificate reader and execution engine both enforce signing-key history. There is a maximum of 64 transitions. Independently reproduce the proposed roster, check every retained ID, confirm the genesis and target pins, then distribute next-roster/committee.json. Enroll only the incoming operator.

~~~powershell
Read-OperatorSecret incoming4 | oth node enroll incoming4 next-roster $target
~~~

The new operator cannot start voting before verified replay includes the handoff. Existing retained seats must keep their original directories, including identity.oth, votes.oth and committee.json.

## Verify readiness before authorizing

Pause submissions. Synchronize the old operators, compare certified tips, check for outstanding reservations and stop the services. Choose one fresh public challenge per ceremony. A coordinator can generate it once with the following command.

~~~powershell
$challenge = node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
~~~

Confirm the same challenge with every participant. Create a fresh local reports directory on each host and sign readiness using the local operator's seat directory. The command refuses a pending reservation, an earlier permit, an inactive identity or a transition that fails execution.

~~~powershell
New-Item -ItemType Directory -Path reports
Read-OperatorSecret seat1 | oth node attest seat1 $pin next-roster $target $challenge reports
~~~

Exchange only the generated seat-N.json reports through trusted channels. Keep the original filenames. Each report binds the seat, genesis, current and proposed commitments, challenge, height, block hash and state root to both signatures under a separate readiness domain. Collect an agreeing quorum, preferably every operator. Check the public reports first, then use the same reports on each authorizing machine.

~~~powershell
oth node preflight roster $pin next-roster $target $challenge reports
Read-OperatorSecret seat1 | oth node authorize-checked seat1 $pin next-roster $target $challenge reports
~~~

**preflight** verifies the reports without using private keys. A successful result still says **authorized=false**. Readiness is a statement about a past observation and does not reserve a vote. **authorize-checked** requires the local seat's own report, verifies the quorum again and compares it with the locked journal before persisting the permit. Do not reuse challenges, mix ceremonies, restart submissions or issue conflicting authorizations. The original manual **authorize** command remains available and omits this readiness exchange.

## Finalize and switch

Restart the old roster and verify **handoffWithQuorum** matches the target. Issue the handoff once. Confirm its dedicated block and compare the returned hash, state root and commitment across hosts.

~~~powershell
Invoke-OrethiumLocalRpc oth_getPeerHealth
Invoke-OrethiumLocalRpc oth_handoff @($target)
Invoke-OrethiumLocalRpc oth_getOperators
~~~

The old cohort signs this block. The incoming keys start at the next height. Stop the old services, export the public snapshot and distribute its independently verified digest. On the incoming host, verify and replay it. A retained host that missed the transition must first import the same snapshot under its old pin, preserving the local certified prefix.

~~~powershell
Read-OperatorSecret seat1 | oth node snapshot seat1 $pin transition.oth
Read-OperatorSecret incoming4 | oth node bootstrap incoming4 $target transition.oth $snapshotDigest
Read-OperatorSecret seat1 | oth node adopt seat1 $pin next-roster $target
Read-OperatorSecret seat1 | oth node inspect seat1 $target
Read-OperatorSecret seat1 | oth node serve seat1 $target
~~~

Repeat **adopt** for each retained seat. It writes only a public committee file named with the new commitment. It checks identity continuity and the locally certified transition without copying the signing key, truncating the journal or resetting the old lock. Start the incoming seat with its own directory and the new commitment. Verify **active**, **synced**, the target keys and the original genesis from each machine. Keep the replaced signer offline.

## Check attendance, stake and rewards

Optional check-ins on new Build 22 handoffs require the current operator's key under **checkin-v2**. Genesis and historical enrollments retain the previous **checkin-v1** rules for replay. A certified switch to the new policy cannot revert. An existing check-in for the same seat still counts for the current epoch. To generate an attendance transaction, stop just that seat after synchronizing, then run the following command.

~~~powershell
$checkin = Read-OperatorSecret seat1 | oth node checkin seat1 $target
~~~

Restart the operator. From another terminal or after restoring service in the current one, submit the signed JSON to an active local operator. Set **$genesis** to the original independently pinned genesis hash.

~~~powershell
$checkin | oth node submit 24010 $genesis
Invoke-OrethiumLocalRpc oth_getStake @($address)
~~~

The check-in command signs only the journal-derived seat, epoch, anchor, installation and sequence after checking eligibility. It cannot produce a transfer or accept user-supplied transaction data. Check-ins cannot land at the epoch boundary. A consenting quorum starts attendance-based reward eligibility in the next epoch. Operators must then keep checking in each epoch for their seat and its delegators to receive rewards.

Stake values are integer micro-OTH. **stake** increases delegated principal. At the end of every tenth block, queued principal becomes active. **unstake** returns principal and reduces any affected active amount immediately. Proposer weight equals the remaining self-bond plus active delegation. More weight changes proposal scheduling while each enrolled seat still contributes at most one vote to finality.

At the boundary the ledger distributes up to 25 test OTH from the existing reward reserve using the previous active balances. It rounds each share down in micro-OTH. Unallocated amounts remain in the reserve. **claimRewards** pays accrued rewards to their owner. A rotated signer cannot collect the previous bond owner's rewards simply by signing blocks.

## Recover and reproduce

After an interruption, compare **oth_getPeerHealth**, request **oth_sync**, then try **oth_recover**. A proposer can relay an independently supported certificate while abstaining when its own lock or permit conflicts. An incompatible permit cannot add to an ordinary proposal's vote count. A fully locked 2–2 or 4–3 conflict halts. Preserve every journal and investigate. Never remove a reservation, clone a seat or downgrade an active voting directory.

~~~powershell
node rust/operator-interop.mjs rust/target/release/oth.exe --stake
node rust/operator-interop.mjs rust/target/release/oth.exe --seven --stake
cargo test --release --locked --manifest-path rust/Cargo.toml node::recovery
~~~

These exercises use disposable local processes and loopback addresses. They cover rotation, independently signed readiness, altered signatures, quorum loss, recovery, activation, historical key rejection, stake and reward accounting. They do not demonstrate separate physical failure domains, remove the need for rollback protection or establish public-network safety.

## Additional Build 22 commands

For private replacement, review the [signed admission plan](ADMISSION-22.md) before authorizing a handoff. The governed procedure is optional. Participants must agree to use it. For local testing with one administrative password, see [direct Rust supervision](BUILD-22.md#run-a-local-committee-entirely-in-rust). Never give the local supervisor an independently administered operator vault.
