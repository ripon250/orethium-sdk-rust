# Build 22 · Governed operator admission

This optional private-network procedure gives each operator a way to verify a proposed change before issuing a local handoff permit. It applies to an existing roster of four or seven bonded seats. A replacement receives signing responsibility for the seat. Bond ownership, delegations, penalties and account balances follow the existing ledger rules.

**The old committee still finalizes the handoff block.** These checks do not change block validity, enable public registration, increase the committee size or launch a network. The earlier `authorize` and `authorize-checked` commands remain compatible and do not enforce this extra review. Operators who want this policy must agree to use `authorize-governed` and control access to their own signing vaults.

## What each participant checks

| Requirement | Four seats | Seven seats |
| --- | --- | --- |
| Distinct incumbent endorsements | At least 3 | At least 5 |
| Accepted incoming operators | Every new seat | Every new seat |
| Ready seats after replacement | At least 3 | At least 5 |
| Weight of endorsing incumbents | Strictly above two thirds | Strictly above two thirds |
| Certificate for the actual handoff | 3 distinct votes | 5 distinct votes |

Stake is counted in integer micro-OTH. Each seat contributes its remaining self-bond and active delegation. The check uses both the current stake table and the projected table obtained by executing the proposed handoff locally. Queued delegation can activate at an epoch boundary. Exactly two thirds fails. A large delegation cannot substitute for the required number of independent voting seats.

Every participating machine replays its own journal under an exclusive lock. It checks the current operator history, hybrid key separation, transport enrollment, active parent, roster commitments, retained identities and the same proposed transition. The admission procedure requires distinct private IPv4 addresses for the seats in each roster. Loopback aliases work for rehearsals. Addresses and public keys alone cannot prove that the operators, physical servers or organizations are independent.

## Prepare the parent and motion

1. Follow the private enrollment and replacement procedure in [the operator guide](OPERATORS-22.md). Each new operator generates an encrypted local identity, shares only the public registration and enrolls against the independently authenticated target roster. Existing operators retain their vault and append-only journal.
2. Pause submissions, compare the certified heads and stop the participating validator processes. Unresolved votes or permits must be reconciled through the normal protocol. Never delete a journal to clear a reservation.
3. Agree on a nonempty motion file of at most 1 MiB. Include the proposed operator changes, rationale, responsibilities and the process for handling an outage. Every participant must review the actual file and compare the pinned roster digests through a trusted channel. The program verifies exact bytes and cannot judge the quality of the motion.
4. Export the certified parent snapshot from an incumbent. Have each entrant verify the snapshot digest independently and replay the snapshot into its newly enrolled target vault. An entrant with a stale parent cannot accept the plan.

The PowerShell examples use `Read-OperatorSecret` to represent your local secret manager. It must pipe only the requested vault's passphrase to standard input. Keep passphrases, encrypted identities and local journals on their owning machines. `$pin` and `$target` are the authenticated current and target roster commitments.

~~~powershell
Read-OperatorSecret seat1 | oth node snapshot seat1 $pin parent.oth
Read-OperatorSecret incoming4 | oth node bootstrap incoming4 $target parent.oth $parentDigest
~~~

## Propose and independently sign

Generate one challenge for this motion and parent. Create the plan on one incumbent machine. The output file must be new.

~~~powershell
$challenge = node --input-type=module -e "import {randomBytes} from 'node:crypto'; console.log(randomBytes(32).toString('hex'))"
$proposal = Read-OperatorSecret seat1 | oth node admission-plan seat1 $pin next-roster $target $challenge motion.txt plan.json | ConvertFrom-Json
$planDigest = $proposal.planSHA256
~~~

Authenticate the SHA-256 of `plan.json` separately from the file. Review the current and target commitments, genesis, retained seats, parent height, tip, state root, stake tables, challenge, motion SHA-256 and validity window. The plan expires after 24 hours. The window uses the local clock, so synchronize clocks before the ceremony. A new parent, edited motion or changed roster requires a fresh plan.

Create a fresh local reports directory on each machine. Incumbents unlock the first directory. Entrants unlock the second directory and use the public current roster for the first. The two commands below run on separate machines.

~~~powershell
New-Item -ItemType Directory -Path reports
Read-OperatorSecret seat1 | oth node endorse seat1 $pin next-roster $target plan.json $planDigest motion.txt reports
Read-OperatorSecret incoming4 | oth node accept-seat current-roster $pin incoming4 $target plan.json $planDigest motion.txt reports
~~~

Exchange only the public `endorse-N.json` and `accept-N.json` reports. Each binds the role, seat and complete plan digest under a separate admission domain. Both ML-DSA-65 and SLH-DSA-SHA2-192f signatures must verify. Incumbent endorsements are distinct from incoming acceptances, vote reservations and block signatures. Reports are never overwritten.

## Verify and deliberately authorize

Run `governance` on each incumbent machine with the collected reports. It is read-only with respect to the ledger and returns `authorized=false`. Check the signed and total weights, ready-seat count, endorsers, entrants and pinned tip. An incumbent can inspect a successful tally even if it did not endorse. It must supply its own valid endorsement before it can issue a permit.

~~~powershell
Read-OperatorSecret seat1 | oth node governance seat1 $pin next-roster $target plan.json $planDigest motion.txt reports
~~~

Only after independent review, each approving incumbent can repeat verification while holding its own journal lock and append the ordinary durable local handoff permit.

~~~powershell
Read-OperatorSecret seat1 | oth node authorize-governed seat1 $pin next-roster $target plan.json $planDigest motion.txt reports
~~~

Here `authorized=true` refers only to that one local permit. The plan deadline limits when the permit can be issued. It does not revoke an already persisted permit. Before the deadline, coordinate enough operators to finish the ceremony. The normal block vote and certificate checks remain mandatory.

Restart the incumbent committee, compare `oth_getPeerHealth`, then submit `oth_handoff` for the agreed target. Verify the finalized certificate before incoming operators bootstrap the post-handoff snapshot and retained operators adopt the new commitment. Follow [the finalization procedure](OPERATORS-22.md#finalize-and-switch).

## Reproduce the private checks

From the source root, run the isolated admission test and the separate seven-seat rehearsal.

~~~powershell
cargo test --locked --release --manifest-path rust/Cargo.toml --lib node::admission
cargo test --locked --release --manifest-path rust/Cargo.toml --test admission
cargo build --locked --release --manifest-path rust/Cargo.toml
node rust/operator-interop.mjs rust/target/release/oth.exe --stake --seven
~~~

Use the executable without the `.exe` suffix on Unix systems. The admission test creates fresh vaults, processes and loopback listeners. It checks a stale entrant, expired or altered plans, mismatched signer roles, changed motion, missing approval, each altered signature component, double authorization and a real certified handoff. It then submits a payment with the retired operator and one retained seat offline. The seven-seat rehearsal also covers staking, rewards, failover and restoration. Both runs use a single physical machine.
