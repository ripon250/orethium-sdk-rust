# Run the Rust wallet portal

This lab runs on loopback. Use disposable test assets and a private OS account. The Rust executable serves the UI and verifies the source history against your genesis. The browser handles keys and signatures locally. This network is independent of the application preview. An address can appear on both with different balances.

## Start a committee

Follow [the local committee instructions](BUILD-23.md#run-a-local-committee-entirely-in-rust) for the binary, vault passphrase on stdin and private work directory. Keep the enrollment commitment and genesis hash from initialization. They identify different things.

~~~text
oth node init lab23 4 23800
oth cluster serve lab23 COMMITMENT
~~~

While the supervisor is running, open another terminal. Replace GENESIS_PIN with the exact genesis hash and use the enrollment's RPC port. For multiple sources use a comma-separated list of ports belonging to the same committee. Port 0 for the last argument selects an available local port.

~~~text
oth portal GENESIS_PIN 23810 19890
~~~

Open http://127.0.0.1:19890/ directly. Keep the service on loopback. Check the genesis against the initialization output. Close the service before leaving the machine. A malicious browser extension or compromised host can access an unlocked wallet.

## Fund and send

1. Choose a unique password of at least 16 characters. Create a Suite 04 wallet. Store the encrypted backup separately from the password. Lock the wallet, import the file and check the complete address before funding.
2. Copy your mixed-case OTH address. Supply the vault passphrase over stdin in a separate terminal for this first treasury payment. For later payments use the next sequence.

~~~text
oth cluster fund lab23 COMMITMENT RECIPIENT_ADDRESS 1
~~~

3. Check the balance for 1,000 test OTH. To send, choose a second test address and enter an amount with at most six decimal places. For staking, choose a seat and review the amount. Review a reward claim separately. Confirm only after checking the address, network and action.
4. Save the transaction ID. After a timeout, check the explorer and account nonce before retrying. Use the same genesis pin and sources when running the explorer.

## Mine with the browser or a paired worker

Start browser mining explicitly or pair a local worker. For a paired session, protect the downloaded OTH-PAIR-2 ticket and use the command shown by the wallet. For example, with the ticket in the working directory, run

~~~text
oth mine oth-worker.json GENESIS_PIN 1
~~~

Keep the portal open, unlocked and in the foreground. The miner submits candidate work to the portal. It receives no signing key. The browser checks work and signs eligible claims with both components of Suite 04. Waiting for a slot is normal. Check the confirmed balance for credits. Stop mining before leaving the device. Stop revokes the current pairing and lock stops mining. A missed heartbeat expires a ticket after 60 seconds. Outside mining the wallet locks after five idle minutes.

The [private pool](POOL-23.md) uses a separate protocol and explicit operator approvals. Never send a wallet backup or passphrase to a pool.

## Client integration

The native gateway accepts an ordered batch of signed transactions through oth_submitActions. The allowed actions are transfer, multi-recipient payment, stake, unstake, claim rewards, token transfer and mining. The older submission method accepts transfers only. A read-only endpoint refuses writes. Client applications must authenticate the chain, validate the review summary, sign locally and reconcile receipts after uncertain results. Do not expose the application or native gateway to the public internet.
