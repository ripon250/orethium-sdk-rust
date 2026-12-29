use orethium_local::{
    Account, Client, DEFAULT_PORT, ERA_COUNT, REWARD_SLOTS, Result, SUPPLY, format_oth, parse_oth,
    valid_address,
};
use std::{
    env,
    io::{self, IsTerminal, Write},
    process::ExitCode,
};

const HELP: &str = "ORETHIUM LOCAL CLIENT
  oth portal GENESIS_PIN SOURCE_PORTS LISTEN_PORT [--supervised]  Local wallet and paired mining
  oth pool credential FILE          Create a new private pool capability
  oth pool serve GENESIS_PIN SOURCE_PORT LISTEN_PORT CONFIG   Local work and settlement service
  oth cluster serve DIRECTORY COMMITMENT [--supervised]   Run all local validator processes
  oth cluster audit DIRECTORY COMMITMENT   Replay and compare every local archive
  oth cluster fund DIRECTORY COMMITMENT ADDRESS SEQUENCE   Send 1000 local test OTH and verify
  oth node admission-plan DIR PIN NEXT NEXT_PIN CHALLENGE MOTION OUTPUT
  oth node endorse|accept-seat|governance|authorize-governed DIR PIN NEXT NEXT_PIN PLAN PLAN_SHA256 MOTION REPORTS
  oth node init DIRECTORY SEATS BASE_PORT    Provision a separate four- or seven-seat local chain
  oth node serve SEAT_DIRECTORY COMMITMENT  Run one standalone Rust validator and RPC server
  oth node sign TREASURY_DIRECTORY COMMITMENT SEQUENCE ADDRESS MICRO_OTH  Offline test transfer
  oth node inspect SEAT_DIRECTORY COMMITMENT  Replay the stopped validator archive
  oth node submit PORT GENESIS_HASH         Read signed JSON on stdin and verify finality
  oth node register DIRECTORY ID PRIVATE_IPV4       Create an independent operator
  oth node assemble DIR BASE TREASURY MANIFEST      Build a pinned enrollment
  oth node successor DIR BASE OLD_DIR PIN MANIFEST  Prepare a replacement roster
  oth node replace DIR OLD_DIR PIN MANIFEST         Replace selected seats, retain the rest
  oth node enroll DIR ROSTER_DIR PIN                Install pinned public configuration
  oth node authorize DIR PIN NEW_ROSTER_DIR NEW_PIN  Permit handoff at the current head
  oth node attest DIR PIN NEW_ROSTER_DIR NEW_PIN CHALLENGE REPORTS_DIR  Sign readiness only
  oth node preflight ROSTER PIN NEW_ROSTER_DIR NEW_PIN CHALLENGE REPORTS_DIR  Verify readiness
  oth node authorize-checked DIR PIN NEW_ROSTER_DIR NEW_PIN CHALLENGE REPORTS_DIR  Require matching quorum
  oth node adopt DIR PIN NEW_ROSTER_DIR NEW_PIN     Activate a certified retained seat in place
  oth node checkin DIR PIN                          Sign this seat's current attendance only
  oth node snapshot DIR PIN FILE                    Export a public certified snapshot
  oth node bootstrap DIR PIN FILE SHA3_DIGEST       Verify and import a pinned archive
  Node keys require a private passphrase via standard input. See docs/NATIVE-23.md.
  oth status [GENESIS_HASH]     Read chain status and committee size
  oth account ADDRESS [GENESIS_HASH]  Check an account without printing details
  oth account --show ADDRESS [GENESIS_HASH]  Show holdings on a private terminal
  oth verify [GENESIS_HASH]     Check commitments, transaction signatures and votes
  oth validate GENESIS_HASH [--watch]   Replay finalized native blocks, optionally follow the tip
  oth replica GENESIS_HASH      Validate proposals and certificates over stdio
  oth rpc GENESIS_HASH PORTS    Read pinned state via JSON-RPC over stdio
  oth gateway GENESIS_PIN SOURCE_PORTS LISTEN_PORT  Verify reads and relay signed transactions locally
  oth explorer GENESIS_PIN SOURCE_PORTS LISTEN_PORT [--supervised]   Read-only local HTML explorer
  oth reader GENESIS_PIN SOURCE_PORTS LISTEN_PORT  Serve verified read-only data over loopback
  oth mine PAIR_FILE GENESIS_HASH THREADS   Run local CPU mining until stopped
  oth proof JOB_FILE THREADS   Solve one offline work ticket or pool job
  oth gpu-job PAIR_FILE GENESIS_HASH   Fetch a ticket from your paired wallet
  oth gpu-job JOB_FILE START COUNT     Prepare a bounded WebGPU dispatch
  oth gpu-verify JOB_FILE START COUNT SOLUTION    Verify a device result locally
  oth gpu-return PAIR_FILE GENESIS_HASH JOB_FILE START COUNT SOLUTION
  oth address ADDRESS           Check mixed-case OTH formatting and checksum offline
  oth to-units AMOUNT           Convert OTH to integer micro-OTH offline
  oth from-units INTEGER        Format integer micro-OTH offline

Client RPC uses 127.0.0.1 only. Operator links require explicitly enrolled private IPs. Set OTH_PORT to change port 19748.";

fn client() -> Result<Client> {
    let port = match env::var("OTH_PORT") {
        Ok(value) => value.parse::<u16>()?,
        Err(env::VarError::NotPresent) => DEFAULT_PORT,
        Err(e) => return Err(e.into()),
    };
    if port == 0 {
        return Err("Invalid OTH_PORT".into());
    }
    Ok(Client::new(port))
}

const HIDDEN: &str = "ACCOUNT RESPONSE VALID - DETAILS HIDDEN";

fn display_holdings(
    out: &mut impl Write,
    details: &Account,
    show: bool,
    terminal: bool,
) -> Result<()> {
    if !show {
        writeln!(out, "{HIDDEN}")?;
        return Ok(());
    }
    if !terminal {
        return Err("Account details require an interactive terminal".into());
    }
    // The address is already known to the caller. Never echo it in the report.
    writeln!(out, "AVAILABLE  {} OTH", format_oth(details.balance))?;
    writeln!(out, "STAKED     {} OTH", format_oth(details.staked))?;
    writeln!(
        out,
        "DELEGATION REWARDS  {} OTH",
        format_oth(details.rewards)
    )?;
    writeln!(out, "MINED      {} OTH", format_oth(details.mined))?;
    writeln!(out, "NONCE      {}", details.nonce)?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = args.first().map_or("help", String::as_str);
    let params = &args[args.len().min(1)..];
    match (command, params) {
        #[cfg(feature = "node")]
        ("portal", args) => orethium_local::rpc::portal(args)?,
        #[cfg(feature = "node")]
        ("pool", args) => orethium_local::pool::command(args)?,
        #[cfg(feature = "node")]
        ("cluster", args) => orethium_local::cluster::command(args)?,
        #[cfg(feature = "node")]
        ("node", args) => orethium_local::node::command(args)?,
        ("replica", [pin]) => orethium_local::validator::serve(pin)?,
        ("rpc", [pin, ports]) => orethium_local::rpc::serve(pin, ports)?,
        #[cfg(feature = "node")]
        ("reader", args) => orethium_local::rpc::reader(args)?,
        #[cfg(feature = "node")]
        ("explorer", args) => orethium_local::rpc::explorer(args)?,
        #[cfg(feature = "node")]
        ("gateway", args) => orethium_local::rpc::writer(args)?,
        ("mine" | "proof" | "gpu-job" | "gpu-verify" | "gpu-return", args) => {
            orethium_local::miner::command(command, args)?
        }
        ("validate", [pin]) => orethium_local::validator::run(&client()?, pin, false)?,
        ("validate", [pin, flag]) if flag == "--watch" => {
            orethium_local::validator::run(&client()?, pin, true)?
        }
        ("help" | "--help" | "-h", []) => println!("{HELP}"),
        ("status", [] | [_]) => {
            let node = client()?;
            let s = match params.first() {
                Some(pin) => node.status_pinned(pin)?,
                None => node.status()?,
            };
            println!("{}  •  HEIGHT {}", s.chain_id, s.height);
            println!("PROFILE   {}", s.profile);
            if let Some(pin) = params.first() {
                println!("PINNED GENESIS  {pin}");
            }
            println!("CAP       {} OTH", format_oth(s.supply));
            println!("ISSUED    {} OTH", format_oth(s.issued));
            println!("MINED     {} OTH", format_oth(s.emission.mined));
            println!("ERA       {}/{}", s.emission.era, ERA_COUNT);
            println!("SLOT      {}/{}", s.emission.slot, REWARD_SLOTS);
            println!("REWARD    {} OTH", format_oth(s.emission.reward));
            println!("TIP       {}", s.tip);
            println!("TREASURY  {}", s.treasury);
            println!("COMMITTEE {}  •  QUORUM {}", s.seats(), s.quorum);
            if s.validators.is_empty() {
                println!("READY     NOT REPORTED");
            } else {
                println!("READY     {}/{}", s.ready_validators(), s.seats());
            }
            for v in s.validators {
                println!(
                    "V{}  {:7}  HEIGHT {}",
                    v.id,
                    if v.online { "ONLINE" } else { "OFFLINE" },
                    v.height
                );
            }
        }
        ("account", args) => {
            let show = args.first().is_some_and(|arg| arg == "--show");
            let [address, tail @ ..] = &args[usize::from(show)..] else {
                return Err("Expected an OTH address".into());
            };
            let node = client()?;
            let details = match tail {
                [pin] => node.account_pinned(address, pin)?,
                [] => node.account(address)?,
                _ => return Err("Unexpected account arguments".into()),
            };
            let mut out = io::stdout().lock();
            let terminal = out.is_terminal();
            display_holdings(&mut out, &details, show, terminal)?;
        }
        ("verify", [] | [_]) => {
            let report = client()?.verify(params.first().map(String::as_str))?;
            println!("GENESIS   {}", report.genesis);
            println!(
                "TRUST     {}",
                if report.pinned {
                    "PINNED GENESIS"
                } else {
                    "NODE-SUPPLIED GENESIS"
                }
            );
            println!("TIP       {}", report.tip);
            println!("HEIGHT    {}", report.height);
            println!("TX SIGS   {}", report.transactions);
            println!("VOTES     {}", report.votes);
            println!("COMMITMENTS AND SIGNATURES VERIFIED • LEDGER EXECUTION EXCLUDED");
        }
        ("address", [address]) => {
            if !valid_address(address) {
                return Err("Invalid OTH address or checksum".into());
            }
            println!("VALID OTH CHECKSUM");
        }
        ("to-units", [amount]) => println!("{}", parse_oth(amount)?),
        ("from-units", [text]) => {
            if !text.bytes().all(|b| b.is_ascii_digit()) || text.parse::<u64>()? > SUPPLY {
                return Err("Expected unsigned micro-OTH within the local supply".into());
            }
            println!("{}", format_oth(text.parse()?));
        }
        _ => return Err("Unexpected arguments. Run oth --help.".into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("OTH: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_details_require_consent_and_an_interactive_terminal() {
        let details = Account {
            address: "private-query".into(),
            balance: 995_999_999,
            staked: 3_000_000,
            rewards: 100_000,
            mined: 1,
            nonce: orethium_local::next_transaction_sequence(3).unwrap(),
        };
        assert_eq!(format!("{details:?}"), "Account { details hidden }");
        for terminal in [false, true] {
            let mut output = Vec::new();
            display_holdings(&mut output, &details, false, terminal).unwrap();
            assert_eq!(output, format!("{HIDDEN}\n").as_bytes());
        }
        let mut output = Vec::new();
        assert!(display_holdings(&mut output, &details, true, false).is_err());
        assert!(output.is_empty());
        display_holdings(&mut output, &details, true, true).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "AVAILABLE  995.999999 OTH\nSTAKED     3 OTH\nDELEGATION REWARDS  0.1 OTH\nMINED      0.000001 OTH\nNONCE      4\n"
        );
    }
}
