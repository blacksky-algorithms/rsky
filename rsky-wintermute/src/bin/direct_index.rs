use clap::Parser;
use color_eyre::Result;
use rsky_wintermute::outbound;
use rsky_wintermute::reconcile::direct::{Options, index_repo, recount_profile};

#[derive(Debug, Parser)]
#[command(name = "direct_index")]
#[command(about = "Directly fetch and index a repo, bypassing queues")]
struct Args {
    /// DIDs to index (comma-separated or multiple --did flags)
    #[arg(long = "did", num_args = 1..)]
    dids: Vec<String>,

    /// PostgreSQL connection URL
    #[arg(long, env = "DATABASE_URL")]
    database_url: String,

    /// Delete indexed records the repo no longer holds
    #[arg(long)]
    prune: bool,

    /// Index only records missing from a table they belong in, or changed
    #[arg(long)]
    missing_only: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    color_eyre::install()?;
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    // Parse all DIDs from args (supporting comma-separated)
    let dids: Vec<String> = args
        .dids
        .iter()
        .flat_map(|d| d.split(',').map(|s| s.trim().to_string()))
        .filter(|d| !d.is_empty() && d.starts_with("did:"))
        .collect();

    if dids.is_empty() {
        eprintln!("No valid DIDs provided");
        return Ok(());
    }

    println!("Will index {} DIDs directly to PostgreSQL", dids.len());

    // Setup database pool
    let pool = rsky_wintermute::config::create_pg_pool(
        &args.database_url,
        rsky_wintermute::config::pg_pool_config(16),
    )?;
    for did in &dids {
        println!("\n=== Processing {} ===", did);
        match process_did(&pool, did, &args).await {
            Ok(count) => println!("Successfully indexed {} records for {}", count, did),
            Err(e) => eprintln!("Failed to index {}: {}", did, e),
        }
    }

    println!("\nDone!");
    Ok(())
}

async fn process_did(pool: &deadpool_postgres::Pool, did: &str, args: &Args) -> Result<usize> {
    let options = Options {
        prune: args.prune,
        missing_only: args.missing_only,
        current_only: false,
    };
    let report = index_repo(pool, &outbound::client()?, did, options).await?;
    println!("  Found {} records", report.records);
    if report.behind {
        println!("  Prune skipped: the repo is older than what is indexed");
    }
    if let Some(pruned) = report.pruned {
        println!(
            "  Pruned: {} absent from the repo, {} still indexed",
            pruned.absent, pruned.remaining
        );
        println!("  Evicted: {} of others from its lists", pruned.evicted);
    }
    println!(
        "  Indexed: {}, Skipped: {}, Failed: {}",
        report.indexed, report.skipped, report.failed
    );
    if args.missing_only {
        println!("  Already indexed: {}", report.unchanged);
    }

    println!("  Updating profile aggregates...");
    recount_profile(pool, did).await?;
    Ok(report.indexed)
}
