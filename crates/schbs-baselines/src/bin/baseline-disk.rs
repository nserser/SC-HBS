fn main() {
    if let Err(e) = schbs_baselines::disk::cli(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("Rejected: {e}");
        std::process::exit(1)
    }
}
