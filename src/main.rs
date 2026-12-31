fn main() {
    let builder = std::thread::Builder::new()
        .name("rebut-main".into())
        .stack_size(8 * 1024 * 1024);
    let handle = builder
        .spawn(rebut::interface::cli::run)
        .unwrap_or_else(|e| {
            eprintln!("failed to spawn main thread: {}", e);
            std::process::exit(1);
        });
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}
