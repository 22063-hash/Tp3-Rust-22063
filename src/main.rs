use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if let Err(e) = iocguard::run(&args) {
        eprintln!("Error: {}", e);
        process::exit(1);
    }
}
