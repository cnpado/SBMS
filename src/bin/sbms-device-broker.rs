#![windows_subsystem = "windows"]

fn main() {
    // No profile loading, UI initialization, logging or network activity here.
    if sbms::device_broker::run_broker(std::env::args().skip(1)).is_err() {
        std::process::exit(1);
    }
}
