fn main() {
    if std::env::args_os().len() != 1 || greyward_application_security::folders::serve().is_err() {
        eprintln!("Folder verification unavailable");
        std::process::exit(1);
    }
}
