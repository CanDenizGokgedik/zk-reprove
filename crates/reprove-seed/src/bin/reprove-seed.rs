//! Creates seed files and moves them between machines. See the usage text below.

use reprove_seed::{create, id, load, load_protected, store, store_protected, Error};
use std::{path::Path, process::ExitCode};
use zeroize::Zeroizing;

const USAGE: &str = "\
usage:
  reprove-seed new <seed file>                     create a random seed
  reprove-seed id <seed file>                      show a public name for the seed
  reprove-seed protect <seed file> <copy>          write a copy encrypted under a passphrase
  reprove-seed unprotect <copy> <seed file>        turn such a copy back into a seed file

Existing files are never overwritten. Passphrases are asked for on the terminal.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["new", file] => create(file.as_ref()),
        ["id", file] => load(file.as_ref()),
        ["protect", file, copy] => protect(file.as_ref(), copy.as_ref()),
        ["unprotect", copy, file] => unprotect(copy.as_ref(), file.as_ref()),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(seed) => {
            println!("seed {}", id(&seed));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn protect(file: &Path, copy: &Path) -> Result<reprove_rand::Seed, Error> {
    let seed = load(file)?;
    let passphrase = ask("New passphrase: ")?;
    if *passphrase != *ask("Again: ")? {
        return Err(std::io::Error::other("the passphrases differ").into());
    }
    store_protected(copy, &seed, &passphrase)?;
    Ok(seed)
}

fn unprotect(copy: &Path, file: &Path) -> Result<reprove_rand::Seed, Error> {
    let seed = load_protected(copy, &ask("Passphrase: ")?)?;
    store(file, &seed)?;
    Ok(seed)
}

fn ask(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt).map(Zeroizing::new)
}
