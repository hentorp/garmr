// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Puts the detection content of the repository into the binary, for `garmr init`:
//! a new installation has to detect something, and the binary may be all there is.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

const CONTENT: [&str; 3] = ["rules", "correlations", "policies"];

fn files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files(&path, out)?;
        } else if path
            .extension()
            .is_some_and(|e| ["yml", "yaml", "toml"].iter().any(|x| e == *x))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let here = env::var("CARGO_MANIFEST_DIR").expect("set by cargo");
    let root = Path::new(&here).join("../..").canonicalize()?;
    let mut all = Vec::new();
    for dir in CONTENT {
        println!("cargo:rerun-if-changed={}", root.join(dir).display());
        files(&root.join(dir), &mut all)?;
    }
    all.sort();
    let mut code = String::from("&[\n");
    for path in &all {
        let name = path.strip_prefix(&root).expect("found below it");
        code += &format!(
            "    ({:?}, include_str!({:?})),\n",
            name.to_str().expect("a UTF-8 file name"),
            path.to_str().expect("a UTF-8 path"),
        );
    }
    code += "]\n";
    let out = PathBuf::from(env::var("OUT_DIR").expect("set by cargo"));
    fs::write(out.join("content.rs"), code)
}
