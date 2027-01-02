// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! `GARMR_CA_FILE`, for the programs that reach garmr over the network (`garmr pgaudit`
//! and `garmr-mcp`). The public CAs are built in and the system's are not read, so a
//! garmr with a certificate from a company's own CA needs to be told about it here.

use anyhow::{Context, Result};

/// The certificates in `GARMR_CA_FILE`, to trust beside the built-in ones. None if it is
/// not set.
pub(crate) fn certificates() -> Result<Vec<reqwest::Certificate>> {
    let Some(path) = std::env::var_os("GARMR_CA_FILE").filter(|p| !p.is_empty()) else {
        return Ok(Vec::new());
    };
    let read = || -> Result<Vec<reqwest::Certificate>> {
        let certs = reqwest::Certificate::from_pem_bundle(&std::fs::read(&path)?)?;
        anyhow::ensure!(!certs.is_empty(), "no PEM certificate in the file");
        Ok(certs)
    };
    read().with_context(|| format!("GARMR_CA_FILE {}", path.to_string_lossy()))
}
