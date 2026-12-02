//! Trusted local benchmark IPC only, not a network or approval API.
use crate::Result;
use std::io::{BufRead, Read, Write};
pub fn serve(mut execute: impl FnMut(&[&str]) -> Result<()>) -> Result<()> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    writeln!(output, "READY")
        .and_then(|_| output.flush())
        .map_err(|_| "IPC ready")?;
    loop {
        let mut line = Vec::new();
        let n = (&mut input)
            .take(65537)
            .read_until(b'\n', &mut line)
            .map_err(|_| "IPC read")?;
        if n == 0 {
            return Ok(());
        }
        if n > 65536 || line.last() != Some(&b'\n') {
            return Err("IPC command limit");
        }
        line.pop();
        let line = std::str::from_utf8(&line).map_err(|_| "IPC UTF8")?;
        if line == "quit" {
            return Ok(());
        }
        let parts: Vec<_> = line.split('\t').collect();
        match execute(&parts) {
            Ok(()) => writeln!(output, "OK"),
            Err(e) => writeln!(output, "ERR {e}"),
        }
        .and_then(|_| output.flush())
        .map_err(|_| "IPC response")?;
    }
}
