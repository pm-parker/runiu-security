use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::time::Duration;

const LIMIT: usize = 64 * 1024;
const SOURCE: &str = include_str!("../demo.yar");

fn next_frame<'a>(input: &mut impl BufRead, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
    // Only EOF before the first header byte is a normal shutdown.
    if input.fill_buf()?.is_empty() {
        return Ok(None);
    }
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    let body = buf
        .get_mut(..len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    input.read_exact(body)?;
    Ok(Some(body))
}

fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    mut scan: impl FnMut(&[u8]) -> Option<bool>,
) -> io::Result<()> {
    let mut buf = vec![0; LIMIT];
    loop {
        let result = match next_frame(&mut input, &mut buf) {
            Ok(None) => return Ok(()),
            Ok(Some(body)) => scan(body),
            Err(_) => None,
        };
        let status = match result {
            Some(true) => "hit",
            Some(false) => "no_match",
            None => "unknown",
        };
        writeln!(output, "{status}")?;
        output.flush()?;
        if result.is_none() {
            // Never try to recover framing or reuse a failed scanner.
            return Err(io::Error::other("request failed"));
        }
    }
}

fn worker(input: impl BufRead, output: impl Write) -> io::Result<()> {
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(SOURCE)
        .map_err(|_| io::Error::other("demo rule compilation failed"))?;
    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(Duration::from_secs(2));
    serve(input, output, |body| {
        let results = scanner.scan(body).ok()?;
        Some(results.matching_rules().len() != 0)
    })
}

fn main() -> ExitCode {
    match worker(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("worker stopped: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(data: &[u8]) -> Vec<u8> {
        let mut bytes = (data.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn demo_rule_reused_across_frames() {
        let hit = frame(b"\0RUNIU_DEMO_MARKER\xff");
        let data = [hit.clone(), frame(b""), frame(b"hello"), hit].concat();
        let mut out = Vec::new();
        worker(data.as_slice(), &mut out).unwrap();
        assert_eq!(out.as_slice(), b"hit\nno_match\nno_match\nhit\n");
    }

    #[test]
    fn exact_limit_and_eof() {
        let data = frame(&vec![42; LIMIT]);
        let mut out = Vec::new();
        serve(data.as_slice(), &mut out, |body| {
            assert_eq!(body.len(), LIMIT);
            Some(false)
        })
        .unwrap();
        assert_eq!(out.as_slice(), b"no_match\n");
    }

    #[test]
    fn invalid_frames_never_reach_scanner() {
        let mut large = (LIMIT as u32 + 1).to_be_bytes().to_vec();
        large.extend(frame(b""));
        for bad in [large, vec![255; 4], vec![0], vec![0, 0, 0, 2, 1]] {
            let mut out = Vec::new();
            assert!(serve(bad.as_slice(), &mut out, |_| panic!("scanned")).is_err());
            assert_eq!(out.as_slice(), b"unknown\n");
        }
    }

    #[test]
    fn scan_error_ends_session() {
        let data = [frame(b"one"), frame(b"two")].concat();
        let mut out = Vec::new();
        assert!(serve(data.as_slice(), &mut out, |_| None).is_err());
        assert_eq!(out.as_slice(), b"unknown\n");
    }
}
