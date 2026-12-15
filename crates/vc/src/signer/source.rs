use std::{
    fs::{self, File},
    io::{self, Read},
    ops::Range,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// The VRF states take one request of up to ~8 MiB.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A published artifact: an HTTP(S) URL, a `file://` URI or a plain path.
pub enum Source {
    Http { agent: ureq::Agent, url: String },
    File(PathBuf),
}

impl Source {
    pub fn parse(location: &str) -> Self {
        match location.strip_prefix("file://") {
            Some(path) => Self::File(path.into()),
            None if !location.contains("://") => Self::File(location.into()),
            None => Self::Http {
                agent: ureq::AgentBuilder::new().timeout(REQUEST_TIMEOUT).build(),
                url: location.to_owned(),
            },
        }
    }

    /// Exactly `range`, or the whole artifact if at most `max` bytes.
    pub fn read(&self, range: Option<Range<usize>>, max: usize) -> Result<Vec<u8>, String> {
        match self {
            Self::Http { agent, url } => get(agent, url, range, max),
            Self::File(path) => {
                read_file(path, range, max).map_err(|e| format!("{}: {e}", path.display()))
            }
        }
    }

    /// The first `len` bytes, or the whole artifact if it is shorter.
    pub fn read_prefix(&self, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        match self {
            Self::Http { agent, url } => get_prefix(agent, url, len),
            Self::File(path) => {
                read_file_prefix(path, len).map_err(|e| format!("{}: {e}", path.display()))
            }
        }
    }
}

/// A ranged request must be answered with only that range, so a server that
/// ignores `Range` cannot make us read the whole file.
fn get(
    agent: &ureq::Agent,
    url: &str,
    range: Option<Range<usize>>,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut request = agent.get(url).set("Accept-Encoding", "identity");
    if let Some(range) = &range {
        request = request.set("Range", &format!("bytes={}-{}", range.start, range.end - 1));
    }
    let response = request.call().map_err(|e| e.to_string())?;
    let expected = if range.is_some() { 206 } else { 200 };
    if response.status() != expected {
        return Err(format!("HTTP {} from {url}, expected {expected}", response.status()));
    }
    let mut bytes = Vec::with_capacity(if range.is_some() { max } else { 0 });
    response
        .into_reader()
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > max {
        return Err(format!("{url} sent more than {max} bytes"));
    }
    Ok(bytes)
}

/// A server that ignores `Range` sends the whole artifact, of which only
/// `len` bytes are read.
fn get_prefix(agent: &ureq::Agent, url: &str, len: usize) -> Result<Vec<u8>, String> {
    let response = agent
        .get(url)
        .set("Accept-Encoding", "identity")
        .set("Range", &format!("bytes=0-{}", len - 1))
        .call()
        .map_err(|e| e.to_string())?;
    if !matches!(response.status(), 200 | 206) {
        return Err(format!("HTTP {} from {url}, expected 200 or 206", response.status()));
    }
    let mut bytes = Vec::new();
    response.into_reader().take(len as u64).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn read_file_prefix(path: &Path, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(len as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_file(path: &Path, range: Option<Range<usize>>, max: usize) -> io::Result<Vec<u8>> {
    let Some(range) = range else {
        let bytes = fs::read(path)?;
        if bytes.len() > max {
            return Err(io::Error::other(format!("more than {max} bytes")));
        }
        return Ok(bytes);
    };
    let mut bytes = vec![0; range.len()];
    File::open(path)?.read_exact_at(&mut bytes, range.start as u64)?;
    Ok(bytes)
}
