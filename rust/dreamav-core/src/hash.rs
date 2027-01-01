//! Streaming SHA-256 helper shared by the file scan primitives.
//!
//! `sha2` 0.10 automatically uses SHA-NI/AVX2 through `cpufeatures` on modern
//! x86_64 CPUs, so we keep one pure-Rust implementation instead of adding a
//! second platform-specific crypto path.

use sha2::{Digest, Sha256};

pub struct FileSha256 {
    inner: Sha256,
}

impl FileSha256 {
    /// Select the hasher for a stream.  `size` is accepted so a future backend
    /// can tune buffering without changing call sites.
    pub fn for_size(_size: Option<u64>) -> Self {
        Self { inner: Sha256::new() }
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), String> {
        self.inner.update(data);
        Ok(())
    }

    pub fn finalize(self) -> Result<[u8; 32], String> {
        let digest = self.inner.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    #[test]
    fn streamed_hash_matches_sha2_across_chunks() {
        let data: Vec<u8> = (0..700_000u32).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let expected = reference(&data);
        let mut hasher = FileSha256::for_size(Some(data.len() as u64));
        for chunk in data.chunks(65_537) {
            hasher.update(chunk).unwrap();
        }
        assert_eq!(hasher.finalize().unwrap(), expected);
    }

    #[test]
    fn empty_and_tiny_inputs_match_sha2() {
        for data in [&b""[..], b"a", b"abc", b"rust-realtime"] {
            let expected = reference(data);
            let mut hasher = FileSha256::for_size(Some(data.len() as u64));
            hasher.update(data).unwrap();
            assert_eq!(hasher.finalize().unwrap(), expected);
        }
    }
}
