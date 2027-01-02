use crate::ids::{CacheKey, Fingerprint};

const DOMAIN_ENVELOPE: &[u8] = b"turtles:framed-hash:v1";

#[derive(Debug, Clone)]
pub struct FramedHasher {
    inner: blake3::Hasher,
}

impl FramedHasher {
    pub fn new(domain: &'static str) -> Self {
        let mut hasher = Self {
            inner: blake3::Hasher::new(),
        };
        hasher.update_tagged(b'D', DOMAIN_ENVELOPE);
        hasher.update_tagged(b'N', domain.as_bytes());
        hasher
    }

    pub fn update_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.update_tagged(b'B', bytes)
    }

    pub fn update_reader_framed<R: std::io::Read>(
        &mut self,
        reader: &mut R,
        expected_len: u64,
    ) -> std::io::Result<u64> {
        self.inner.update(b"B");
        self.inner.update(&expected_len.to_le_bytes());
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.inner.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        Ok(total)
    }

    pub fn update_str(&mut self, value: &str) -> &mut Self {
        self.update_tagged(b'S', value.as_bytes())
    }

    pub fn update_u32(&mut self, value: u32) -> &mut Self {
        self.update_tagged(b'U', &value.to_le_bytes())
    }

    pub fn update_u64(&mut self, value: u64) -> &mut Self {
        self.update_tagged(b'L', &value.to_le_bytes())
    }

    pub fn update_opt_str(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            Some(s) => {
                self.inner.update(&[1]);
                self.update_str(s)
            }
            None => {
                self.inner.update(&[0]);
                self
            }
        }
    }

    pub fn finalize_hex(&self) -> String {
        self.inner.finalize().to_hex().to_string()
    }

    pub fn finalize_fingerprint(&self) -> Fingerprint {
        Fingerprint::try_from(self.finalize_hex())
            .expect("blake3 lowercase hex digest is always 64 lowercase hex characters")
    }

    pub fn finalize_cache_key(&self) -> CacheKey {
        CacheKey::try_from(self.finalize_hex())
            .expect("blake3 lowercase hex digest is always 64 lowercase hex characters")
    }

    fn update_tagged(&mut self, tag: u8, payload: &[u8]) -> &mut Self {
        self.inner.update(&[tag]);
        let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        self.inner.update(&len.to_le_bytes());
        self.inner.update(payload);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteFingerprintInput<'a> {
    pub fingerprint_version: u32,
    pub package: &'a str,
    pub normalized_posix_file: &'a str,
    pub enclosing_item_path: &'a str,
    pub operator: &'a str,
    pub replacement: &'a str,
    pub normalized_ast_context: &'a str,
    pub site_occurrence_index: u32,
}

pub fn compute_site_fingerprint(input: &SiteFingerprintInput<'_>) -> Fingerprint {
    let mut hasher = FramedHasher::new("turtles.site_fingerprint.v1");
    hasher
        .update_u32(input.fingerprint_version)
        .update_str(input.package)
        .update_str(input.normalized_posix_file)
        .update_str(input.enclosing_item_path)
        .update_str(input.operator)
        .update_str(input.replacement)
        .update_str(input.normalized_ast_context)
        .update_u32(input.site_occurrence_index);
    hasher.finalize_fingerprint()
}

pub fn encoded_rustflags_blake3<S: AsRef<str>>(flags: &[S]) -> CacheKey {
    let mut hasher = FramedHasher::new("turtles.encoded_rustflags.v1");
    let count = u64::try_from(flags.len()).unwrap_or(u64::MAX);
    hasher.update_u64(count);
    for flag in flags {
        hasher.update_str(flag.as_ref());
    }
    hasher.finalize_cache_key()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        FramedHasher, SiteFingerprintInput, compute_site_fingerprint, encoded_rustflags_blake3,
    };

    #[test]
    fn framed_hasher_prevents_boundary_concatenation_collisions() {
        let mut h1 = FramedHasher::new("test.domain");
        h1.update_str("ab").update_str("c");

        let mut h2 = FramedHasher::new("test.domain");
        h2.update_str("a").update_str("bc");

        assert_ne!(h1.finalize_hex(), h2.finalize_hex());
    }

    #[test]
    fn framed_hasher_separates_domains() {
        let mut h1 = FramedHasher::new("domain.alpha");
        h1.update_str("same");

        let mut h2 = FramedHasher::new("domain.beta");
        h2.update_str("same");

        assert_ne!(h1.finalize_hex(), h2.finalize_hex());
    }

    #[test]
    fn site_fingerprint_and_rustflags_are_deterministic_and_collision_resistant() {
        let a = SiteFingerprintInput {
            fingerprint_version: 1,
            package: "pkg",
            normalized_posix_file: "src/lib.rs",
            enclosing_item_path: "math::add",
            operator: "+",
            replacement: "-",
            normalized_ast_context: "a + b",
            site_occurrence_index: 0,
        };
        let b = SiteFingerprintInput {
            operator: "+-",
            replacement: "",
            ..a
        };

        assert_eq!(compute_site_fingerprint(&a), compute_site_fingerprint(&a));
        assert_ne!(compute_site_fingerprint(&a), compute_site_fingerprint(&b));

        let f1 = encoded_rustflags_blake3(&["-C", "opt-level=2"]);
        let f2 = encoded_rustflags_blake3(&["-Copt-level=2"]);
        assert_ne!(f1, f2);
    }

    #[test]
    fn framed_hasher_update_bytes_and_opt_str_frame_distinctly() {
        let mut b1 = FramedHasher::new("test.bytes");
        b1.update_bytes(b"ab").update_bytes(b"c");
        let mut b2 = FramedHasher::new("test.bytes");
        b2.update_bytes(b"a").update_bytes(b"bc");
        assert_ne!(b1.finalize_hex(), b2.finalize_hex());

        let mut opt_some = FramedHasher::new("test.opt");
        opt_some.update_opt_str(Some(""));
        let mut opt_none = FramedHasher::new("test.opt");
        opt_none.update_opt_str(None);
        assert_ne!(opt_some.finalize_hex(), opt_none.finalize_hex());

        let mut opt_val = FramedHasher::new("test.opt");
        opt_val.update_opt_str(Some("present"));
        assert_ne!(opt_some.finalize_hex(), opt_val.finalize_hex());
    }

    #[test]
    fn framed_hasher_update_reader_framed_matches_update_bytes() {
        let payload = vec![0x5a_u8; 70_000];
        let mut direct = FramedHasher::new("test.stream");
        direct.update_bytes(&payload);

        let mut streamed = FramedHasher::new("test.stream");
        let mut cursor = std::io::Cursor::new(payload.as_slice());
        let read_len = streamed
            .update_reader_framed(&mut cursor, payload.len() as u64)
            .unwrap();
        assert_eq!(read_len, payload.len() as u64);
        assert_eq!(streamed.finalize_hex(), direct.finalize_hex());
    }
}
