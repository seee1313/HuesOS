//! Fuzzing / robustness harness for the HuesOS ACPI decoders.
//!
//! A host-testable, `no_std`, zero-dependency (besides `huesos-abi`) crate
//! that hammers the on-wire ACPI decoders with large volumes of randomized
//! input and asserts they never panic and always return a well-formed
//! `Result`. This is the first line of the Task #12 fuzzing/sanitizer effort:
//! it runs today via `cargo test -p huesos-decoder-fuzz` and is wired into
//! the AddressSanitizer CI job so the decoders are also exercised under
//! memory instrumentation.
//!
//! The decoders deliberately return `Result` rather than panicking on hostile
//! input, so the valuable property being checked is simply "no panic / no
//! out-of-bounds / no overflow" across the whole input space we can reach.

#![no_std]

#[cfg(test)]
mod tests {
    use huesos_abi::acpi_archive;
    use huesos_abi::acpi_broker::{Opcode, Request, TABLE_ARCHIVE_MAGIC};

    /// Small deterministic PRNG (Numerical Recipes LCG) so fuzz runs are
    /// reproducible across machines and CI without pulling in a random
    /// dependency or `std`.
    struct Lcg(u64);

    impl Lcg {
        fn new(seed: u64) -> Self {
            Lcg(seed)
        }

        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }

        fn byte(&mut self) -> u8 {
            (self.next() & 0xff) as u8
        }

        fn word(&mut self) -> u16 {
            (self.next() & 0xffff) as u16
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = self.byte();
            }
        }
    }

    #[test]
    fn fuzz_archive_decode_never_panics() {
        let mut rng = Lcg::new(0x9E37_79B9_7F4A_7C15);
        let mut buf = [0u8; 512];
        for _ in 0..10_000u32 {
            let len = (rng.next() as usize) % (buf.len() + 1);
            rng.fill(&mut buf);
            // decode returns a Result; reaching the next iteration proves it
            // did not panic on arbitrary bytes.
            if let Ok(decoded) = acpi_archive::decode(&buf[..len]) {
                // A successful decode must report the magic it validated.
                assert_eq!(decoded.header.magic, TABLE_ARCHIVE_MAGIC);
            }
        }
    }

    #[test]
    fn fuzz_request_validate_never_panics() {
        let mut rng = Lcg::new(0x1234_5678_90AB_CDEF);
        for _ in 0..10_000u32 {
            let req = Request {
                version: rng.word(),
                opcode: rng.word(),
                width: rng.byte(),
                reserved: [rng.byte(), rng.byte(), rng.byte()],
                request_id: rng.next(),
                address: rng.next(),
                value: rng.next(),
                argument: rng.next(),
            };
            // validate returns a Result; must not panic.
            let _ = req.validate();
        }
    }

    struct SliceReader<'a>(&'a [u8]);

    impl acpi_archive::ArchiveReader for SliceReader<'_> {
        fn read_exact_at(
            &self,
            offset: u64,
            output: &mut [u8],
        ) -> Result<(), acpi_archive::ArchiveReadError> {
            let start = usize::try_from(offset).map_err(|_| acpi_archive::ArchiveReadError)?;
            let end = start
                .checked_add(output.len())
                .ok_or(acpi_archive::ArchiveReadError)?;
            output.copy_from_slice(
                self.0
                    .get(start..end)
                    .ok_or(acpi_archive::ArchiveReadError)?,
            );
            Ok(())
        }
    }

    #[test]
    fn fuzz_v2_header_decode_never_panics() {
        let mut rng = Lcg::new(0xC0FFEE11);
        let mut buf = [0u8; acpi_archive::HEADER_BYTES];
        for _ in 0..10_000u32 {
            rng.fill(&mut buf);
            // The translated table-map path decodes fixed headers; arbitrary
            // bytes must produce a Result, never a panic.
            let _ = acpi_archive::decode_v2_header(&buf);
        }
    }

    #[test]
    fn fuzz_v2_mapping_decode_never_panics() {
        let mut rng = Lcg::new(0xBADC0DE5);
        let mut buf = [0u8; acpi_archive::MAPPING_ENTRY_BYTES];
        for _ in 0..10_000u32 {
            rng.fill(&mut buf);
            let _ = acpi_archive::decode_v2_mapping(&buf);
        }
    }

    #[test]
    fn fuzz_archive_validate_never_panics() {
        let mut rng = Lcg::new(0x0F0F0F0F);
        let mut buf = [0u8; 2048];
        for i in 0..5_000u32 {
            rng.fill(&mut buf);
            if i % 2 == 0 {
                // Half the corpus carries a plausible magic + v2 version so
                // the deeper validation paths are reached; the rest is noise.
                buf[..8].copy_from_slice(&TABLE_ARCHIVE_MAGIC);
                buf[8..10].copy_from_slice(&acpi_archive::VERSION.to_le_bytes());
            }
            let reader = SliceReader(&buf);
            let _ = acpi_archive::validate(&reader, buf.len() as u64);
        }
    }

    #[test]
    fn fuzz_opcode_from_raw_never_panics() {
        let mut rng = Lcg::new(0xFEED_FACE_CAFE_BEEF);
        for _ in 0..5_000u32 {
            // from_raw returns an Option for every u16; must not panic.
            let _ = Opcode::from_raw(rng.word());
        }
    }
}

#[cfg(test)]
mod hive_fuzz {
    //! Zero-heap fuzz harness for the `.hcr` reader and the trailing signature
    //! section (`FLAG_SIGNED_COMMITS`). Runs under the AddressSanitizer CI job
    //! via `cargo test -p huesos-decoder-fuzz`: every entry point must return
    //! `Ok`/`Err`, never panic, on arbitrary bytes.

    use hive_reader::{CommitSig, Header, HiveImage, COMMIT_SIZE, HEADER_LEN, SIG_ENTRY_LEN};

    struct Lcg(u64);

    impl Lcg {
        fn new(seed: u64) -> Self {
            Lcg(seed)
        }

        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }

        fn byte(&mut self) -> u8 {
            (self.next() >> 33) as u8
        }
    }

    #[test]
    fn random_hcr_images_never_panic() {
        let mut rng = Lcg::new(0x48_49_56_45_46_55_5A_5A);
        for case in 0..8_192u32 {
            let mut buf = [0u8; 512];
            let len = (rng.next() % 512) as usize;
            for b in buf.iter_mut().take(len) {
                *b = rng.byte();
            }
            // A third of the corpus starts from a plausible header so the
            // deeper commit-table / snapshot / signature-section paths run.
            if case % 3 == 0 && len >= HEADER_LEN {
                buf[0..8].copy_from_slice(b"HUESHCR1");
                buf[8..12].copy_from_slice(&1u32.to_le_bytes());
                let commit_count = (rng.next() % 8) as u32;
                buf[28..32].copy_from_slice(&commit_count.to_le_bytes());
                // Half of those set FLAG_SIGNED_COMMITS (bit 2).
                let flags: u32 = if case % 2 == 0 { 2 | 4 } else { 2 };
                buf[12..16].copy_from_slice(&flags.to_le_bytes());
                // Random snapshot offset/len in the first commit entry.
                if len >= HEADER_LEN + COMMIT_SIZE {
                    let off = (rng.next() % 4096) as u64;
                    let slen = (rng.next() % 1024) as u64;
                    buf[HEADER_LEN + 104..HEADER_LEN + 112].copy_from_slice(&off.to_le_bytes());
                    buf[HEADER_LEN + 112..HEADER_LEN + 120].copy_from_slice(&slen.to_le_bytes());
                }
            }
            let data = &buf[..len];
            let _ = Header::decode(data);
            let _ = CommitSig::decode(data);
            match HiveImage::new(data) {
                Ok(img) => {
                    let _ = img.signature_section();
                    let n = img.sig_count();
                    // Probe in-range and out-of-range signature indices.
                    for i in 0..(n + 2) {
                        let _ = img.commit_sig(i);
                    }
                    let _ = img.header();
                }
                Err(_) => {}
            }
        }
        // Sanity: SIG_ENTRY_LEN is the on-disk size the parser assumes.
        let _ = SIG_ENTRY_LEN;
    }
}
