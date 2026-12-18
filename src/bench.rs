//! Local micro-benchmark suite comparing IETF X-Wing (`draft-11`),
//! RFC 10073 composite `id-MLDSA65-Ed25519-SHA512` signatures, and
//! 64 KiB chunked `PQV4` streaming throughput against 2048-bit RSA sizes.

use std::hint::black_box;
use std::io::Cursor;
use std::time::{Duration, Instant};

use crate::Result;
use crate::envelope::{self, ENVELOPE_HEADER_LEN};
use crate::kem::{self, HYBRID_SHARED_SECRET_LEN, XWING_CT_LEN, XWING_PK_LEN, XWING_SEED_LEN};
use crate::sign::{
    self, COMPOSITE_SIG_LEN, COMPOSITE_SIGN_PK_LEN, COMPOSITE_SIGN_SEED_LEN, ML_DSA_65_SK_LEN,
};

/// Number of local benchmark iterations per asymmetric primitive.
pub const BENCH_ITERATIONS: usize = 50;
/// In-memory buffer size for streaming throughput measurement (4 MiB).
pub const STREAM_BENCH_BYTES: usize = 4 * 1024 * 1024;
/// Iterations for 4 MiB streaming throughput benchmark.
pub const STREAM_BENCH_ITERS: usize = 10;

/// Summary row for a benchmarked cryptographic operation.
pub struct BenchRow {
    pub operation: &'static str,
    pub median: Duration,
    pub min: Duration,
    pub max: Duration,
}

fn measure_median<F>(iterations: usize, mut op: F) -> Result<(Duration, Duration, Duration)>
where
    F: FnMut() -> Result<()>,
{
    // One warm-up iteration outside timing
    op()?;

    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        op()?;
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    let min = samples[0];
    let max = samples[samples.len() - 1];
    let median = if samples.len() % 2 == 1 {
        samples[samples.len() / 2]
    } else {
        let hi = samples.len() / 2;
        (samples[hi - 1] + samples[hi]) / 2
    };
    Ok((median, min, max))
}

fn format_duration(d: Duration) -> String {
    let nanos = d.as_nanos();
    if nanos >= 1_000_000 {
        format!("{:.3} ms", d.as_secs_f64() * 1_000.0)
    } else {
        format!("{:.1} us", d.as_secs_f64() * 1_000_000.0)
    }
}

fn mib_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    let mib = (bytes as f64) / (1024.0 * 1024.0);
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 { mib / secs } else { 0.0 }
}

/// Run X-Wing, composite ML-DSA-65 + Ed25519, and 4 MiB `PQV4` streaming throughput
/// benchmarks, printing latencies, throughput (MiB/s), and byte sizes vs. RSA-2048 & v2.
pub fn run_benchmarks() -> Result<()> {
    println!(
        "pqvault v4 benchmark ({BENCH_ITERATIONS} iters asymmetric, {STREAM_BENCH_ITERS} iters x 4 MiB streaming):"
    );
    println!("Note: Run with `cargo run --release -- bench` for optimized timings.\n");

    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let (pk, sk) = kem::generate_keypair()?;
        black_box((pk, sk));
        Ok(())
    })?;
    let mut rows = vec![BenchRow {
        operation: "X-Wing KeyGen (32 B seed)",
        median,
        min,
        max,
    }];

    let (enc_pk, enc_sk) = kem::generate_keypair()?;
    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let expanded = kem::expand_decapsulation_key(&enc_sk);
        black_box(expanded.pk.x25519);
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "X-Wing ExpandSeed (SHAKE256->96B)",
        median,
        min,
        max,
    });

    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let (ct, ss) = kem::encapsulate(&enc_pk)?;
        black_box((ct, ss));
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "X-Wing Encaps (ML-KEM-768+X25519)",
        median,
        min,
        max,
    });

    let (sample_ct, _) = kem::encapsulate(&enc_pk)?;
    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let ss = kem::decapsulate(&enc_sk, &sample_ct)?;
        black_box(ss);
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "X-Wing Decaps (ML-KEM-768+X25519)",
        median,
        min,
        max,
    });

    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let (pk, sk) = sign::generate_keypair()?;
        black_box((pk, sk));
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "Composite Sign KeyGen (64 B seed)",
        median,
        min,
        max,
    });

    let (sign_pk, sign_sk) = sign::generate_keypair()?;
    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let expanded = sign::expand_signing_key(&sign_sk);
        black_box(expanded.pk.bytes);
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "Composite ExpandSignSeed (64B->SK)",
        median,
        min,
        max,
    });

    let sample_msg = vec![0xA5u8; 1024];
    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        let sig = sign::sign(&sign_sk, &sample_msg)?;
        black_box(sig);
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "Composite Sign (ML-DSA65+Ed25519)",
        median,
        min,
        max,
    });

    let sample_sig = sign::sign(&sign_sk, &sample_msg)?;
    let (median, min, max) = measure_median(BENCH_ITERATIONS, || {
        sign::verify(&sign_pk, &sample_msg, &sample_sig)?;
        Ok(())
    })?;
    rows.push(BenchRow {
        operation: "Composite Verify (strict dual)",
        median,
        min,
        max,
    });

    println!(
        "{:<38} {:>12} {:>12} {:>12}",
        "Operation", "Median", "Min", "Max"
    );
    println!("{}", "-".repeat(78));
    for row in &rows {
        println!(
            "{:<38} {:>12} {:>12} {:>12}",
            row.operation,
            format_duration(row.median),
            format_duration(row.min),
            format_duration(row.max)
        );
    }

    // 4 MiB in-memory streaming throughput (64 KiB chunks)
    let stream_plain = vec![0x5Au8; STREAM_BENCH_BYTES];
    let mut sealed_sample = Vec::with_capacity(STREAM_BENCH_BYTES + 16_384);
    let (enc_med, enc_min, enc_max) = measure_median(STREAM_BENCH_ITERS, || {
        sealed_sample.clear();
        let mut reader = Cursor::new(&stream_plain);
        envelope::seal_stream(&enc_pk, &mut reader, &mut sealed_sample, None)?;
        black_box(sealed_sample.len());
        Ok(())
    })?;

    let mut dec_out = Vec::with_capacity(STREAM_BENCH_BYTES);
    let (dec_med, dec_min, dec_max) = measure_median(STREAM_BENCH_ITERS, || {
        dec_out.clear();
        let mut reader = Cursor::new(&sealed_sample);
        envelope::open_stream_unverified(&enc_sk, &mut reader, &mut dec_out, None)?;
        black_box(dec_out.len());
        Ok(())
    })?;

    println!("\nPQV4 Streaming Throughput (4 MiB buffer, 64 KiB AES-256-GCM chunks):");
    println!(
        "{:<38} {:>12} {:>12} {:>12} {:>12}",
        "Stream Operation", "Median", "Throughput", "Min", "Max"
    );
    println!("{}", "-".repeat(90));
    println!(
        "{:<38} {:>12} {:>9.1} MiB/s {:>12} {:>12}",
        "PQV4 Stream Seal (X-Wing + 64K GCM)",
        format_duration(enc_med),
        mib_per_sec(STREAM_BENCH_BYTES, enc_med),
        format_duration(enc_min),
        format_duration(enc_max),
    );
    println!(
        "{:<38} {:>12} {:>9.1} MiB/s {:>12} {:>12}",
        "PQV4 Stream Open (X-Wing + 64K GCM)",
        format_duration(dec_med),
        mib_per_sec(STREAM_BENCH_BYTES, dec_med),
        format_duration(dec_min),
        format_duration(dec_max),
    );

    let rsa_2048_bytes = 256usize;
    println!("\nWire & Key Size Trade-off vs. 2048-bit RSA Reference (and legacy v2):");
    println!(
        "{:<42} {:>12} {:>14} {:>10}",
        "Artifact", "pqvault v4", "RSA-2048 (B)", "Ratio"
    );
    println!("{}", "-".repeat(82));
    let size_rows = [
        (
            "X-Wing Public Key (pk_M || pk_X)",
            XWING_PK_LEN,
            rsa_2048_bytes,
        ),
        (
            "X-Wing Private Seed (vs 2432 B v1)",
            XWING_SEED_LEN,
            rsa_2048_bytes,
        ),
        (
            "X-Wing Ciphertext (ct_M || ct_X)",
            XWING_CT_LEN,
            rsa_2048_bytes,
        ),
        (
            "Composite Sign Public Key (MLDSA65+Ed)",
            COMPOSITE_SIGN_PK_LEN,
            rsa_2048_bytes,
        ),
        (
            "Composite Sign Seed (vs 4032 B v2)",
            COMPOSITE_SIGN_SEED_LEN,
            ML_DSA_65_SK_LEN,
        ),
        (
            "Composite Signature (3309 B || 64 B)",
            COMPOSITE_SIG_LEN,
            rsa_2048_bytes,
        ),
        ("PQV4 Fixed Header", ENVELOPE_HEADER_LEN, rsa_2048_bytes),
        (
            "Combined X-Wing Shared Secret",
            HYBRID_SHARED_SECRET_LEN,
            32,
        ),
    ];
    for (label, pq_len, ref_len) in size_rows {
        println!(
            "{:<42} {:>12} {:>14} {:>9.2}x",
            label,
            pq_len,
            ref_len,
            pq_len as f64 / ref_len as f64
        );
    }

    Ok(())
}
