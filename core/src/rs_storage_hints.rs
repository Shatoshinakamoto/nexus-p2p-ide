//! rs_storage_hints -- Black-Hole Whitepaper v2 analytical calculators for the IDE:
//!   * Reed-Solomon `RS(k, m)` shard-overhead estimate vs. 3x replication.
//!   * CPU/PU roofline decode ceiling (`tok/s_max = mem_bw / active_bytes`).
//!   * Energy-per-token (`J/tok`) helper for `CCR-5` idle-friendly awareness.
//!
//! Security: pure bounded finite math, zero I/O or shell calls (`CWE-20`, `CCR-1`, `CCR-5`).

use serde::Serialize;

/// Reed-Solomon `RS(k, m)` storage-overhead summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RsStorageEstimate {
    pub logical_gb: f64,
    pub rs_network_gb: f64,
    pub repl3_network_gb: f64,
    pub overhead_factor: f64,
    pub gb_per_peer: f64,
}

/// Computes `RS(data_shards, parity_shards)` total and per-peer storage vs. 3x replication.
pub fn estimate_rs_storage(
    logical_gb: f64,
    data_shards: u32,
    parity_shards: u32,
    peer_count: u32,
) -> Result<RsStorageEstimate, &'static str> {
    if !logical_gb.is_finite() || logical_gb <= 0.0 {
        return Err("logical_gb must be finite > 0");
    }
    if data_shards == 0 || data_shards > 64 || parity_shards > 64 || peer_count == 0 {
        return Err("data_shards in 1..=64, parity_shards in 0..=64, peer_count >= 1");
    }
    let overhead_factor = f64::from(data_shards + parity_shards) / f64::from(data_shards);
    let rs_network_gb = logical_gb * overhead_factor;
    Ok(RsStorageEstimate {
        logical_gb,
        rs_network_gb,
        repl3_network_gb: logical_gb * 3.0,
        overhead_factor,
        gb_per_peer: rs_network_gb / f64::from(peer_count),
    })
}

/// Roofline decode throughput ceiling (`tok/s`).
pub fn decode_tok_s_ceiling(mem_bandwidth_gbs: f64, active_bytes_gb: f64) -> Result<f64, &'static str> {
    if !mem_bandwidth_gbs.is_finite()
        || !active_bytes_gb.is_finite()
        || mem_bandwidth_gbs <= 0.0
        || active_bytes_gb <= 0.0
    {
        return Err("bandwidth and active_bytes must be finite > 0");
    }
    Ok(mem_bandwidth_gbs / active_bytes_gb)
}

/// Energy-per-token (`J/tok`) helper.
pub fn joules_per_token(pue: f64, total_host_watts: f64, tokens_per_sec: f64) -> Result<f64, &'static str> {
    if !pue.is_finite()
        || !(1.0..=5.0).contains(&pue)
        || !total_host_watts.is_finite()
        || total_host_watts < 0.0
        || !tokens_per_sec.is_finite()
        || tokens_per_sec <= 0.0
    {
        return Err("invalid energy inputs");
    }
    Ok((pue * total_host_watts) / tokens_per_sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_black_hole_whitepaper_v2_numbers() {
        let rs = estimate_rs_storage(1188.0, 8, 4, 1000).unwrap();
        assert!((rs.rs_network_gb - 1782.0).abs() < 1e-6);
        assert!((rs.gb_per_peer - 1.782).abs() < 1e-6);
        let tps = decode_tok_s_ceiling(360.0, 2.2).unwrap();
        assert!(tps > 160.0 && tps < 170.0);
        let jpt = joules_per_token(1.2, 280.0, 60.0).unwrap();
        assert!((jpt - 5.6).abs() < 1e-6);
        assert!(estimate_rs_storage(10.0, 0, 4, 1).is_err());
    }
}
