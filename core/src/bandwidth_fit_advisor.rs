//! IDE Bandwidth-Over-Capacity Fit Advisor (Video `26oVpZpUFmg`):
//! Warns developers when a high-RAM / low-bandwidth configuration will bottleneck
//! MoE decode and recommends optimal Colibri Hot/Warm/Cold residency & batching.

pub fn advise_bandwidth_bottleneck(vram_bw_gb_s: f64, ram_bw_gb_s: f64, hot_gb: f64, warm_gb: f64) -> &'static str {
    let t_vram = hot_gb / vram_bw_gb_s.max(1.0);
    let t_ram = warm_gb / ram_bw_gb_s.max(1.0);
    if t_ram > t_vram * 2.0 {
        "ram-bandwidth-bottleneck: promote hot experts to VRAM or enable NorthPole batching"
    } else {
        "vram-balanced: optimal Colibri hot-expert residency"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_advisor_flags_ram_bandwidth_bottleneck() {
        assert!(advise_bandwidth_bottleneck(360.0, 38.0, 3.5, 4.5).starts_with("ram-bandwidth-bottleneck"));
        assert!(advise_bandwidth_bottleneck(360.0, 200.0, 8.0, 1.0).starts_with("vram-balanced"));
    }
}
