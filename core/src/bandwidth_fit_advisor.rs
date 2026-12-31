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

/// 4-tier additive roofline inputs covering VRAM, RAM, NVMe direct I/O, and PCIe H2D
/// (Whitepaper v7.0 §2.20 / v7.1 §2.24).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FourTierBandwidthInput {
    pub hot_gb: f64,
    pub vram_bw_gb_s: f64,
    pub warm_gb: f64,
    pub ram_bw_gb_s: f64,
    pub cold_gb: f64,
    pub nvme_bw_gb_s: f64,
    pub xfer_gb: f64,
    pub pcie_bw_gb_s: f64,
    pub pinned_host_dma: bool,
}

/// Advisory verdict identifying the dominant latency tier in a 4-tier hierarchy.
pub fn advise_4tier_bottleneck(input: &FourTierBandwidthInput) -> &'static str {
    let t_vram = if input.hot_gb > 0.0 { input.hot_gb / input.vram_bw_gb_s.max(1e-6) } else { 0.0 };
    let t_ram = if input.warm_gb > 0.0 { input.warm_gb / input.ram_bw_gb_s.max(1e-6) } else { 0.0 };
    let t_nvme = if input.cold_gb > 0.0 { input.cold_gb / input.nvme_bw_gb_s.max(1e-6) } else { 0.0 };
    let t_pcie = if input.xfer_gb > 0.0 { input.xfer_gb / input.pcie_bw_gb_s.max(1e-6) } else { 0.0 };
    if input.xfer_gb > 0.0 && !input.pinned_host_dma {
        return "pcie-pageable-dma: allocate pinned host staging (cuMemAllocHost; ~3.2x faster on measured laptop)";
    }
    if t_nvme >= t_ram && t_nvme >= t_vram && t_nvme >= t_pcie && t_nvme > 0.0 {
        return "nvme-cold-bottleneck: use QD=4..8 direct I/O wave reads and keep hottest experts cached";
    }
    if input.warm_gb > 0.0 && input.ram_bw_gb_s > input.pcie_bw_gb_s && input.pcie_bw_gb_s > 0.0 && t_pcie > t_ram {
        return "pcie-h2d-bottleneck: execute warm RAM experts in-place on CPU for batch=1 instead of streaming over PCIe";
    }
    if t_ram > t_vram * 2.0 {
        return "ram-bandwidth-bottleneck: promote hot experts to VRAM or enable NorthPole batching";
    }
    "vram-balanced: optimal Colibri hot-expert residency"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_advisor_flags_ram_bandwidth_bottleneck() {
        assert!(advise_bandwidth_bottleneck(360.0, 38.0, 3.5, 4.5).starts_with("ram-bandwidth-bottleneck"));
        assert!(advise_bandwidth_bottleneck(360.0, 200.0, 8.0, 1.0).starts_with("vram-balanced"));
    }

    #[test]
    fn ide_4tier_advisor_flags_pageable_nvme_and_pcie_walls() {
        let base = FourTierBandwidthInput {
            hot_gb: 0.6,
            vram_bw_gb_s: 187.2,
            warm_gb: 0.4,
            ram_bw_gb_s: 14.6,
            cold_gb: 0.0,
            nvme_bw_gb_s: 2.08,
            xfer_gb: 0.1,
            pcie_bw_gb_s: 2.41,
            pinned_host_dma: false,
        };
        assert!(advise_4tier_bottleneck(&base).starts_with("pcie-pageable-dma"));

        let cold = FourTierBandwidthInput { pinned_host_dma: true, xfer_gb: 0.0, cold_gb: 0.5, ..base };
        assert!(advise_4tier_bottleneck(&cold).starts_with("nvme-cold-bottleneck"));

        let pcie =
            FourTierBandwidthInput { pinned_host_dma: true, pcie_bw_gb_s: 7.80, xfer_gb: 0.4, cold_gb: 0.0, ..base };
        assert!(advise_4tier_bottleneck(&pcie).starts_with("pcie-h2d-bottleneck"));
    }
}
