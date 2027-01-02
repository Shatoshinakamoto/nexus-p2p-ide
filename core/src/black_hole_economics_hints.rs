//! black_hole_economics_hints -- Whitepaper v5/v6 economics, durability & quota badge helpers for Settings/Sidebar.
//!
//! Pure, deterministic, zero-network, zero-polling (`CCR-1`, `CCR-5`) evaluators returning `Serialize`-ready view-model
//! structs and badge descriptors grounded in `WHITEPAPER-BLACK-HOLE-PROBLEM-OF-LLMS-AND-DECENTRALIZED-STORAGE.md`
//! (§§2.4, 2.14–2.16, 2.18):
//!   * MCP eager-schema token meter vs. deferred loading budget (`~81,000` eager tok vs. `500–2,000` deferred).
//!   * `1.2 TB/mo` (`1,200 GB`) US residential cable ISP cap picker (`CCR-3`) with `80%`/`95%` soft-throttle warnings.
//!   * `MTTDL` durability badge for `RS(k, m)` stripes given annualized failure rate (`AFR`) and repair `MTTR`.
//!   * `C_1M` / `HHI` Two-Sided Viability Corridor badge (`fee_bps <= 1500`, `host_net >= 1.15x`, `price <= 1.50x`,
//!     `overage <= 115%`, `HHI < 1500 / 1500..2500 / >= 2500`, whale share `<= 33%`, `Always-Free Core`).
//!   * CoT reasoning-budget cap badge (`Off`, `Low`, `Balanced`, `Deep`, `Custom`) flagging turn-cost dominance.
//!   * Combined [`EconomicsSidebarSummary`] for deterministic Settings/Sidebar badge rendering.
//!
//! Security & reliability controls:
//!   * Rejects or fails closed on `NaN`, `Infinity`, negative values, zero divisors, and out-of-range shard counts
//!     (`CWE-20`, `CWE-190`, `CWE-369`, `CWE-754`; NIST SP 800-53 SI-10, SC-5).
//!   * Every serialized float is guaranteed finite (`Option<f64>` uses `None` for undefined/invalid ratios) so JSON
//!     output is always valid and deterministic across platforms.

use serde::{Deserialize, Serialize};

/// Default deferred MCP schema token budget (Whitepaper §2.16: `~500–2,000` tok).
pub const DEFAULT_MCP_DEFERRED_BUDGET_TOKENS: u64 = 2_000;
/// Eager-to-deferred ratio above which schema bloat escalates from `Warn` to `Critical`.
pub const MCP_CRITICAL_BLOAT_RATIO: f64 = 5.0;

/// US residential cable monthly cap in decimal GB (`1.2 TB/mo = 1,200 GB/mo`, Whitepaper §2.4).
pub const US_CABLE_CAP_GB: f64 = 1_200.0;
/// Conservative opt-in NEXUS share of a monthly cap (`10%`, i.e., `120 GB/mo` = `4.0 GB/day` on `1.2 TB/mo`).
pub const RECOMMENDED_ISP_SHARE_FRACTION: f64 = 0.10;
/// Soft-throttle warning threshold (`80%`).
pub const ISP_WARN_UTILIZATION_PCT: f64 = 80.0;
/// Critical cap-risk threshold (`95%`).
pub const ISP_CRITICAL_UTILIZATION_PCT: f64 = 95.0;
/// Default billing cycle length in days.
pub const DEFAULT_BILLING_CYCLE_DAYS: u32 = 30;

/// Days per astronomical year used in Whitepaper v5 `MTTDL` table (`365.25 d/yr`).
const DAYS_PER_YEAR: f64 = 365.25;
/// Hours per year matching `DAYS_PER_YEAR`.
const HOURS_PER_YEAR: f64 = DAYS_PER_YEAR * 24.0;
/// Upper finite display cap (`years`) to keep JSON values finite for high-parity `RS(k, m)` configurations.
const MAX_FINITE_MTTDL_YEARS: f64 = 1.0e15;
/// Maximum allowed `RS` data or parity shard count (matches `rs_storage_hints.rs`).
pub const MAX_RS_SHARDS: u32 = 64;

/// Target protocol take-rate (`5%` = `500` bps, Whitepaper §2.18).
pub const TARGET_FEE_BPS: u32 = 500;
/// Hard protocol take-rate ceiling (`15%` = `1,500` bps, Whitepaper §2.18).
pub const MAX_FEE_BPS: u32 = 1_500;
/// Minimum host net margin multiplier over true `C_1M` unit cost (`1.15x`).
pub const MIN_HOST_NET_MULTIPLIER: f64 = 1.15;
/// Maximum consumer price multiplier over true `C_1M` unit cost (`1.50x`).
pub const MAX_CONSUMER_PRICE_MULTIPLIER: f64 = 1.50;
/// Maximum allowed overage percentage relative to base rate (`115%`).
pub const MAX_OVERAGE_PCT: f64 = 115.0;
/// DOJ/FTC-aligned `HHI` threshold (0..=10,000 scale) separating `Healthy` from `Moderate` (`0.15`).
pub const HHI_HEALTHY_MAX_EXCLUSIVE: u32 = 1_500;
/// `HHI` threshold separating `Moderate` from `Concentrated` (`0.25`, e.g., 4 equal hubs).
pub const HHI_MODERATE_MAX_EXCLUSIVE: u32 = 2_500;
/// Single-operator market-share ceiling (`33%`, Whitepaper §2.18 anti-whale guard).
pub const MAX_SINGLE_OPERATOR_SHARE_PCT: f64 = 33.0;

/// Fraction of total turn tokens (`reasoning / (reasoning + answer)`) flagging CoT cost dominance (`75%`, `3:1`).
pub const COT_DOMINANCE_WARN_PCT: f64 = 75.0;

/// Empirical squared coefficient of variation for heavy-tailed LLM output lengths (Whitepaper v7.0 §2.19).
pub const MG1_HEAVY_TAIL_CS2_DEFAULT: f64 = 5.06;
/// Router/peer utilization threshold above which Whitepaper §2.10 warns (`rho >= 0.80`).
pub const MG1_UTILIZATION_WARN_THRESHOLD: f64 = 0.80;
/// Router/peer utilization threshold escalating to critical saturation (`rho >= 0.90`).
pub const MG1_UTILIZATION_CRITICAL_THRESHOLD: f64 = 0.90;
/// `Wait / E[S]` multiplier threshold flagging heavy-tail FIFO queueing blowup (`>= 10x`).
pub const MG1_WAIT_MULTIPLIER_CRITICAL: f64 = 10.0;

/// `Dory 2.0` baseline active parameters (billions) at loop depth `k = 1` (Whitepaper v7.0 §2.21).
pub const DORY_BASE_ACTIVE_PARAMS_B: f64 = 3.7;
/// `Dory 2.0` incremental active parameters (billions) per extra loop `(k - 1)` (Whitepaper v7.0 §2.21).
pub const DORY_LOOP_INCREMENT_PARAMS_B: f64 = 1.5;
/// Sanity cap for loop count `k` to avoid unbounded scaling inputs.
pub const DORY_MAX_LOOP_COUNT_K: u32 = 64;

/// Tiny tolerance for IEEE-754 decimal boundary products (e.g., `1.15 * 0.29`, `1.50 * 0.20`).
const FLOAT_EPS: f64 = 1.0e-12;

/// Sidebar/Settings badge severity ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeSeverity {
    Ok,
    Warn,
    Critical,
}

impl BadgeSeverity {
    /// Returns the more severe of two levels.
    #[must_use]
    pub fn worst(self, other: Self) -> Self {
        if other > self {
            other
        } else {
            self
        }
    }
}

/// Deterministic render-ready badge descriptor for Settings and Sidebar views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BadgeDescriptor {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: BadgeSeverity,
    pub value_text: String,
    pub tooltip: String,
}

// ---------------------------------------------------------------------------
// 1. MCP eager-schema token meter
// ---------------------------------------------------------------------------

/// Compares active eager MCP tool-schema tokens against the deferred-loading budget.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct McpSchemaTokenMeter {
    pub active_eager_tokens: u64,
    pub deferred_budget_tokens: u64,
    pub estimated_savings_tokens: u64,
    /// `active / deferred` when `deferred > 0`, `Some(0.0)` when both are `0`, `None` when `deferred == 0 && active > 0`.
    pub bloat_ratio: Option<f64>,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub recommendation: &'static str,
}

/// Saturating estimate of eager MCP schema tokens (`servers * tools_per_server * tokens_per_tool`).
#[must_use]
pub fn estimate_eager_mcp_tokens(server_count: u32, avg_tools_per_server: u32, avg_tokens_per_tool: u32) -> u64 {
    u64::from(server_count)
        .saturating_mul(u64::from(avg_tools_per_server))
        .saturating_mul(u64::from(avg_tokens_per_tool))
}

/// Evaluates eager MCP schema token footprint against the deferred loading budget.
#[must_use]
pub fn evaluate_mcp_schema_meter(active_eager_tokens: u64, deferred_budget_tokens: u64) -> McpSchemaTokenMeter {
    let estimated_savings_tokens = active_eager_tokens.saturating_sub(deferred_budget_tokens);
    let (bloat_ratio, severity, label, recommendation) = if deferred_budget_tokens == 0 {
        if active_eager_tokens == 0 {
            (
                Some(0.0),
                BadgeSeverity::Ok,
                "Deferred OK",
                "Zero eager MCP schema tokens loaded; deferred loading keeps prompts lean.",
            )
        } else {
            (
                None,
                BadgeSeverity::Critical,
                "Critical eager bloat",
                "Deferred budget is 0 while eager MCP schemas are active; enable deferred schema loading.",
            )
        }
    } else {
        let ratio = active_eager_tokens as f64 / deferred_budget_tokens as f64;
        if active_eager_tokens <= deferred_budget_tokens {
            (
                Some(ratio),
                BadgeSeverity::Ok,
                "Deferred OK",
                "Active MCP schema tokens stay within the deferred loading budget.",
            )
        } else if ratio <= MCP_CRITICAL_BLOAT_RATIO + FLOAT_EPS {
            (
                Some(ratio),
                BadgeSeverity::Warn,
                "Schema bloat",
                "Eager MCP tool schemas exceed the deferred budget; defer unused server schemas.",
            )
        } else {
            (
                Some(ratio),
                BadgeSeverity::Critical,
                "Critical eager bloat",
                "Eager MCP schemas are >5x the deferred budget; switch to deferred loading to avoid draining quota.",
            )
        }
    };

    McpSchemaTokenMeter {
        active_eager_tokens,
        deferred_budget_tokens,
        estimated_savings_tokens,
        bloat_ratio,
        severity,
        label,
        recommendation,
    }
}

// ---------------------------------------------------------------------------
// 2. 1.2 TB/mo ISP cap picker
// ---------------------------------------------------------------------------

/// Visual monthly ISP data-cap picker options (`CCR-3`: pickers before text boxes).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IspCapTier {
    /// Conservative `10%` NEXUS opt-in slice of a `1.2 TB/mo` plan (`120 GB/mo`, `4.0 GB/day`).
    ConservativeNexus120Gb,
    /// Smaller metered broadband cap (`500 GB/mo`).
    Metered500Gb,
    /// Standard US residential cable cap (`1.2 TB/mo = 1,200 GB/mo`).
    ResidentialCable1200Gb,
    /// No monthly cap.
    Unlimited,
    /// User-supplied monthly cap in decimal GB (must be finite and `> 0`).
    CustomGb { cap_gb: f64 },
}

impl IspCapTier {
    /// Ordered preset tiers for the Settings picker (excluding free-form `CustomGb`).
    #[must_use]
    pub fn preset_tiers() -> [Self; 4] {
        [Self::ConservativeNexus120Gb, Self::Metered500Gb, Self::ResidentialCable1200Gb, Self::Unlimited]
    }

    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::ConservativeNexus120Gb => "conservative_120gb",
            Self::Metered500Gb => "metered_500gb",
            Self::ResidentialCable1200Gb => "us_cable_1200gb",
            Self::Unlimited => "unlimited",
            Self::CustomGb { .. } => "custom_gb",
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ConservativeNexus120Gb => "120 GB/mo (10% of 1.2 TB)",
            Self::Metered500Gb => "500 GB/mo (metered)",
            Self::ResidentialCable1200Gb => "1.2 TB/mo (US cable cap)",
            Self::Unlimited => "Unlimited",
            Self::CustomGb { .. } => "Custom GB/mo",
        }
    }
}

/// Projected monthly ISP usage and soft-throttle warning badge.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IspCapProjection {
    pub tier_id: &'static str,
    pub tier_label: &'static str,
    pub invalid_input: bool,
    pub cap_gb: Option<f64>,
    pub recommended_nexus_share_gb: Option<f64>,
    pub flow_gb_per_day: Option<f64>,
    pub billing_cycle_days: u32,
    pub projected_monthly_gb: Option<f64>,
    pub utilization_pct: Option<f64>,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub warning: Option<&'static str>,
}

/// Projects monthly utilization from daily `flow_gb_per_day` against `tier` (`80%` warn, `95%` critical).
#[must_use]
pub fn evaluate_isp_cap(tier: IspCapTier, flow_gb_per_day: f64, billing_cycle_days: u32) -> IspCapProjection {
    let custom_invalid = matches!(tier, IspCapTier::CustomGb { cap_gb } if !cap_gb.is_finite() || cap_gb <= 0.0);
    if custom_invalid || !flow_gb_per_day.is_finite() || flow_gb_per_day < 0.0 || billing_cycle_days == 0 {
        return IspCapProjection {
            tier_id: tier.id(),
            tier_label: tier.label(),
            invalid_input: true,
            cap_gb: None,
            recommended_nexus_share_gb: None,
            flow_gb_per_day: None,
            billing_cycle_days,
            projected_monthly_gb: None,
            utilization_pct: None,
            severity: BadgeSeverity::Critical,
            label: "Invalid ISP input",
            warning: Some("Billing days must be >= 1, daily flow finite >= 0, and custom cap finite > 0 GB."),
        };
    }

    let projected_monthly_gb = flow_gb_per_day * f64::from(billing_cycle_days);
    if !projected_monthly_gb.is_finite() {
        return IspCapProjection {
            tier_id: tier.id(),
            tier_label: tier.label(),
            invalid_input: true,
            cap_gb: None,
            recommended_nexus_share_gb: None,
            flow_gb_per_day: Some(flow_gb_per_day),
            billing_cycle_days,
            projected_monthly_gb: None,
            utilization_pct: None,
            severity: BadgeSeverity::Critical,
            label: "Overflowed projection",
            warning: Some("Projected monthly GB overflowed finite numeric bounds."),
        };
    }

    let cap_gb = match tier {
        IspCapTier::ConservativeNexus120Gb => Some(120.0),
        IspCapTier::Metered500Gb => Some(500.0),
        IspCapTier::ResidentialCable1200Gb => Some(US_CABLE_CAP_GB),
        IspCapTier::Unlimited => None,
        IspCapTier::CustomGb { cap_gb } => Some(cap_gb),
    };

    match cap_gb {
        None => IspCapProjection {
            tier_id: tier.id(),
            tier_label: tier.label(),
            invalid_input: false,
            cap_gb: None,
            recommended_nexus_share_gb: None,
            flow_gb_per_day: Some(flow_gb_per_day),
            billing_cycle_days,
            projected_monthly_gb: Some(projected_monthly_gb),
            utilization_pct: None,
            severity: BadgeSeverity::Ok,
            label: "Unlimited",
            warning: None,
        },
        Some(cap) => {
            let utilization_pct = (projected_monthly_gb / cap) * 100.0;
            let (severity, label, warning) = if !utilization_pct.is_finite() {
                (
                    BadgeSeverity::Critical,
                    "Overflowed projection",
                    Some("Projected utilization percentage overflowed finite bounds."),
                )
            } else if utilization_pct + FLOAT_EPS >= ISP_CRITICAL_UTILIZATION_PCT {
                (
                    BadgeSeverity::Critical,
                    "Cap risk (>=95%)",
                    Some("Projected monthly transfer reaches or exceeds 95% of ISP cap; throttle background repair."),
                )
            } else if utilization_pct + FLOAT_EPS >= ISP_WARN_UTILIZATION_PCT {
                (
                    BadgeSeverity::Warn,
                    "Soft throttle (>=80%)",
                    Some("Projected monthly transfer reaches 80% of ISP cap; reduce background sharing."),
                )
            } else {
                (BadgeSeverity::Ok, "Within cap", None)
            };

            IspCapProjection {
                tier_id: tier.id(),
                tier_label: tier.label(),
                invalid_input: !utilization_pct.is_finite(),
                cap_gb: Some(cap),
                recommended_nexus_share_gb: Some(cap * RECOMMENDED_ISP_SHARE_FRACTION),
                flow_gb_per_day: Some(flow_gb_per_day),
                billing_cycle_days,
                projected_monthly_gb: Some(projected_monthly_gb),
                utilization_pct: utilization_pct.is_finite().then_some(utilization_pct),
                severity,
                label,
                warning,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. MTTDL durability badge (Whitepaper §2.15)
// ---------------------------------------------------------------------------

/// Durability tier returned by [`evaluate_mttdl_badge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MttdlTier {
    Invalid,
    Critical,
    Marginal,
    Durable,
    ArchiveGrade,
}

/// NaN/zero-safe `RS(k, m)` whole-model `MTTDL` durability badge (independent-loss approximation).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MttdlDurabilityBadge {
    pub data_shards: u32,
    pub parity_shards: u32,
    pub num_stripes: u32,
    pub invalid_input: bool,
    pub overflow_capped: bool,
    pub mttdl_years: Option<f64>,
    pub formatted: String,
    pub tier: MttdlTier,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub independent_loss_caveat: &'static str,
}

/// Exact natural log of binomial coefficient `ln(C(n, k))` computed iteratively to avoid overflow.
fn ln_binom(n: u32, k: u32) -> f64 {
    let k = k.min(n.saturating_sub(k));
    if k == 0 {
        return 0.0;
    }
    let mut sum = 0.0;
    for i in 1..=k {
        sum += f64::from(n - k + i).ln() - f64::from(i).ln();
    }
    sum
}

/// Human-readable formatting for `MTTDL` values in years (`<1 yr` rendered in days).
#[must_use]
pub fn format_mttdl_years(years: f64, overflow_capped: bool) -> String {
    if overflow_capped {
        return ">1e15 yr".to_string();
    }
    if !years.is_finite() || years < 0.0 {
        return "N/A".to_string();
    }
    if years < 1.0 {
        let days = years * DAYS_PER_YEAR;
        if days < 10.0 {
            format!("{days:.2} d")
        } else {
            format!("{days:.0} d")
        }
    } else if years < 1_000.0 {
        format!("{years:.1} yr")
    } else if years < 1.0e6 {
        format!("{:.1}k yr", years / 1.0e3)
    } else if years < 1.0e9 {
        format!("{:.1}M yr", years / 1.0e6)
    } else if years < 1.0e12 {
        format!("{:.1}B yr", years / 1.0e9)
    } else {
        format!("{years:.2e} yr")
    }
}

/// Computes whole-model independent-loss `MTTDL` (`years`) using Whitepaper §2.15:
/// `MTTDL_stripe = MTTF^(m+1) / (n * C(n-1, m) * MTTR^m)`, `MTTDL_model = MTTDL_stripe / num_stripes`,
/// where `n = data_shards + parity_shards`, `m = parity_shards`, `MTTF = 1 / afr` years, and `MTTR = mttr_hours / 8766`.
#[must_use]
pub fn evaluate_mttdl_badge(
    data_shards: u32,
    parity_shards: u32,
    num_stripes: u32,
    afr: f64,
    mttr_hours: f64,
) -> MttdlDurabilityBadge {
    const CAVEAT: &str = "Assumes independent permanent failures; add M_origin >= 2 and ASN/geo diversity.";

    let shards_invalid = data_shards == 0 || data_shards > MAX_RS_SHARDS || parity_shards > MAX_RS_SHARDS;
    let params_invalid = shards_invalid
        || num_stripes == 0
        || !afr.is_finite()
        || afr <= 0.0
        || !mttr_hours.is_finite()
        || mttr_hours <= 0.0;
    if params_invalid {
        return MttdlDurabilityBadge {
            data_shards,
            parity_shards,
            num_stripes,
            invalid_input: true,
            overflow_capped: false,
            mttdl_years: None,
            formatted: "N/A".to_string(),
            tier: MttdlTier::Invalid,
            severity: BadgeSeverity::Critical,
            label: "Invalid durability inputs",
            independent_loss_caveat: CAVEAT,
        };
    }

    let n = data_shards + parity_shards;
    let m = parity_shards;
    let mttf_years = 1.0 / afr;
    let mttr_years = mttr_hours / HOURS_PER_YEAR;
    let ln_mttdl = mttf_years.ln() - f64::from(n).ln() - f64::from(num_stripes).ln() - ln_binom(n - 1, m)
        + f64::from(m) * (mttf_years / mttr_years).ln();

    if !ln_mttdl.is_finite() {
        return MttdlDurabilityBadge {
            data_shards,
            parity_shards,
            num_stripes,
            invalid_input: true,
            overflow_capped: false,
            mttdl_years: None,
            formatted: "N/A".to_string(),
            tier: MttdlTier::Invalid,
            severity: BadgeSeverity::Critical,
            label: "Invalid durability inputs",
            independent_loss_caveat: CAVEAT,
        };
    }

    let (mttdl_years, overflow_capped) =
        if ln_mttdl > MAX_FINITE_MTTDL_YEARS.ln() { (MAX_FINITE_MTTDL_YEARS, true) } else { (ln_mttdl.exp(), false) };

    let (tier, severity, label) = if mttdl_years < 1.0 {
        (MttdlTier::Critical, BadgeSeverity::Critical, "Critical (<1 yr)")
    } else if mttdl_years < 10.0 {
        (MttdlTier::Marginal, BadgeSeverity::Warn, "Marginal (1-10 yr)")
    } else if mttdl_years < 100.0 {
        (MttdlTier::Durable, BadgeSeverity::Ok, "Durable (10-100 yr)")
    } else {
        (MttdlTier::ArchiveGrade, BadgeSeverity::Ok, "Archive-grade (>=100 yr)")
    };

    MttdlDurabilityBadge {
        data_shards,
        parity_shards,
        num_stripes,
        invalid_input: false,
        overflow_capped,
        mttdl_years: Some(mttdl_years),
        formatted: format_mttdl_years(mttdl_years, overflow_capped),
        tier,
        severity,
        label,
        independent_loss_caveat: CAVEAT,
    }
}

// ---------------------------------------------------------------------------
// 4. C_1M unit cost & HHI Two-Sided Viability Corridor (Whitepaper §2.18)
// ---------------------------------------------------------------------------

/// Inputs for the Whitepaper §2.18 true full-stack unit cost per `1M` tokens (`C_1M`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct C1mCostInput {
    /// Amortized hardware capex per hour (`K_hw / T_life`, USD/h, `>= 0`).
    pub capex_usd_per_hour: f64,
    /// Power usage effectiveness (`>= 1.0`, `<= 5.0`).
    pub pue: f64,
    /// Total host power in kilowatts (`>= 0`).
    pub total_power_kw: f64,
    /// Electricity tariff in USD/kWh (`>= 0`).
    pub elec_usd_per_kwh: f64,
    /// Effective steady-state throughput `R * u` in `tok/s` (`> 0`).
    pub effective_tok_per_sec: f64,
    /// Egress GB per `1M` tokens (`>= 0`).
    pub egress_gb_per_1m: f64,
    /// Egress price in USD/GB (`>= 0`).
    pub egress_usd_per_gb: f64,
    /// Flash TBW wear cost per `1M` tokens (`>= 0`).
    pub wear_usd_per_1m: f64,
    /// Metadata and repair share cost per `1M` tokens (`>= 0`).
    pub meta_usd_per_1m: f64,
}

/// Computes Whitepaper §2.18 true unit cost per `1M` tokens (`USD`).
pub fn compute_c1m_usd(input: &C1mCostInput) -> Result<f64, &'static str> {
    let non_neg = [
        input.capex_usd_per_hour,
        input.total_power_kw,
        input.elec_usd_per_kwh,
        input.egress_gb_per_1m,
        input.egress_usd_per_gb,
        input.wear_usd_per_1m,
        input.meta_usd_per_1m,
    ];
    if non_neg.iter().any(|v| !v.is_finite() || *v < 0.0) {
        return Err("cost inputs must be finite >= 0");
    }
    if !input.pue.is_finite() || !(1.0..=5.0).contains(&input.pue) {
        return Err("pue must be finite in 1.0..=5.0");
    }
    if !input.effective_tok_per_sec.is_finite() || input.effective_tok_per_sec <= 0.0 {
        return Err("effective_tok_per_sec must be finite > 0");
    }
    let node_usd_per_hour = input.capex_usd_per_hour + input.pue * input.total_power_kw * input.elec_usd_per_kwh;
    let compute_per_1m = (1.0e6 / (3_600.0 * input.effective_tok_per_sec)) * node_usd_per_hour;
    let total = compute_per_1m
        + input.egress_gb_per_1m * input.egress_usd_per_gb
        + input.wear_usd_per_1m
        + input.meta_usd_per_1m;
    if !total.is_finite() {
        return Err("computed C_1M overflowed finite bounds");
    }
    Ok(total)
}

/// Market-concentration tier on the standard `0..=10,000` `HHI` scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HhiTier {
    Invalid,
    Healthy,
    Moderate,
    Concentrated,
}

/// Classifies an `HHI` score (`0..=10_000`) into `Healthy` (`<1500`), `Moderate` (`1500..2500`), or `Concentrated` (`>=2500`).
#[must_use]
pub fn classify_hhi_bps(hhi_bps: u32) -> HhiTier {
    if hhi_bps > 10_000 {
        HhiTier::Invalid
    } else if hhi_bps < HHI_HEALTHY_MAX_EXCLUSIVE {
        HhiTier::Healthy
    } else if hhi_bps < HHI_MODERATE_MAX_EXCLUSIVE {
        HhiTier::Moderate
    } else {
        HhiTier::Concentrated
    }
}

/// Computes `(hhi_bps, max_share_pct)` from provider fractional shares summing to `1.0` (tolerance `0.01`).
pub fn compute_hhi_from_shares(shares: &[f64]) -> Result<(u32, f64), &'static str> {
    if shares.is_empty() {
        return Err("shares must be non-empty");
    }
    let mut sum = 0.0;
    let mut sum_sq = 0.0;
    let mut max_share = 0.0_f64;
    for &s in shares {
        if !s.is_finite() || !(0.0..=1.0).contains(&s) {
            return Err("each share must be finite in 0.0..=1.0");
        }
        sum += s;
        sum_sq += s * s;
        if s > max_share {
            max_share = s;
        }
    }
    if (sum - 1.0).abs() > 0.01 {
        return Err("shares must sum to 1.0 (+/- 0.01)");
    }
    let hhi_bps = (sum_sq * 10_000.0).round().clamp(0.0, 10_000.0) as u32;
    Ok((hhi_bps, max_share * 100.0))
}

/// Inputs for evaluating the Whitepaper §2.18 Two-Sided Viability Corridor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FairCorridorInput {
    /// True unit cost per `1M` tokens (`USD`, `> 0`).
    pub unit_cost_c1m_usd: f64,
    /// Consumer price per `1M` tokens (`USD`, `>= 0`).
    pub consumer_price_c1m_usd: f64,
    /// Protocol take-rate in basis points (`0..=10_000`; max `1_500`, target `500`).
    pub fee_bps: u32,
    /// Overage rate expressed as a percentage of base rate (`0..=MAX`, cap `115%`).
    pub overage_pct: f64,
    /// Herfindahl-Hirschman Index on `0..=10_000` scale.
    pub hhi_bps: u32,
    /// Optional largest single-operator market share percentage (`0..=100`, whale guard `<= 33%`).
    pub max_share_pct: Option<f64>,
    /// Whether local/offline/BYOK/export features remain free (`$0`).
    pub always_free_core: bool,
}

/// Evaluation result for the `C_1M` / `HHI` Two-Sided Viability Corridor badge.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FairCorridorBadge {
    pub invalid_input: bool,
    pub fee_bps: u32,
    pub above_target_fee: bool,
    pub fee_within_cap: bool,
    pub host_margin_ok: bool,
    pub consumer_price_ok: bool,
    pub overage_within_cap: bool,
    pub always_free_core_preserved: bool,
    pub unit_cost_c1m_usd: Option<f64>,
    pub consumer_price_c1m_usd: Option<f64>,
    pub host_net_c1m_usd: Option<f64>,
    pub overage_pct: Option<f64>,
    pub hhi_bps: Option<u32>,
    pub hhi_tier: HhiTier,
    pub whale_share_exceeded: bool,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub violations: Vec<&'static str>,
}

/// Evaluates Two-Sided Viability Corridor invariants (`fee_bps <= 1500`, `host_net >= 1.15x`,
/// `consumer_price <= 1.50x`, `overage <= 115%`, `HHI`, whale share `<= 33%`, and `Always-Free Core`).
#[must_use]
pub fn evaluate_fair_corridor(input: &FairCorridorInput) -> FairCorridorBadge {
    let bad_max_share = matches!(input.max_share_pct, Some(pct) if !pct.is_finite() || !(0.0..=100.0).contains(&pct));
    let invalid = !input.unit_cost_c1m_usd.is_finite()
        || input.unit_cost_c1m_usd <= 0.0
        || !input.consumer_price_c1m_usd.is_finite()
        || input.consumer_price_c1m_usd < 0.0
        || !input.overage_pct.is_finite()
        || input.overage_pct < 0.0
        || input.fee_bps > 10_000
        || input.hhi_bps > 10_000
        || bad_max_share;

    if invalid {
        return FairCorridorBadge {
            invalid_input: true,
            fee_bps: input.fee_bps,
            above_target_fee: input.fee_bps > TARGET_FEE_BPS,
            fee_within_cap: false,
            host_margin_ok: false,
            consumer_price_ok: false,
            overage_within_cap: false,
            always_free_core_preserved: input.always_free_core,
            unit_cost_c1m_usd: None,
            consumer_price_c1m_usd: None,
            host_net_c1m_usd: None,
            overage_pct: None,
            hhi_bps: None,
            hhi_tier: HhiTier::Invalid,
            whale_share_exceeded: false,
            severity: BadgeSeverity::Critical,
            label: "Invalid corridor inputs",
            violations: vec!["invalid_corridor_inputs"],
        };
    }

    let unit_tol = FLOAT_EPS * input.unit_cost_c1m_usd.max(1.0);
    let host_net = input.consumer_price_c1m_usd * (1.0 - f64::from(input.fee_bps) / 10_000.0);
    let fee_within_cap = input.fee_bps <= MAX_FEE_BPS;
    let host_margin_ok = host_net + unit_tol >= MIN_HOST_NET_MULTIPLIER * input.unit_cost_c1m_usd;
    let consumer_price_ok =
        input.consumer_price_c1m_usd <= MAX_CONSUMER_PRICE_MULTIPLIER * input.unit_cost_c1m_usd + unit_tol;
    let overage_within_cap = input.overage_pct <= MAX_OVERAGE_PCT + FLOAT_EPS;
    let hhi_tier = classify_hhi_bps(input.hhi_bps);
    let whale_share_exceeded =
        matches!(input.max_share_pct, Some(pct) if pct > MAX_SINGLE_OPERATOR_SHARE_PCT + FLOAT_EPS);

    let mut violations = Vec::new();
    let mut severity = BadgeSeverity::Ok;

    if !input.always_free_core {
        violations.push("always_free_core_broken");
        severity = BadgeSeverity::Critical;
    }
    if !fee_within_cap {
        violations.push("fee_exceeds_1500_bps");
        severity = BadgeSeverity::Critical;
    }
    if !host_margin_ok {
        violations.push("host_net_below_1_15x_unit_cost");
        severity = BadgeSeverity::Critical;
    }
    if !consumer_price_ok {
        violations.push("consumer_price_above_1_50x_unit_cost");
        severity = BadgeSeverity::Critical;
    }
    if !overage_within_cap {
        violations.push("overage_exceeds_115_pct");
        severity = BadgeSeverity::Critical;
    }
    match hhi_tier {
        HhiTier::Concentrated | HhiTier::Invalid => {
            violations.push("hhi_concentrated");
            severity = BadgeSeverity::Critical;
        }
        HhiTier::Moderate => {
            violations.push("hhi_moderate");
            severity = severity.worst(BadgeSeverity::Warn);
        }
        HhiTier::Healthy => {}
    }
    if whale_share_exceeded {
        violations.push("single_operator_exceeds_33_pct");
        severity = BadgeSeverity::Critical;
    }

    let label = match severity {
        BadgeSeverity::Ok => "Fair corridor OK",
        BadgeSeverity::Warn => "Moderate concentration",
        BadgeSeverity::Critical => "Corridor violation",
    };

    FairCorridorBadge {
        invalid_input: false,
        fee_bps: input.fee_bps,
        above_target_fee: input.fee_bps > TARGET_FEE_BPS,
        fee_within_cap,
        host_margin_ok,
        consumer_price_ok,
        overage_within_cap,
        always_free_core_preserved: input.always_free_core,
        unit_cost_c1m_usd: Some(input.unit_cost_c1m_usd),
        consumer_price_c1m_usd: Some(input.consumer_price_c1m_usd),
        host_net_c1m_usd: host_net.is_finite().then_some(host_net),
        overage_pct: Some(input.overage_pct),
        hhi_bps: Some(input.hhi_bps),
        hhi_tier,
        whale_share_exceeded,
        severity,
        label,
        violations,
    }
}

// ---------------------------------------------------------------------------
// 5. CoT reasoning-budget cap badge (Whitepaper §§2.16, 2.18)
// ---------------------------------------------------------------------------

/// Visual CoT reasoning-budget cap presets (`CCR-3` pickers before text boxes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReasoningBudgetPreset {
    Off,
    Low1024,
    Balanced4096,
    Deep16384,
    Custom { soft_cap_tokens: u64, hard_cap_tokens: u64 },
}

impl ReasoningBudgetPreset {
    /// Ordered picker presets (excluding free-form `Custom`).
    #[must_use]
    pub fn preset_tiers() -> [Self; 4] {
        [Self::Off, Self::Low1024, Self::Balanced4096, Self::Deep16384]
    }

    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low1024 => "low_1024",
            Self::Balanced4096 => "balanced_4096",
            Self::Deep16384 => "deep_16384",
            Self::Custom { .. } => "custom",
        }
    }

    /// Returns `(soft_cap_tokens, hard_cap_tokens)` for this preset.
    #[must_use]
    pub fn caps(self) -> (u64, u64) {
        match self {
            Self::Off => (0, 0),
            Self::Low1024 => (512, 1_024),
            Self::Balanced4096 => (2_048, 4_096),
            Self::Deep16384 => (8_192, 16_384),
            Self::Custom { soft_cap_tokens, hard_cap_tokens } => (soft_cap_tokens, hard_cap_tokens),
        }
    }
}

/// CoT reasoning-budget cap readout with `Always-Free Core` transparency.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReasoningBudgetBadge {
    pub preset_id: &'static str,
    pub invalid_input: bool,
    pub soft_cap_tokens: u64,
    pub hard_cap_tokens: u64,
    pub reasoning_tokens_used: u64,
    pub answer_tokens_used: u64,
    pub total_tokens_used: u64,
    pub reasoning_share_pct: Option<f64>,
    pub reasoning_dominates_turn: bool,
    pub always_free_core_transparent: bool,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub recommendation: &'static str,
}

/// Evaluates turn reasoning token usage against soft/hard CoT caps and warns on cost dominance (`>= 75%` of turn).
#[must_use]
pub fn evaluate_reasoning_budget(
    preset: ReasoningBudgetPreset,
    reasoning_tokens_used: u64,
    answer_tokens_used: u64,
) -> ReasoningBudgetBadge {
    let (soft_cap_tokens, hard_cap_tokens) = preset.caps();
    let total_tokens_used = reasoning_tokens_used.saturating_add(answer_tokens_used);
    let reasoning_share_pct = if total_tokens_used == 0 {
        None
    } else {
        let share = (reasoning_tokens_used as f64 / total_tokens_used as f64) * 100.0;
        share.is_finite().then_some(share)
    };

    if soft_cap_tokens > hard_cap_tokens {
        return ReasoningBudgetBadge {
            preset_id: preset.id(),
            invalid_input: true,
            soft_cap_tokens,
            hard_cap_tokens,
            reasoning_tokens_used,
            answer_tokens_used,
            total_tokens_used,
            reasoning_share_pct,
            reasoning_dominates_turn: false,
            always_free_core_transparent: true,
            severity: BadgeSeverity::Critical,
            label: "Invalid CoT cap",
            recommendation: "Soft CoT cap must not exceed hard CoT cap.",
        };
    }

    let over_hard = reasoning_tokens_used > hard_cap_tokens;
    let over_soft = reasoning_tokens_used > soft_cap_tokens;
    let reasoning_dominates_turn = reasoning_tokens_used > 0
        && matches!(reasoning_share_pct, Some(pct) if pct + FLOAT_EPS >= COT_DOMINANCE_WARN_PCT);

    let (severity, label, recommendation) = if over_hard {
        (
            BadgeSeverity::Critical,
            "Over hard CoT cap",
            "Reasoning tokens exceeded the hard cap; clamp --reasoning-budget to prevent hidden quota burn.",
        )
    } else if over_soft && reasoning_dominates_turn {
        (
            BadgeSeverity::Warn,
            "CoT dominates & over soft cap",
            "Reasoning tokens exceed the soft cap and account for >=75% of this turn; consider lowering budget.",
        )
    } else if reasoning_dominates_turn {
        (
            BadgeSeverity::Warn,
            "CoT dominates turn cost",
            "Reasoning tokens account for >=75% of total turn tokens; Always-Free Core stays transparent about CoT spend.",
        )
    } else if over_soft {
        (
            BadgeSeverity::Warn,
            "Over soft CoT cap",
            "Reasoning tokens exceeded the soft budget; monitor turn latency and energy J/token.",
        )
    } else {
        (
            BadgeSeverity::Ok,
            "Within CoT cap",
            "Reasoning spend is visible and bounded; Always-Free Core local/BYOK modes stay $0.",
        )
    };

    ReasoningBudgetBadge {
        preset_id: preset.id(),
        invalid_input: false,
        soft_cap_tokens,
        hard_cap_tokens,
        reasoning_tokens_used,
        answer_tokens_used,
        total_tokens_used,
        reasoning_share_pct,
        reasoning_dominates_turn,
        always_free_core_transparent: true,
        severity,
        label,
        recommendation,
    }
}

// ---------------------------------------------------------------------------
// 6. Combined Settings / Sidebar summary
// ---------------------------------------------------------------------------

/// Input snapshot assembled on demand (zero background polling, `CCR-5`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EconomicsSidebarInput {
    pub active_eager_mcp_tokens: u64,
    pub deferred_mcp_budget_tokens: u64,
    pub isp_cap_tier: IspCapTier,
    pub isp_flow_gb_per_day: f64,
    pub billing_cycle_days: u32,
    pub rs_data_shards: u32,
    pub rs_parity_shards: u32,
    pub rs_num_stripes: u32,
    pub node_afr: f64,
    pub repair_mttr_hours: f64,
    pub fair_corridor: FairCorridorInput,
    pub reasoning_preset: ReasoningBudgetPreset,
    pub reasoning_tokens_used: u64,
    pub answer_tokens_used: u64,
}

/// Combined deterministic view-model snapshot ready for Settings and Sidebar badge rendering.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EconomicsSidebarSummary {
    pub schema_version: u32,
    pub always_free_core: bool,
    pub overall_severity: BadgeSeverity,
    pub mcp_schema: McpSchemaTokenMeter,
    pub isp_cap: IspCapProjection,
    pub mttdl: MttdlDurabilityBadge,
    pub fair_corridor: FairCorridorBadge,
    pub reasoning_budget: ReasoningBudgetBadge,
    pub badges: Vec<BadgeDescriptor>,
}

/// Builds the combined deterministic Settings/Sidebar badge summary snapshot.
#[must_use]
pub fn build_economics_sidebar_summary(input: &EconomicsSidebarInput) -> EconomicsSidebarSummary {
    let mcp_schema = evaluate_mcp_schema_meter(input.active_eager_mcp_tokens, input.deferred_mcp_budget_tokens);
    let isp_cap = evaluate_isp_cap(input.isp_cap_tier, input.isp_flow_gb_per_day, input.billing_cycle_days);
    let mttdl = evaluate_mttdl_badge(
        input.rs_data_shards,
        input.rs_parity_shards,
        input.rs_num_stripes,
        input.node_afr,
        input.repair_mttr_hours,
    );
    let fair_corridor = evaluate_fair_corridor(&input.fair_corridor);
    let reasoning_budget =
        evaluate_reasoning_budget(input.reasoning_preset, input.reasoning_tokens_used, input.answer_tokens_used);

    let overall_severity = mcp_schema
        .severity
        .worst(isp_cap.severity)
        .worst(mttdl.severity)
        .worst(fair_corridor.severity)
        .worst(reasoning_budget.severity);

    let mcp_value = match mcp_schema.bloat_ratio {
        Some(r) => format!("{} / {} tok ({r:.1}x)", mcp_schema.active_eager_tokens, mcp_schema.deferred_budget_tokens),
        None => format!("{} / {} tok", mcp_schema.active_eager_tokens, mcp_schema.deferred_budget_tokens),
    };
    let isp_value = match (isp_cap.utilization_pct, isp_cap.projected_monthly_gb) {
        (Some(pct), Some(proj)) => format!("{pct:.0}% ({proj:.1} GB/mo)"),
        (None, Some(proj)) => format!("{proj:.1} GB/mo (unlimited)"),
        _ => isp_cap.label.to_string(),
    };
    let corridor_value = match (fair_corridor.fee_bps, fair_corridor.hhi_bps) {
        (fee, Some(hhi)) if !fair_corridor.invalid_input => format!("fee {fee} bps · HHI {hhi}"),
        _ => fair_corridor.label.to_string(),
    };
    let cot_value = match reasoning_budget.reasoning_share_pct {
        Some(pct) => {
            format!(
                "{} / {} tok ({pct:.0}% CoT)",
                reasoning_budget.reasoning_tokens_used, reasoning_budget.hard_cap_tokens
            )
        }
        None => format!("{} / {} tok", reasoning_budget.reasoning_tokens_used, reasoning_budget.hard_cap_tokens),
    };

    let badges = vec![
        BadgeDescriptor {
            id: "mcp_schema",
            title: "MCP schema budget",
            severity: mcp_schema.severity,
            value_text: mcp_value,
            tooltip: format!("{}: {}", mcp_schema.label, mcp_schema.recommendation),
        },
        BadgeDescriptor {
            id: "isp_cap",
            title: "ISP monthly cap",
            severity: isp_cap.severity,
            value_text: isp_value,
            tooltip: match isp_cap.warning {
                Some(w) => format!("{}: {w}", isp_cap.label),
                None => format!("{}: {}", isp_cap.tier_label, isp_cap.label),
            },
        },
        BadgeDescriptor {
            id: "mttdl",
            title: "RS durability (MTTDL)",
            severity: mttdl.severity,
            value_text: format!("RS({},{}) {}", mttdl.data_shards, mttdl.parity_shards, mttdl.formatted),
            tooltip: format!("{} — {}", mttdl.label, mttdl.independent_loss_caveat),
        },
        BadgeDescriptor {
            id: "fair_corridor",
            title: "Fair-corridor economics",
            severity: fair_corridor.severity,
            value_text: corridor_value,
            tooltip: if fair_corridor.violations.is_empty() {
                "Two-Sided Viability Corridor OK; Always-Free Core preserved.".to_string()
            } else {
                format!("{}: {}", fair_corridor.label, fair_corridor.violations.join(", "))
            },
        },
        BadgeDescriptor {
            id: "reasoning_budget",
            title: "CoT reasoning cap",
            severity: reasoning_budget.severity,
            value_text: cot_value,
            tooltip: format!("{}: {}", reasoning_budget.label, reasoning_budget.recommendation),
        },
    ];

    EconomicsSidebarSummary {
        schema_version: 1,
        always_free_core: fair_corridor.always_free_core_preserved,
        overall_severity,
        mcp_schema,
        isp_cap,
        mttdl,
        fair_corridor,
        reasoning_budget,
        badges,
    }
}

// ---------------------------------------------------------------------------
// 7. Whitepaper v7.0: Pollaczek–Khinchine M/G/1 queue wait (§2.19)
// ---------------------------------------------------------------------------

/// `Serialize`-only readout for Pollaczek–Khinchine `M/G/1` mean queue wait (`W_q`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Mg1QueueWaitBadge {
    pub invalid_input: bool,
    pub unstable_queue: bool,
    pub rho: Option<f64>,
    pub mean_service_sec: Option<f64>,
    pub squared_coeff_var: Option<f64>,
    /// Mean queue wait `W_q = (rho * E[S] / (2 * (1 - rho))) * (1 + c_s^2)` in seconds.
    pub mean_wait_sec: Option<f64>,
    /// Wait relative to mean service time (`W_q / E[S]`).
    pub wait_multiplier: Option<f64>,
    /// Exponential `M/M/1` (`c_s^2 = 1.0`) baseline wait for comparison with `M/M/c` tables.
    pub mm1_baseline_wait_sec: Option<f64>,
    /// Ratio `W_q(M/G/1) / W_q(M/M/1) = (1 + c_s^2) / 2`.
    pub heavy_tail_ratio_vs_mm1: Option<f64>,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub recommendation: &'static str,
}

/// Evaluates Pollaczek–Khinchine `M/G/1` mean queue wait (Whitepaper v7.0 §2.19).
///
/// Reference values at `rho = 0.80`, `mean_service_sec = 4.0`:
///   * `c_s^2 = 0.00` (`M/D/1`): `8.00 s` (`2.00x E[S]`)
///   * `c_s^2 = 1.00` (`M/M/1`): `16.00 s` (`4.00x E[S]`)
///   * `c_s^2 = 5.06` (heavy-tail LLM FIFO): `48.48 s` (`12.12x E[S]`)
///
/// Fails closed (`mean_wait_sec: None`, `Critical`) on `NaN`, `Inf`, negative values, `mean_service_sec <= 0`,
/// or unstable saturation (`rho >= 1.0`).
#[must_use]
pub fn evaluate_mg1_queue_wait(rho: f64, mean_service_sec: f64, squared_coeff_var: f64) -> Mg1QueueWaitBadge {
    if !rho.is_finite()
        || rho < 0.0
        || !mean_service_sec.is_finite()
        || mean_service_sec <= 0.0
        || !squared_coeff_var.is_finite()
        || squared_coeff_var < 0.0
    {
        return Mg1QueueWaitBadge {
            invalid_input: true,
            unstable_queue: false,
            rho: None,
            mean_service_sec: None,
            squared_coeff_var: None,
            mean_wait_sec: None,
            wait_multiplier: None,
            mm1_baseline_wait_sec: None,
            heavy_tail_ratio_vs_mm1: None,
            severity: BadgeSeverity::Critical,
            label: "Invalid M/G/1 inputs",
            recommendation: "Use finite rho >= 0, mean_service_sec > 0, and c_s^2 >= 0.",
        };
    }

    if rho >= 1.0 {
        return Mg1QueueWaitBadge {
            invalid_input: false,
            unstable_queue: true,
            rho: Some(rho),
            mean_service_sec: Some(mean_service_sec),
            squared_coeff_var: Some(squared_coeff_var),
            mean_wait_sec: None,
            wait_multiplier: None,
            mm1_baseline_wait_sec: None,
            heavy_tail_ratio_vs_mm1: None,
            severity: BadgeSeverity::Critical,
            label: "Unstable queue (rho >= 1.0)",
            recommendation: "Arrival rate meets or exceeds capacity; shed load, split pools, or add peers.",
        };
    }

    let mm1_baseline_wait_sec = (rho * mean_service_sec) / (2.0 * (1.0 - rho)) * 2.0;
    let mean_wait_sec = ((rho * mean_service_sec) / (2.0 * (1.0 - rho))) * (1.0 + squared_coeff_var);
    let wait_multiplier = mean_wait_sec / mean_service_sec;
    let heavy_tail_ratio_vs_mm1 = (1.0 + squared_coeff_var) / 2.0;

    if !mean_wait_sec.is_finite()
        || !wait_multiplier.is_finite()
        || !mm1_baseline_wait_sec.is_finite()
        || !heavy_tail_ratio_vs_mm1.is_finite()
    {
        return Mg1QueueWaitBadge {
            invalid_input: true,
            unstable_queue: false,
            rho: Some(rho),
            mean_service_sec: Some(mean_service_sec),
            squared_coeff_var: Some(squared_coeff_var),
            mean_wait_sec: None,
            wait_multiplier: None,
            mm1_baseline_wait_sec: None,
            heavy_tail_ratio_vs_mm1: None,
            severity: BadgeSeverity::Critical,
            label: "Overflowed M/G/1 wait",
            recommendation: "Queue parameters overflowed finite numeric bounds.",
        };
    }

    let (severity, label, recommendation) = if rho + FLOAT_EPS >= MG1_UTILIZATION_CRITICAL_THRESHOLD
        || wait_multiplier + FLOAT_EPS >= MG1_WAIT_MULTIPLIER_CRITICAL
    {
        (
            BadgeSeverity::Critical,
            "Severe heavy-tail wait",
            "FIFO queue wait is severely amplified; enable Cobham short-lane-first priority and lower rho < 0.80.",
        )
    } else if rho + FLOAT_EPS >= MG1_UTILIZATION_WARN_THRESHOLD
        || (rho > FLOAT_EPS && squared_coeff_var > 1.0 + FLOAT_EPS)
    {
        (
            BadgeSeverity::Warn,
            "Elevated M/G/1 wait",
            "Keep steady-state rho < 0.80 and separate short interactive turns from long outputs.",
        )
    } else {
        (
            BadgeSeverity::Ok,
            "Healthy queue headroom",
            "Utilization and output variance remain within steady-state headroom.",
        )
    };

    Mg1QueueWaitBadge {
        invalid_input: false,
        unstable_queue: false,
        rho: Some(rho),
        mean_service_sec: Some(mean_service_sec),
        squared_coeff_var: Some(squared_coeff_var),
        mean_wait_sec: Some(mean_wait_sec),
        wait_multiplier: Some(wait_multiplier),
        mm1_baseline_wait_sec: Some(mm1_baseline_wait_sec),
        heavy_tail_ratio_vs_mm1: Some(heavy_tail_ratio_vs_mm1),
        severity,
        label,
        recommendation,
    }
}

// ---------------------------------------------------------------------------
// 8. Whitepaper v7.0: Dory 2.0 loop-scaled C_1M badge (§2.21)
// ---------------------------------------------------------------------------

/// `Serialize`-only badge for `Dory 2.0` loop-depth `k`-scaled active parameters and unit cost (`C_1M`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LoopScaledC1mBadge {
    pub invalid_input: bool,
    pub loop_count_k: u32,
    pub base_c1m_usd: Option<f64>,
    /// Exact formula: `3.7B + (k - 1) * 1.5B` (`8.2B` at `k = 4`; prose whitepaper rounds to `8.3B`).
    pub effective_active_params_b: Option<f64>,
    /// Multiplier relative to `k = 1` (`effective_active_params_b / 3.7`).
    pub loop_scale_factor: Option<f64>,
    /// Scaled cost per `1M` tokens (`base_c1m_usd * loop_scale_factor`).
    pub scaled_c1m_usd: Option<f64>,
    /// Homogeneous `k`-pool isolation flag (mixing loop depths drops throughput e.g. `173 -> 67 tok/s`).
    pub pool_isolation_required: bool,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub recommendation: &'static str,
}

/// Evaluates `Dory 2.0` loop-scaled `C_1M` using `3.7B + (k - 1) * 1.5B` active parameters (Whitepaper v7.0 §2.21).
///
/// At `k = 1`: `3.7B` (`1.0x`). At `k = 4`: `8.2B` (`~2.22x`, matching the empirical `2.2–2.4x` compute slowdown).
/// Requires homogeneous `k`-pool isolation whenever `k > 1`.
#[must_use]
pub fn evaluate_loop_scaled_c1m(base_c1m_usd: f64, loop_count_k: u32) -> LoopScaledC1mBadge {
    if !base_c1m_usd.is_finite() || base_c1m_usd < 0.0 || loop_count_k == 0 || loop_count_k > DORY_MAX_LOOP_COUNT_K {
        return LoopScaledC1mBadge {
            invalid_input: true,
            loop_count_k,
            base_c1m_usd: None,
            effective_active_params_b: None,
            loop_scale_factor: None,
            scaled_c1m_usd: None,
            pool_isolation_required: false,
            severity: BadgeSeverity::Critical,
            label: "Invalid loop-scaling inputs",
            recommendation: "Use finite base_c1m_usd >= 0 and loop_count_k in 1..=64.",
        };
    }

    let effective_active_params_b =
        DORY_BASE_ACTIVE_PARAMS_B + f64::from(loop_count_k - 1) * DORY_LOOP_INCREMENT_PARAMS_B;
    let loop_scale_factor = effective_active_params_b / DORY_BASE_ACTIVE_PARAMS_B;
    let scaled_c1m_usd = base_c1m_usd * loop_scale_factor;

    if !effective_active_params_b.is_finite() || !loop_scale_factor.is_finite() || !scaled_c1m_usd.is_finite() {
        return LoopScaledC1mBadge {
            invalid_input: true,
            loop_count_k,
            base_c1m_usd: Some(base_c1m_usd),
            effective_active_params_b: None,
            loop_scale_factor: None,
            scaled_c1m_usd: None,
            pool_isolation_required: loop_count_k > 1,
            severity: BadgeSeverity::Critical,
            label: "Overflowed loop-scaled C_1M",
            recommendation: "Loop-scaled unit cost overflowed finite numeric bounds.",
        };
    }

    let pool_isolation_required = loop_count_k > 1;
    let (severity, label, recommendation) = if loop_count_k == 1 {
        (BadgeSeverity::Ok, "Baseline k=1 pool", "No loop multiplier applied; baseline 3.7B active parameter pricing.")
    } else if loop_count_k <= 4 {
        (
            BadgeSeverity::Warn,
            "Loop-scaled k-pool (isolate)",
            "Isolate homogeneous k-pools (avoid 173->67 tok/s mixed-loop collapse) and price C_1M at scaled compute.",
        )
    } else {
        (
            BadgeSeverity::Critical,
            "Deep k-pool (high C_1M)",
            "Deep loop depth materially multiplies compute/energy cost; isolate pool and cap loop depth per quota.",
        )
    };

    LoopScaledC1mBadge {
        invalid_input: false,
        loop_count_k,
        base_c1m_usd: Some(base_c1m_usd),
        effective_active_params_b: Some(effective_active_params_b),
        loop_scale_factor: Some(loop_scale_factor),
        scaled_c1m_usd: Some(scaled_c1m_usd),
        pool_isolation_required,
        severity,
        label,
        recommendation,
    }
}

/// View-model badge for Video 33 (`i29N3HB_o4Q`, FerrousLLM / Ollama v0.40.14):
/// surfaces `Min Free OS RAM`, page-cache bypass recommendation, and Windows+NVIDIA `use_mmap=true`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MoeSpillHintBadge {
    pub invalid_input: bool,
    pub spills_off_vram: bool,
    pub recommend_page_cache_bypass: bool,
    pub recommend_ollama_use_mmap: bool,
    pub min_free_os_ram_mib: Option<f64>,
    pub severity: BadgeSeverity,
    pub label: &'static str,
    pub recommendation: &'static str,
}

/// Evaluates MoE VRAM-spill safety, OS page-cache bypass, and Windows+NVIDIA Ollama `use_mmap` guidance.
pub fn evaluate_moe_spill_hint(
    is_windows: bool,
    is_nvidia: bool,
    model_size_gb: f64,
    vram_gb: f64,
    min_free_os_ram_mib: Option<f64>,
) -> MoeSpillHintBadge {
    if !model_size_gb.is_finite() || model_size_gb <= 0.0 || !vram_gb.is_finite() || vram_gb < 0.0 {
        return MoeSpillHintBadge {
            invalid_input: true,
            spills_off_vram: false,
            recommend_page_cache_bypass: false,
            recommend_ollama_use_mmap: false,
            min_free_os_ram_mib: None,
            severity: BadgeSeverity::Critical,
            label: "Invalid model/VRAM input",
            recommendation: "Provide finite model_size_gb > 0 and vram_gb >= 0.",
        };
    }
    if let Some(free) = min_free_os_ram_mib {
        if !free.is_finite() || free < 0.0 {
            return MoeSpillHintBadge {
                invalid_input: true,
                spills_off_vram: false,
                recommend_page_cache_bypass: false,
                recommend_ollama_use_mmap: false,
                min_free_os_ram_mib: None,
                severity: BadgeSeverity::Critical,
                label: "Invalid OS RAM reading",
                recommendation: "Provide finite min_free_os_ram_mib >= 0.",
            };
        }
    }

    let spills = model_size_gb > vram_gb;
    let use_mmap = spills && is_windows && is_nvidia;
    let (severity, label, recommendation) = match min_free_os_ram_mib {
        Some(free) if free < 1024.0 => (
            BadgeSeverity::Critical,
            "Low free OS RAM (<1 GiB)",
            "Enable O_DIRECT / FILE_FLAG_NO_BUFFERING bypass or reduce model size so the foreground window never thrashes.",
        ),
        Some(free) if free < 2048.0 && spills => (
            BadgeSeverity::Warn,
            "Spilling (tight OS RAM)",
            "Consider direct SSD reads and in-place CPU RAM-expert execution to preserve OS headroom.",
        ),
        _ if use_mmap => (
            BadgeSeverity::Warn,
            "Ollama Windows: use_mmap=true",
            "On Windows+NVIDIA, enable use_mmap=true to avoid large spilling load crashes (load fix, not decode speedup).",
        ),
        _ if spills => (
            BadgeSeverity::Warn,
            "Model spills off VRAM",
            "Prefer LFU/LRU VRAM hot-cache, in-place CPU RAM experts, and page-cache bypass where supported.",
        ),
        _ => (
            BadgeSeverity::Ok,
            "Fits in VRAM",
            "Model fits inside VRAM; default mapping and zero SSD spill expected.",
        ),
    };

    MoeSpillHintBadge {
        invalid_input: false,
        spills_off_vram: spills,
        recommend_page_cache_bypass: spills,
        recommend_ollama_use_mmap: use_mmap,
        min_free_os_ram_mib,
        severity,
        label,
        recommendation,
    }
}

/// View-model badge enforcing Video 33 anti-repeat fair benchmark hygiene.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BenchHygieneBadge {
    pub cold_start_reported: bool,
    pub diverse_zero_repeat_reported: bool,
    pub min_free_os_ram_reported: bool,
    pub rival_tuned: bool,
    pub severity: BadgeSeverity,
    pub label: &'static str,
}

/// Classifies whether an MoE engine benchmark avoids repeated-prompt cache inflation and untuned-rival bias.
pub fn evaluate_diverse_bench_hygiene(
    cold_start_reported: bool,
    diverse_zero_repeat_reported: bool,
    min_free_os_ram_reported: bool,
    rival_tuned: bool,
) -> BenchHygieneBadge {
    let score = u8::from(cold_start_reported)
        + u8::from(diverse_zero_repeat_reported)
        + u8::from(min_free_os_ram_reported)
        + u8::from(rival_tuned);
    let (severity, label) = if score == 4 {
        (BadgeSeverity::Ok, "Fair diverse benchmark")
    } else if !diverse_zero_repeat_reported {
        (BadgeSeverity::Critical, "Repeat-prompt inflation risk")
    } else {
        (BadgeSeverity::Warn, "Incomplete benchmark metadata")
    };
    BenchHygieneBadge {
        cold_start_reported,
        diverse_zero_repeat_reported,
        min_free_os_ram_reported,
        rival_tuned,
        severity,
        label,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_corridor() -> FairCorridorInput {
        FairCorridorInput {
            unit_cost_c1m_usd: 0.25,
            consumer_price_c1m_usd: 0.35,
            fee_bps: 500,
            overage_pct: 100.0,
            hhi_bps: 1_000,
            max_share_pct: Some(20.0),
            always_free_core: true,
        }
    }

    #[test]
    fn mcp_schema_meter_ranges_and_zero_budget() {
        let eager = estimate_eager_mcp_tokens(54, 10, 150);
        assert_eq!(eager, 81_000);

        let crit = evaluate_mcp_schema_meter(eager, DEFAULT_MCP_DEFERRED_BUDGET_TOKENS);
        assert_eq!(crit.severity, BadgeSeverity::Critical);
        assert_eq!(crit.estimated_savings_tokens, 79_000);
        assert!((crit.bloat_ratio.unwrap() - 40.5).abs() < 1e-9);

        let ok = evaluate_mcp_schema_meter(2_000, 2_000);
        assert_eq!(ok.severity, BadgeSeverity::Ok);
        assert_eq!(ok.estimated_savings_tokens, 0);

        let warn = evaluate_mcp_schema_meter(2_001, 2_000);
        assert_eq!(warn.severity, BadgeSeverity::Warn);

        let warn_edge = evaluate_mcp_schema_meter(10_000, 2_000);
        assert_eq!(warn_edge.severity, BadgeSeverity::Warn);

        let crit_edge = evaluate_mcp_schema_meter(10_001, 2_000);
        assert_eq!(crit_edge.severity, BadgeSeverity::Critical);

        let zero_both = evaluate_mcp_schema_meter(0, 0);
        assert_eq!(zero_both.severity, BadgeSeverity::Ok);
        assert_eq!(zero_both.bloat_ratio, Some(0.0));

        let zero_budget_active = evaluate_mcp_schema_meter(100, 0);
        assert_eq!(zero_budget_active.severity, BadgeSeverity::Critical);
        assert_eq!(zero_budget_active.bloat_ratio, None);
    }

    #[test]
    fn isp_cap_presets_thresholds_and_invalid_inputs() {
        assert_eq!(IspCapTier::preset_tiers().len(), 4);

        // 10% share of 1.2 TB/mo = 120 GB/mo (4.0 GB/day over 30 days)
        let safe = evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, 4.0, 30);
        assert_eq!(safe.severity, BadgeSeverity::Ok);
        assert!((safe.projected_monthly_gb.unwrap() - 120.0).abs() < 1e-9);
        assert!((safe.utilization_pct.unwrap() - 10.0).abs() < 1e-9);
        assert!((safe.recommended_nexus_share_gb.unwrap() - 120.0).abs() < 1e-9);

        // Exact 80% and 95% boundaries on 1,200 GB/mo
        let just_below_warn = evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, 31.99, 30);
        assert_eq!(just_below_warn.severity, BadgeSeverity::Ok);

        let warn_80 = evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, 32.0, 30);
        assert_eq!(warn_80.severity, BadgeSeverity::Warn);
        assert!((warn_80.utilization_pct.unwrap() - 80.0).abs() < 1e-9);

        let warn_below_95 = evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, 37.99, 30);
        assert_eq!(warn_below_95.severity, BadgeSeverity::Warn);

        let crit_95 = evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, 38.0, 30);
        assert_eq!(crit_95.severity, BadgeSeverity::Critical);
        assert!((crit_95.utilization_pct.unwrap() - 95.0).abs() < 1e-9);

        // Unlimited plan
        let unlimited = evaluate_isp_cap(IspCapTier::Unlimited, 250.0, 30);
        assert_eq!(unlimited.severity, BadgeSeverity::Ok);
        assert!(unlimited.cap_gb.is_none());
        assert!(unlimited.utilization_pct.is_none());
        assert!((unlimited.projected_monthly_gb.unwrap() - 7_500.0).abs() < 1e-9);

        // Custom valid and invalid (0, negative, NaN, Inf)
        let custom_ok = evaluate_isp_cap(IspCapTier::CustomGb { cap_gb: 300.0 }, 5.0, 30);
        assert_eq!(custom_ok.severity, BadgeSeverity::Ok);
        assert!((custom_ok.utilization_pct.unwrap() - 50.0).abs() < 1e-9);

        for bad in [0.0, -10.0, f64::NAN, f64::INFINITY] {
            let r = evaluate_isp_cap(IspCapTier::CustomGb { cap_gb: bad }, 1.0, 30);
            assert!(r.invalid_input);
            assert_eq!(r.severity, BadgeSeverity::Critical);
            assert!(r.utilization_pct.is_none());
        }
        for bad_flow in [-0.1, f64::NAN, f64::INFINITY] {
            let r = evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, bad_flow, 30);
            assert!(r.invalid_input);
            assert_eq!(r.severity, BadgeSeverity::Critical);
        }
        assert!(evaluate_isp_cap(IspCapTier::ResidentialCable1200Gb, 1.0, 0).invalid_input);
    }

    #[test]
    fn mttdl_matches_whitepaper_v5_and_handles_edge_cases() {
        // Row 1: MTTF = 20 d, MTTR = 24 h => ~0.81 d whole model (1,000 stripes, RS(8,4))
        let fail = evaluate_mttdl_badge(8, 4, 1_000, DAYS_PER_YEAR / 20.0, 24.0);
        assert_eq!(fail.tier, MttdlTier::Critical);
        assert_eq!(fail.severity, BadgeSeverity::Critical);
        assert!((fail.mttdl_years.unwrap() * DAYS_PER_YEAR - 0.8080808).abs() < 1e-3);
        assert_eq!(fail.formatted, "0.81 d");

        // Row 2: MTTF = 20 d, MTTR = 6 h => ~0.57 yr
        let fast6 = evaluate_mttdl_badge(8, 4, 1_000, DAYS_PER_YEAR / 20.0, 6.0);
        assert_eq!(fast6.tier, MttdlTier::Critical);
        assert!((fast6.mttdl_years.unwrap() - 0.5664).abs() < 1e-2);

        // Row 3: MTTF = 20 d, MTTR = 1 h => ~734 yr
        let fast1 = evaluate_mttdl_badge(8, 4, 1_000, DAYS_PER_YEAR / 20.0, 1.0);
        assert_eq!(fast1.tier, MttdlTier::ArchiveGrade);
        assert!((fast1.mttdl_years.unwrap() - 734.02).abs() < 1.0);

        // Row 4: MTTF = 180 d, MTTR = 24 h => ~130.6 yr
        let pass = evaluate_mttdl_badge(8, 4, 1_000, DAYS_PER_YEAR / 180.0, 24.0);
        assert_eq!(pass.tier, MttdlTier::ArchiveGrade);
        assert_eq!(pass.severity, BadgeSeverity::Ok);
        assert!((pass.mttdl_years.unwrap() - 130.64).abs() < 0.2);
        assert_eq!(pass.formatted, "130.6 yr");

        // Zero parity shards still valid math (single-loss failure)
        let no_parity = evaluate_mttdl_badge(8, 0, 100, 1.0, 24.0);
        assert!(!no_parity.invalid_input);
        assert_eq!(no_parity.tier, MttdlTier::Critical);

        // High parity caps cleanly instead of returning Inf
        let capped = evaluate_mttdl_badge(8, 32, 10, 0.01, 1.0);
        assert!(!capped.invalid_input);
        assert!(capped.overflow_capped);
        assert_eq!(capped.formatted, ">1e15 yr");
        assert!(capped.mttdl_years.unwrap().is_finite());

        // Zero / NaN / Inf / invalid shard inputs fail closed
        for (k, m, stripes, afr, mttr) in [
            (0, 4, 1_000, 0.5, 24.0),
            (65, 4, 1_000, 0.5, 24.0),
            (8, 65, 1_000, 0.5, 24.0),
            (8, 4, 0, 0.5, 24.0),
            (8, 4, 1_000, 0.0, 24.0),
            (8, 4, 1_000, -1.0, 24.0),
            (8, 4, 1_000, f64::NAN, 24.0),
            (8, 4, 1_000, f64::INFINITY, 24.0),
            (8, 4, 1_000, 0.5, 0.0),
            (8, 4, 1_000, 0.5, -6.0),
            (8, 4, 1_000, 0.5, f64::NAN),
            (8, 4, 1_000, 0.5, f64::INFINITY),
        ] {
            let b = evaluate_mttdl_badge(k, m, stripes, afr, mttr);
            assert!(b.invalid_input);
            assert_eq!(b.tier, MttdlTier::Invalid);
            assert_eq!(b.severity, BadgeSeverity::Critical);
            assert!(b.mttdl_years.is_none());
        }
    }

    #[test]
    fn c1m_unit_cost_matches_whitepaper_v6_examples() {
        let home_elec = compute_c1m_usd(&C1mCostInput {
            capex_usd_per_hour: 0.0,
            pue: 1.0,
            total_power_kw: 0.4,
            elec_usd_per_kwh: 0.15,
            effective_tok_per_sec: 100.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .unwrap();
        assert!((home_elec - 0.1666666667).abs() < 1e-4);

        let colo_h200 = compute_c1m_usd(&C1mCostInput {
            capex_usd_per_hour: 2.0,
            pue: 1.0,
            total_power_kw: 0.0,
            elec_usd_per_kwh: 0.0,
            effective_tok_per_sec: 2_000.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .unwrap();
        assert!((colo_h200 - 0.2777777778).abs() < 1e-4);

        assert!(compute_c1m_usd(&C1mCostInput {
            capex_usd_per_hour: 0.0,
            pue: 0.9,
            total_power_kw: 0.4,
            elec_usd_per_kwh: 0.15,
            effective_tok_per_sec: 100.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .is_err());
        assert!(compute_c1m_usd(&C1mCostInput {
            capex_usd_per_hour: f64::NAN,
            pue: 1.0,
            total_power_kw: 0.4,
            elec_usd_per_kwh: 0.15,
            effective_tok_per_sec: 100.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .is_err());
    }

    #[test]
    fn fair_corridor_and_hhi_boundaries() {
        // Baseline healthy
        let ok = evaluate_fair_corridor(&healthy_corridor());
        assert_eq!(ok.severity, BadgeSeverity::Ok);
        assert!(ok.violations.is_empty());
        assert!(!ok.above_target_fee);

        // Exact fee = 1500 bps allowed; 1501 fails
        let fee_max = evaluate_fair_corridor(&FairCorridorInput {
            unit_cost_c1m_usd: 1.0,
            consumer_price_c1m_usd: 1.40,
            fee_bps: 1_500, // host_net = 1.19 >= 1.15
            overage_pct: 115.0,
            hhi_bps: 1_499,
            max_share_pct: Some(33.0),
            always_free_core: true,
        });
        assert_eq!(fee_max.severity, BadgeSeverity::Ok);
        assert!(fee_max.above_target_fee);
        assert!(fee_max.fee_within_cap);
        assert!(fee_max.host_margin_ok);
        assert!(fee_max.consumer_price_ok);
        assert!(fee_max.overage_within_cap);

        let fee_over = evaluate_fair_corridor(&FairCorridorInput { fee_bps: 1_501, ..healthy_corridor() });
        assert_eq!(fee_over.severity, BadgeSeverity::Critical);
        assert!(!fee_over.fee_within_cap);

        // Exact 1.15x host_net boundary & violation
        let host_edge = evaluate_fair_corridor(&FairCorridorInput {
            unit_cost_c1m_usd: 1.0,
            consumer_price_c1m_usd: 1.15,
            fee_bps: 0,
            ..healthy_corridor()
        });
        assert!(host_edge.host_margin_ok);
        let host_low = evaluate_fair_corridor(&FairCorridorInput {
            unit_cost_c1m_usd: 1.0,
            consumer_price_c1m_usd: 1.1499,
            fee_bps: 0,
            ..healthy_corridor()
        });
        assert!(!host_low.host_margin_ok);
        assert_eq!(host_low.severity, BadgeSeverity::Critical);

        // Exact 1.50x consumer price boundary & violation
        let price_edge = evaluate_fair_corridor(&FairCorridorInput {
            unit_cost_c1m_usd: 1.0,
            consumer_price_c1m_usd: 1.50,
            fee_bps: 500,
            ..healthy_corridor()
        });
        assert!(price_edge.consumer_price_ok);
        let price_high = evaluate_fair_corridor(&FairCorridorInput {
            unit_cost_c1m_usd: 1.0,
            consumer_price_c1m_usd: 1.5001,
            fee_bps: 500,
            ..healthy_corridor()
        });
        assert!(!price_high.consumer_price_ok);
        assert_eq!(price_high.severity, BadgeSeverity::Critical);

        // Overage 115% boundary & violation
        let overage_ok = evaluate_fair_corridor(&FairCorridorInput { overage_pct: 115.0, ..healthy_corridor() });
        assert!(overage_ok.overage_within_cap);
        let overage_bad = evaluate_fair_corridor(&FairCorridorInput { overage_pct: 115.1, ..healthy_corridor() });
        assert!(!overage_bad.overage_within_cap);
        assert_eq!(overage_bad.severity, BadgeSeverity::Critical);

        // HHI 1500 / 2500 boundaries
        assert_eq!(classify_hhi_bps(1_499), HhiTier::Healthy);
        assert_eq!(classify_hhi_bps(1_500), HhiTier::Moderate);
        assert_eq!(classify_hhi_bps(2_499), HhiTier::Moderate);
        assert_eq!(classify_hhi_bps(2_500), HhiTier::Concentrated);
        assert_eq!(classify_hhi_bps(10_001), HhiTier::Invalid);

        let mod_hhi = evaluate_fair_corridor(&FairCorridorInput { hhi_bps: 1_500, ..healthy_corridor() });
        assert_eq!(mod_hhi.severity, BadgeSeverity::Warn);
        let crit_hhi = evaluate_fair_corridor(&FairCorridorInput { hhi_bps: 2_500, ..healthy_corridor() });
        assert_eq!(crit_hhi.severity, BadgeSeverity::Critical);

        // Whale > 33% & Always-Free Core false
        let whale = evaluate_fair_corridor(&FairCorridorInput { max_share_pct: Some(33.1), ..healthy_corridor() });
        assert!(whale.whale_share_exceeded);
        assert_eq!(whale.severity, BadgeSeverity::Critical);

        let paywalled = evaluate_fair_corridor(&FairCorridorInput { always_free_core: false, ..healthy_corridor() });
        assert_eq!(paywalled.severity, BadgeSeverity::Critical);
        assert!(paywalled.violations.contains(&"always_free_core_broken"));

        // compute_hhi_from_shares matches Whitepaper examples
        let (h10, max10) = compute_hhi_from_shares(&[0.1; 10]).unwrap();
        assert_eq!(h10, 1_000);
        assert!((max10 - 10.0).abs() < 1e-9);
        let (h_whale, max_whale) = compute_hhi_from_shares(&[0.6, 0.1, 0.1, 0.1, 0.1]).unwrap();
        assert_eq!(h_whale, 4_000);
        assert!((max_whale - 60.0).abs() < 1e-9);
        assert!(compute_hhi_from_shares(&[]).is_err());
        assert!(compute_hhi_from_shares(&[0.5, 0.2]).is_err());

        // NaN / zero / inf / out-of-range inputs fail closed
        for bad in [
            FairCorridorInput { unit_cost_c1m_usd: 0.0, ..healthy_corridor() },
            FairCorridorInput { unit_cost_c1m_usd: f64::NAN, ..healthy_corridor() },
            FairCorridorInput { consumer_price_c1m_usd: f64::INFINITY, ..healthy_corridor() },
            FairCorridorInput { overage_pct: -1.0, ..healthy_corridor() },
            FairCorridorInput { fee_bps: 10_001, ..healthy_corridor() },
            FairCorridorInput { hhi_bps: 10_001, ..healthy_corridor() },
            FairCorridorInput { max_share_pct: Some(101.0), ..healthy_corridor() },
            FairCorridorInput { max_share_pct: Some(f64::NAN), ..healthy_corridor() },
        ] {
            let r = evaluate_fair_corridor(&bad);
            assert!(r.invalid_input);
            assert_eq!(r.severity, BadgeSeverity::Critical);
        }
    }

    #[test]
    fn reasoning_budget_presets_dominance_and_invalid_custom() {
        assert_eq!(ReasoningBudgetPreset::preset_tiers().len(), 4);

        let ok = evaluate_reasoning_budget(ReasoningBudgetPreset::Balanced4096, 1_000, 1_000);
        assert_eq!(ok.severity, BadgeSeverity::Ok);
        assert!(ok.always_free_core_transparent);
        assert!(!ok.reasoning_dominates_turn);

        // Under soft cap, but CoT dominates (800 / 900 = 88.9% >= 75%)
        let dom = evaluate_reasoning_budget(ReasoningBudgetPreset::Balanced4096, 800, 100);
        assert_eq!(dom.severity, BadgeSeverity::Warn);
        assert!(dom.reasoning_dominates_turn);

        // Over soft cap, balanced ratio
        let soft = evaluate_reasoning_budget(ReasoningBudgetPreset::Balanced4096, 2_500, 2_500);
        assert_eq!(soft.severity, BadgeSeverity::Warn);
        assert!(!soft.reasoning_dominates_turn);

        // Over hard cap (Whitepaper Dory 2.0: 10,000 CoT vs 100 answer)
        let hard = evaluate_reasoning_budget(ReasoningBudgetPreset::Balanced4096, 10_000, 100);
        assert_eq!(hard.severity, BadgeSeverity::Critical);
        assert!(hard.reasoning_dominates_turn);

        // Off preset with zero usage is OK; non-zero usage is Critical
        assert_eq!(evaluate_reasoning_budget(ReasoningBudgetPreset::Off, 0, 200).severity, BadgeSeverity::Ok);
        assert_eq!(evaluate_reasoning_budget(ReasoningBudgetPreset::Off, 1, 200).severity, BadgeSeverity::Critical);

        // Zero total usage yields None share (no NaN)
        let empty = evaluate_reasoning_budget(ReasoningBudgetPreset::Low1024, 0, 0);
        assert_eq!(empty.reasoning_share_pct, None);
        assert_eq!(empty.severity, BadgeSeverity::Ok);

        // Invalid custom caps (soft > hard)
        let bad = evaluate_reasoning_budget(
            ReasoningBudgetPreset::Custom { soft_cap_tokens: 5_000, hard_cap_tokens: 1_000 },
            100,
            100,
        );
        assert!(bad.invalid_input);
        assert_eq!(bad.severity, BadgeSeverity::Critical);
    }

    #[test]
    fn sidebar_summary_is_deterministic_valid_json() {
        let input = EconomicsSidebarInput {
            active_eager_mcp_tokens: 1_200,
            deferred_mcp_budget_tokens: 2_000,
            isp_cap_tier: IspCapTier::ResidentialCable1200Gb,
            isp_flow_gb_per_day: 4.0,
            billing_cycle_days: 30,
            rs_data_shards: 8,
            rs_parity_shards: 4,
            rs_num_stripes: 1_000,
            node_afr: DAYS_PER_YEAR / 180.0,
            repair_mttr_hours: 24.0,
            fair_corridor: healthy_corridor(),
            reasoning_preset: ReasoningBudgetPreset::Balanced4096,
            reasoning_tokens_used: 500,
            answer_tokens_used: 500,
        };

        let s1 = build_economics_sidebar_summary(&input);
        let s2 = build_economics_sidebar_summary(&input);
        assert_eq!(s1, s2);
        assert_eq!(s1.schema_version, 1);
        assert!(s1.always_free_core);
        assert_eq!(s1.overall_severity, BadgeSeverity::Ok);
        assert_eq!(s1.badges.len(), 5);

        let ids: Vec<&str> = s1.badges.iter().map(|b| b.id).collect();
        assert_eq!(ids, vec!["mcp_schema", "isp_cap", "mttdl", "fair_corridor", "reasoning_budget"]);

        let j1 = serde_json::to_string(&s1).unwrap();
        let j2 = serde_json::to_string(&s2).unwrap();
        assert_eq!(j1, j2);
        assert!(!j1.contains("NaN") && !j1.contains("Infinity"));

        // Overall severity escalates to worst child badge
        let mut degraded = input;
        degraded.isp_flow_gb_per_day = 33.0; // 82.5% -> Warn
        assert_eq!(build_economics_sidebar_summary(&degraded).overall_severity, BadgeSeverity::Warn);
        degraded.active_eager_mcp_tokens = 81_000; // Critical
        assert_eq!(build_economics_sidebar_summary(&degraded).overall_severity, BadgeSeverity::Critical);
    }

    #[test]
    fn mg1_queue_wait_matches_whitepaper_v7_and_fails_closed() {
        // M/D/1 (cs2 = 0.0): 8.0 s at rho = 0.80, E[S] = 4.0 s
        let det = evaluate_mg1_queue_wait(0.80, 4.0, 0.0);
        assert!(!det.invalid_input && !det.unstable_queue);
        assert!((det.mean_wait_sec.unwrap() - 8.0).abs() < 1e-9);
        assert!((det.wait_multiplier.unwrap() - 2.0).abs() < 1e-9);
        assert!((det.mm1_baseline_wait_sec.unwrap() - 16.0).abs() < 1e-9);
        assert!((det.heavy_tail_ratio_vs_mm1.unwrap() - 0.5).abs() < 1e-9);
        assert_eq!(det.severity, BadgeSeverity::Warn); // rho hit 0.80 ceiling

        // M/M/1 (cs2 = 1.0): 16.0 s at rho = 0.80, E[S] = 4.0 s
        let exp = evaluate_mg1_queue_wait(0.80, 4.0, 1.0);
        assert!((exp.mean_wait_sec.unwrap() - 16.0).abs() < 1e-9);
        assert!((exp.wait_multiplier.unwrap() - 4.0).abs() < 1e-9);
        assert!((exp.heavy_tail_ratio_vs_mm1.unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(exp.severity, BadgeSeverity::Warn);

        // Heavy-tailed M/G/1 (cs2 = 5.06): 48.48 s at rho = 0.80, E[S] = 4.0 s
        let heavy = evaluate_mg1_queue_wait(0.80, 4.0, MG1_HEAVY_TAIL_CS2_DEFAULT);
        assert!((heavy.mean_wait_sec.unwrap() - 48.48).abs() < 1e-9);
        assert!((heavy.wait_multiplier.unwrap() - 12.12).abs() < 1e-9);
        assert!((heavy.heavy_tail_ratio_vs_mm1.unwrap() - 3.03).abs() < 1e-9);
        assert_eq!(heavy.severity, BadgeSeverity::Critical);

        // Healthy headroom below rho = 0.80
        let ok = evaluate_mg1_queue_wait(0.50, 4.0, 1.0);
        assert_eq!(ok.severity, BadgeSeverity::Ok);
        assert!((ok.mean_wait_sec.unwrap() - 4.0).abs() < 1e-9);

        // Zero arrival rate -> zero wait, Ok
        let idle = evaluate_mg1_queue_wait(0.0, 4.0, 5.06);
        assert_eq!(idle.severity, BadgeSeverity::Ok);
        assert_eq!(idle.mean_wait_sec, Some(0.0));

        // Unstable queue boundary: rho >= 1.0 fails closed
        for unstable_rho in [1.0, 1.05, 10.0] {
            let u = evaluate_mg1_queue_wait(unstable_rho, 4.0, 1.0);
            assert!(u.unstable_queue);
            assert!(!u.invalid_input);
            assert_eq!(u.severity, BadgeSeverity::Critical);
            assert!(u.mean_wait_sec.is_none());
            let j = serde_json::to_string(&u).unwrap();
            assert!(!j.contains("NaN") && !j.contains("Infinity"));
        }

        // Invalid inputs fail closed
        for (rho, svc, cs2) in [
            (-0.1, 4.0, 1.0),
            (f64::NAN, 4.0, 1.0),
            (f64::INFINITY, 4.0, 1.0),
            (0.5, 0.0, 1.0),
            (0.5, -2.0, 1.0),
            (0.5, f64::NAN, 1.0),
            (0.5, 4.0, -0.01),
            (0.5, 4.0, f64::INFINITY),
        ] {
            let bad = evaluate_mg1_queue_wait(rho, svc, cs2);
            assert!(bad.invalid_input);
            assert_eq!(bad.severity, BadgeSeverity::Critical);
            assert!(bad.mean_wait_sec.is_none());
        }
    }

    #[test]
    fn loop_scaled_c1m_matches_dory2_k_scaling_and_bounds() {
        let k1 = evaluate_loop_scaled_c1m(0.25, 1);
        assert!(!k1.invalid_input);
        assert!((k1.effective_active_params_b.unwrap() - 3.7).abs() < 1e-9);
        assert!((k1.loop_scale_factor.unwrap() - 1.0).abs() < 1e-9);
        assert!((k1.scaled_c1m_usd.unwrap() - 0.25).abs() < 1e-9);
        assert!(!k1.pool_isolation_required);
        assert_eq!(k1.severity, BadgeSeverity::Ok);

        let k4 = evaluate_loop_scaled_c1m(0.25, 4);
        assert!(!k4.invalid_input);
        assert!((k4.effective_active_params_b.unwrap() - 8.2).abs() < 1e-9);
        assert!((k4.loop_scale_factor.unwrap() - (8.2 / 3.7)).abs() < 1e-9);
        assert!((k4.scaled_c1m_usd.unwrap() - 0.25 * (8.2 / 3.7)).abs() < 1e-9);
        assert!(k4.pool_isolation_required);
        assert_eq!(k4.severity, BadgeSeverity::Warn);
        assert!(k4.scaled_c1m_usd.unwrap() > k1.scaled_c1m_usd.unwrap() * 2.2);

        let k5 = evaluate_loop_scaled_c1m(0.25, 5);
        assert_eq!(k5.severity, BadgeSeverity::Critical);
        assert!(k5.pool_isolation_required);

        // Deterministic JSON serialization without NaN/Infinity
        let j1 = serde_json::to_string(&k4).unwrap();
        let j2 = serde_json::to_string(&k4).unwrap();
        assert_eq!(j1, j2);
        assert!(!j1.contains("NaN") && !j1.contains("Infinity"));

        // Invalid inputs fail closed
        for (cost, k) in [(-0.01, 1), (f64::NAN, 2), (f64::INFINITY, 2), (0.25, 0), (0.25, 65)] {
            let bad = evaluate_loop_scaled_c1m(cost, k);
            assert!(bad.invalid_input);
            assert_eq!(bad.severity, BadgeSeverity::Critical);
            assert!(bad.scaled_c1m_usd.is_none());
        }
    }

    #[test]
    fn video33_moe_spill_and_bench_hygiene_badges() {
        let win_spill = evaluate_moe_spill_hint(true, true, 25.0, 4.0, Some(5300.0));
        assert!(win_spill.spills_off_vram);
        assert!(win_spill.recommend_page_cache_bypass);
        assert!(win_spill.recommend_ollama_use_mmap);
        assert_eq!(win_spill.severity, BadgeSeverity::Warn);

        let low_ram = evaluate_moe_spill_hint(true, true, 25.0, 4.0, Some(512.0));
        assert_eq!(low_ram.severity, BadgeSeverity::Critical);

        let fits = evaluate_moe_spill_hint(false, false, 3.0, 8.0, Some(10_000.0));
        assert!(!fits.spills_off_vram);
        assert!(!fits.recommend_ollama_use_mmap);
        assert_eq!(fits.severity, BadgeSeverity::Ok);

        assert!(evaluate_moe_spill_hint(true, true, 0.0, 4.0, None).invalid_input);
        assert!(evaluate_moe_spill_hint(true, true, 5.0, 4.0, Some(f64::NAN)).invalid_input);

        let fair = evaluate_diverse_bench_hygiene(true, true, true, true);
        assert_eq!(fair.severity, BadgeSeverity::Ok);
        let biased = evaluate_diverse_bench_hygiene(true, false, true, true);
        assert_eq!(biased.severity, BadgeSeverity::Critical);
        let partial = evaluate_diverse_bench_hygiene(true, true, false, false);
        assert_eq!(partial.severity, BadgeSeverity::Warn);
    }
}
