use core::mem::size_of;

use crate::firewall::SafetyPolicy;
use crate::reflex::ReflexSpike;
use crate::shm::ShmPod;

pub const SIDE_FLATTEN: i32 = -2;
pub const SIDE_SELL: i32 = -1;
pub const SIDE_HOLD: i32 = 0;
pub const SIDE_BUY: i32 = 1;

/// Untrusted trade order proposal emitted by `PD-AI` or emergency `PD-Reflex`.
/// 24 bytes, zero padding, all bit patterns valid (`ShmPod`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct OrderProposal {
    /// Order notional size in integer cents (or quote micro-units). Ignored for HOLD/FLATTEN.
    pub notional_cents: i64,
    /// `+1` = Buy/Long, `-1` = Sell/Short, `0` = Hold, `-2` = Emergency Flatten.
    pub side: i32,
    /// Maximum acceptable slippage in basis points (100 bps = 1.00%).
    pub max_slippage_bps: u32,
    pub seq: u32,
    pub _pad: u32,
}

const _: () = assert!(size_of::<OrderProposal>() == 24);
unsafe impl ShmPod for OrderProposal {}

impl OrderProposal {
    pub const fn hold(seq: u32) -> Self {
        Self {
            notional_cents: 0,
            side: SIDE_HOLD,
            max_slippage_bps: 0,
            seq,
            _pad: 0,
        }
    }

    pub const fn flatten(seq: u32) -> Self {
        Self {
            notional_cents: 0,
            side: SIDE_FLATTEN,
            max_slippage_bps: 0,
            seq,
            _pad: 0,
        }
    }

    pub const fn buy(notional_cents: i64, max_slippage_bps: u32, seq: u32) -> Self {
        Self {
            notional_cents,
            side: SIDE_BUY,
            max_slippage_bps,
            seq,
            _pad: 0,
        }
    }

    pub const fn sell(notional_cents: i64, max_slippage_bps: u32, seq: u32) -> Self {
        Self {
            notional_cents,
            side: SIDE_SELL,
            max_slippage_bps,
            seq,
            _pad: 0,
        }
    }
}

/// Market telemetry tick produced by `PD-IO` (UDP/WebSocket feed).
/// 24 bytes, zero padding, all bit patterns valid (`ShmPod`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct MarketTick {
    /// Asset price in integer micro-units (e.g. $1.00 = 1_000_000) to support sub-cent tokens.
    pub price_micro: i64,
    /// Current bid-ask spread in basis points.
    pub spread_bps: u32,
    /// Pool/book liquidity score (e.g. depth in kUSD).
    pub liquidity_k: u32,
    pub seq: u32,
    pub _pad: u32,
}

const _: () = assert!(size_of::<MarketTick>() == 24);
unsafe impl ShmPod for MarketTick {}

/// Ground-truth portfolio and risk limits owned exclusively by `PD-Crit`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RiskState {
    pub equity_cents: i64,
    pub peak_equity_cents: i64,
    /// Signed net exposure in cents (`> 0` long, `< 0` short).
    pub position_cents: i64,
    pub max_position_cents: i64,
    pub max_order_cents: i64,
    pub max_drawdown_bps: u32,
    pub max_spread_bps: u32,
    pub max_slippage_bps: u32,
    pub current_spread_bps: u32,
    pub orders_in_window: u32,
    pub max_orders_per_window: u32,
    /// `false` for spot/memecoins (no naked shorting), `true` for perps/futures.
    pub allow_short: bool,
    /// Hard circuit-breaker latch; only risk-reducing orders/flattens are permitted while `true`.
    pub halted: bool,
}

impl RiskState {
    pub fn is_valid(&self) -> bool {
        self.equity_cents > 0
            && self.peak_equity_cents >= self.equity_cents
            && self.max_position_cents > 0
            && self.max_order_cents > 0
            && self.max_orders_per_window > 0
    }

    /// Current drawdown from peak equity in basis points (`0..=10_000`).
    pub fn drawdown_bps(&self) -> u32 {
        if self.peak_equity_cents <= 0 || self.equity_cents >= self.peak_equity_cents {
            return 0;
        }
        let loss = (self.peak_equity_cents - self.equity_cents) as u128;
        let peak = self.peak_equity_cents as u128;
        let bps = (loss.saturating_mul(10_000)) / peak;
        u32::try_from(bps.min(10_000)).unwrap_or(10_000)
    }

    pub fn is_drawdown_breached(&self) -> bool {
        self.drawdown_bps() >= self.max_drawdown_bps
    }

    /// Returns `true` if `proposal` strictly reduces open exposure without flipping sides.
    pub fn is_risk_reducing(&self, proposal: &OrderProposal) -> bool {
        match proposal.side {
            SIDE_HOLD | SIDE_FLATTEN => true,
            SIDE_SELL if self.position_cents > 0 => {
                proposal.notional_cents > 0 && proposal.notional_cents <= self.position_cents
            }
            SIDE_BUY if self.position_cents < 0 => {
                proposal.notional_cents > 0
                    && proposal.notional_cents <= self.position_cents.saturating_neg()
            }
            _ => false,
        }
    }
}

/// Deterministic integer-only pre-trade risk firewall (`SafetyPolicy`) for `PD-Crit`.
/// Works for both spot/memecoins (`allow_short: false`) and perps/futures (`allow_short: true`).
#[derive(Copy, Clone, Debug, Default)]
pub struct TradingRiskPolicy;

impl SafetyPolicy for TradingRiskPolicy {
    type Proposal = OrderProposal;
    type Command = OrderProposal;
    type State = RiskState;

    fn verify(
        &self,
        proposal: &OrderProposal,
        state: &RiskState,
    ) -> Result<OrderProposal, &'static str> {
        if proposal.side == SIDE_HOLD || proposal.side == SIDE_FLATTEN {
            return Ok(*proposal);
        }
        if !state.is_valid() {
            return Err("INVALID_RISK_STATE");
        }
        if proposal.side != SIDE_BUY && proposal.side != SIDE_SELL {
            return Err("INVALID_SIDE");
        }
        if proposal.notional_cents <= 0 {
            return Err("INVALID_NOTIONAL");
        }

        let reducing = state.is_risk_reducing(proposal);

        if state.halted && !reducing {
            return Err("TRADING_HALTED");
        }
        if state.is_drawdown_breached() && !reducing {
            return Err("MAX_DRAWDOWN_BREACHED");
        }
        if state.orders_in_window >= state.max_orders_per_window && !reducing {
            return Err("ORDER_RATE_LIMIT");
        }
        if state.current_spread_bps > state.max_spread_bps && !reducing {
            return Err("SPREAD_TOO_WIDE");
        }
        if proposal.max_slippage_bps > state.max_slippage_bps && !reducing {
            return Err("SLIPPAGE_TOO_HIGH");
        }
        if proposal.notional_cents > state.max_order_cents && !reducing {
            return Err("EXCEEDS_MAX_ORDER");
        }

        let signed_delta = if proposal.side == SIDE_BUY {
            proposal.notional_cents
        } else {
            proposal.notional_cents.saturating_neg()
        };
        let next_pos = state.position_cents.saturating_add(signed_delta);

        if !state.allow_short && next_pos < 0 {
            return Err("SHORT_NOT_ALLOWED");
        }
        if next_pos.saturating_abs() > state.max_position_cents
            && next_pos.saturating_abs() > state.position_cents.saturating_abs()
        {
            return Err("EXCEEDS_MAX_POSITION");
        }

        Ok(*proposal)
    }

    fn fallback(&self, state: &RiskState) -> OrderProposal {
        if (state.halted || state.is_drawdown_breached()) && state.position_cents != 0 {
            OrderProposal::flatten(0)
        } else {
            OrderProposal::hold(0)
        }
    }
}

/// Sparse LIF-style market shock detector for `PD-Reflex`.
/// Suppresses normal price chop inside `deadband_bps` and emits high-severity spikes on
/// flash crashes, liquidity rugs, or spread blowouts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MarketReflexDetector {
    last_price_micro: Option<i64>,
    last_liquidity_k: Option<u32>,
    pub deadband_bps: u32,
    pub crash_bps: u32,
    pub rug_drop_pct: u32,
    pub max_spread_bps: u32,
    pub ticks_in: u64,
    pub spikes_out: u64,
}

impl MarketReflexDetector {
    pub const fn new(
        deadband_bps: u32,
        crash_bps: u32,
        rug_drop_pct: u32,
        max_spread_bps: u32,
    ) -> Self {
        Self {
            last_price_micro: None,
            last_liquidity_k: None,
            deadband_bps,
            crash_bps,
            rug_drop_pct,
            max_spread_bps,
            ticks_in: 0,
            spikes_out: 0,
        }
    }

    pub const fn default_market() -> Self {
        // Ignore <= 25 bps chop; flag >= 300 bps (3%) sudden drop, >= 30% liquidity rug, or > 200 bps spread.
        Self::new(25, 300, 30, 200)
    }

    pub fn ingest(&mut self, tick: MarketTick) -> Option<ReflexSpike> {
        self.ticks_in = self.ticks_in.saturating_add(1);

        let prev_price = match self.last_price_micro {
            Some(p) if p > 0 => p,
            _ => {
                self.last_price_micro = Some(tick.price_micro);
                self.last_liquidity_k = Some(tick.liquidity_k);
                return None;
            }
        };
        let prev_liq = self.last_liquidity_k.unwrap_or(tick.liquidity_k);
        self.last_price_micro = Some(tick.price_micro);
        self.last_liquidity_k = Some(tick.liquidity_k);

        let delta = tick.price_micro.saturating_sub(prev_price);
        let abs_bps = ((delta.unsigned_abs() as u128).saturating_mul(10_000) / (prev_price as u128))
            .min(10_000) as u32;

        let liq_drop_pct = if prev_liq > 0 && tick.liquidity_k < prev_liq {
            (((prev_liq - tick.liquidity_k) as u64 * 100) / (prev_liq as u64)) as u32
        } else {
            0
        };

        let is_crash = delta < 0 && abs_bps >= self.crash_bps;
        let is_rug = liq_drop_pct >= self.rug_drop_pct;
        let is_spread_blowout = tick.spread_bps > self.max_spread_bps;

        if is_crash || is_rug || is_spread_blowout {
            self.spikes_out = self.spikes_out.saturating_add(1);
            let sev = if is_rug {
                950
            } else if is_crash {
                (600 + abs_bps.min(400)).min(1_000)
            } else {
                650
            };
            return Some(ReflexSpike {
                polarity: 1, // hazard
                severity: sev,
                dist_mm: tick.price_micro,
                vel_est_mm_s: -(abs_bps as i32),
                seq: tick.seq,
            });
        }

        // Suppress normal chop inside deadband.
        if abs_bps <= self.deadband_bps {
            return None;
        }

        // Non-hazard notable price move (informational spike for PD-AI).
        self.spikes_out = self.spikes_out.saturating_add(1);
        Some(ReflexSpike {
            polarity: if delta > 0 { -1 } else { 1 },
            severity: abs_bps.clamp(50, 500),
            dist_mm: tick.price_micro,
            vel_est_mm_s: if delta >= 0 {
                abs_bps as i32
            } else {
                -(abs_bps as i32)
            },
            seq: tick.seq,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{RejectReason, Tag};
    use crate::sim::{run_scenario, verify_replay, Fault, RawProposal, TickEvent, TickVerdict};

    fn spot_state() -> RiskState {
        RiskState {
            equity_cents: 100_000,       // $1,000.00
            peak_equity_cents: 100_000,  // $1,000.00
            position_cents: 0,
            max_position_cents: 30_000,  // $300.00 max bag
            max_order_cents: 15_000,     // $150.00 max single order
            max_drawdown_bps: 500,       // 5.00% max drawdown
            max_spread_bps: 150,         // 1.50% max spread
            max_slippage_bps: 100,       // 1.00% max slippage
            current_spread_bps: 30,
            orders_in_window: 0,
            max_orders_per_window: 5,
            allow_short: false,
            halted: false,
        }
    }

    #[test]
    fn enforces_order_position_spread_slippage_rate_and_short_limits() {
        let pol = TradingRiskPolicy;
        let mut st = spot_state();

        // Valid spot buy passes.
        assert_eq!(pol.verify(&OrderProposal::buy(10_000, 50, 1), &st), Ok(OrderProposal::buy(10_000, 50, 1)));

        // Exceeds max single order.
        assert_eq!(pol.verify(&OrderProposal::buy(20_000, 50, 2), &st), Err("EXCEEDS_MAX_ORDER"));

        // Spot mode blocks naked shorting.
        assert_eq!(pol.verify(&OrderProposal::sell(5_000, 50, 3), &st), Err("SHORT_NOT_ALLOWED"));

        // Perp mode permits shorting within max_position_cents.
        st.allow_short = true;
        assert!(pol.verify(&OrderProposal::sell(10_000, 50, 4), &st).is_ok());

        // Exceeds max position.
        st.position_cents = 25_000;
        assert_eq!(pol.verify(&OrderProposal::buy(10_000, 50, 5), &st), Err("EXCEEDS_MAX_POSITION"));

        // Wide spread blocks new risk, but allows risk-reducing sell.
        st.current_spread_bps = 250;
        assert_eq!(pol.verify(&OrderProposal::buy(2_000, 50, 6), &st), Err("SPREAD_TOO_WIDE"));
        assert!(pol.verify(&OrderProposal::sell(10_000, 50, 7), &st).is_ok());

        // High slippage blocks new risk.
        st.current_spread_bps = 30;
        assert_eq!(pol.verify(&OrderProposal::buy(2_000, 200, 8), &st), Err("SLIPPAGE_TOO_HIGH"));

        // Order rate-limit blocks spam.
        st.orders_in_window = 5;
        assert_eq!(pol.verify(&OrderProposal::buy(2_000, 50, 9), &st), Err("ORDER_RATE_LIMIT"));
    }

    #[test]
    fn drawdown_and_halt_block_new_risk_but_allow_flatten_and_fallback_flattens() {
        let pol = TradingRiskPolicy;
        let mut st = spot_state();
        st.position_cents = 20_000;
        st.equity_cents = 94_000; // 6% drawdown (> 5% limit)

        assert_eq!(st.drawdown_bps(), 600);
        assert!(st.is_drawdown_breached());

        // New buy blocked; risk-reducing sell and flatten allowed.
        assert_eq!(pol.verify(&OrderProposal::buy(5_000, 50, 1), &st), Err("MAX_DRAWDOWN_BREACHED"));
        assert!(pol.verify(&OrderProposal::sell(10_000, 50, 2), &st).is_ok());
        assert!(pol.verify(&OrderProposal::flatten(3), &st).is_ok());

        // Fallback flattens open position under drawdown breach, and holds when flat.
        assert_eq!(pol.fallback(&st).side, SIDE_FLATTEN);
        st.position_cents = 0;
        assert_eq!(pol.fallback(&st).side, SIDE_HOLD);
    }

    #[test]
    fn market_reflex_suppresses_chop_and_fires_on_crash_or_rug() {
        let mut det = MarketReflexDetector::default_market();

        // Choppy ticks within +/-10 bps -> zero spikes.
        for seq in 1..=10u32 {
            let p = if seq % 2 == 0 { 1_000_500 } else { 1_000_000 };
            assert!(det
                .ingest(MarketTick {
                    price_micro: p,
                    spread_bps: 20,
                    liquidity_k: 500,
                    seq,
                    _pad: 0,
                })
                .is_none());
        }
        assert_eq!(det.spikes_out, 0);

        // 5% flash crash + 50% liquidity rug -> immediate high-severity hazard spike.
        let sp = det
            .ingest(MarketTick {
                price_micro: 950_000,
                spread_bps: 300,
                liquidity_k: 250,
                seq: 11,
                _pad: 0,
            })
            .expect("expected crash/rug spike");
        assert_eq!(sp.polarity, 1);
        assert!(sp.severity >= 600);
    }

    #[test]
    fn trading_policy_replays_deterministically_with_sim_rs() {
        let st = spot_state();
        let events = [
            TickEvent {
                at_ns: 1_000_000,
                current_epoch: 1,
                proposal: Some(RawProposal {
                    payload: OrderProposal::buy(10_000, 50, 1),
                    tag: Tag::new(900_000, 0),
                    horizon_ns: 500_000,
                    expected_epoch: 1,
                }),
                fault: Fault::None,
            },
            TickEvent {
                at_ns: 2_000_000,
                current_epoch: 1,
                proposal: Some(RawProposal {
                    payload: OrderProposal::buy(10_000, 50, 2),
                    tag: Tag::new(1_000_000, 0),
                    horizon_ns: 500_000,
                    expected_epoch: 1,
                }),
                fault: Fault::StaleLag { lag_ns: 800_000 },
            },
            TickEvent {
                at_ns: 3_000_000,
                current_epoch: 2,
                proposal: Some(RawProposal {
                    payload: OrderProposal::buy(10_000, 50, 3),
                    tag: Tag::new(2_900_000, 0),
                    horizon_ns: 500_000,
                    expected_epoch: 1,
                }),
                fault: Fault::None,
            },
        ];

        let trace = run_scenario::<TradingRiskPolicy, 8>(&TradingRiskPolicy, &st, &events);
        assert_eq!(trace.get(0).expect("t0").verdict, TickVerdict::Accepted);
        assert_eq!(
            trace.get(1).expect("t1").verdict,
            TickVerdict::Fallback(RejectReason::ExpiredHorizon)
        );
        assert_eq!(trace.get(1).expect("t1").command.side, SIDE_HOLD);
        assert_eq!(
            trace.get(2).expect("t2").verdict,
            TickVerdict::Fallback(RejectReason::StaleEpoch)
        );
        assert_eq!(verify_replay(&TradingRiskPolicy, &st, &events, &trace), Ok(()));
    }
}
