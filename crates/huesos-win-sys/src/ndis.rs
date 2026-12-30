//! Phase 5: thin `ndis.sys` miniport shim core.
//!
//! Clean-room implementation of the NDIS 6.x miniport contract subset
//! documented in Microsoft Learn (OID references, miniport registration/
//! halt lifecycle, packet filter semantics), modelled the same way as the
//! Phase 3 hal shim: this module owns *policy state* (adapter config, OID
//! answers, packet-filter acceptance, statistics, frame rings), while the
//! actual packet movement to the native `huesos-net` stack goes through
//! the [`NetStackBridge`] trait that the host (`driver-host-win64`, later)
//! implements. A synthetic loopback miniport in the tests exercises the
//! full path without hardware.
//!
//! `NET_BUFFER_LIST` chains are modelled as whole Ethernet frames
//! (`&[u8]`, header included) at this layer: MDL gathering/scattering is a
//! host-side concern when the real `driver-host-win64` lands, exactly like
//! DMA mapping stayed with `huesos-iommu` in Phase 3.
//!
//! ShadowProxy (Phase 4 journal): accepted OID sets that change adapter
//! configuration (MAC, multicast list, packet filter, frame size, link
//! state) are journaled by the runtime wrappers; [`NdisState::apply_config_op`]
//! replays them onto a fresh adapter after a crash.

use alloc::vec::Vec;

use huesos_pe::sys_abi::{
    STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};

use crate::hal::{ShadowOp, MAX_MULTICAST_LIST};

// ---------------------------------------------------------------------------
// NDIS OID codes (Microsoft Learn, NDIS OID reference)
// ---------------------------------------------------------------------------

pub const OID_GEN_SUPPORTED_LIST: u32 = 0x0001_0101;
pub const OID_GEN_HARDWARE_INFORMATION: u32 = 0x0001_0102;
pub const OID_GEN_MAXIMUM_FRAME_SIZE: u32 = 0x0001_0104;
pub const OID_GEN_MAXIMUM_PACKET_SIZE: u32 = 0x0001_0105;
pub const OID_GEN_MEDIA_SUPPORTED: u32 = 0x0001_0106;
pub const OID_GEN_LINK_SPEED: u32 = 0x0001_0107;
pub const OID_GEN_TRANSMIT_BUFFER_SPACE: u32 = 0x0001_0108;
pub const OID_GEN_MAXIMUM_PACKET_COUNT: u32 = 0x0001_0109;
pub const OID_GEN_MAXIMUM_TOTAL_SIZE: u32 = 0x0001_010A;
pub const OID_GEN_MAC_RETRY_COUNT: u32 = 0x0001_010B;
pub const OID_GEN_MAXIMUM_LOOKAHEAD: u32 = 0x0001_010C;
pub const OID_GEN_CURRENT_LOOKAHEAD: u32 = 0x0001_010D;
pub const OID_GEN_DRIVER_REVISION: u32 = 0x0001_010E;
pub const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010F;
pub const OID_GEN_MAXIMUM_MULTICAST_LIST_SIZE: u32 = 0x0001_0110;
pub const OID_GEN_VENDOR_ID: u32 = 0x0001_0111;
pub const OID_GEN_VENDOR_DESCRIPTION: u32 = 0x0001_0112;
pub const OID_GEN_MEDIA_CONNECT_STATUS: u32 = 0x0001_0114;
pub const OID_GEN_LINK_STATE: u32 = 0x0001_0116;
pub const OID_GEN_PHYSICAL_MEDIUM: u32 = 0x0001_0214;
pub const OID_GEN_XMIT_OK: u32 = 0x0001_0201;
pub const OID_GEN_RCV_OK: u32 = 0x0001_0202;
pub const OID_GEN_XMIT_ERROR: u32 = 0x0001_0203;
pub const OID_GEN_RCV_ERROR: u32 = 0x0001_0204;
pub const OID_GEN_RCV_NO_BUFFER: u32 = 0x0001_0205;

pub const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;
pub const OID_802_3_CURRENT_ADDRESS: u32 = 0x0101_0102;
pub const OID_802_3_MULTICAST_LIST: u32 = 0x0101_0103;
pub const OID_802_3_MAXIMUM_LIST_SIZE: u32 = 0x0101_0104;
pub const OID_802_3_MAC_OPTIONS: u32 = 0x0101_0105;
pub const OID_802_3_RCV_ERROR_ALIGNMENT: u32 = 0x0101_0106;
pub const OID_802_3_XMIT_ONE_COLLISION: u32 = 0x0101_0107;
pub const OID_802_3_XMIT_MORE_COLLISIONS: u32 = 0x0101_0108;
pub const OID_802_3_XMIT_MAX_COLLISIONS: u32 = 0x0101_0109;
pub const OID_802_3_RCV_ERROR_RUNT: u32 = 0x0101_010A;
pub const OID_802_3_RCV_ERROR_CRC: u32 = 0x0101_010B;

/// Every OID this shim answers. Returned verbatim by `OID_GEN_SUPPORTED_LIST`
/// so upper layers discover the exact surface (self-describing contract).
/// `OID_802_11_*` base (standard NDIS wireless OIDs, fixture track).
/// The jail answers a small self-describing subset: desired SSID,
/// BSSID, infrastructure/authentication/privacy mode, network type
/// in use, supported rates, configuration, and empty scan lists —
/// enough for a clean-room KMDF-shaped Wi-Fi miniport fixture to
/// bring its adapter "up" without radio hardware.
pub const OID_802_11_BSSID: u32 = 0x0601_0101;
pub const OID_802_11_SSID: u32 = 0x0601_0102;
pub const OID_802_11_INFRASTRUCTURE_MODE: u32 = 0x0601_0106;
pub const OID_802_11_AUTHENTICATION_MODE: u32 = 0x0601_010B;
pub const OID_802_11_PRIVACY_FILTER: u32 = 0x0601_010E;
pub const OID_802_11_BSSID_LIST_SCAN: u32 = 0x0601_0112;
pub const OID_802_11_NETWORK_TYPE_IN_USE: u32 = 0x0601_0114;
pub const OID_802_11_CONFIGURATION: u32 = 0x0601_0105;
pub const OID_802_11_SUPPORTED_RATES: u32 = 0x0601_0109;
pub const OID_802_11_SSID_LIST: u32 = 0x0601_010A;
/// `NDIS_802_11_NETWORK_TYPE_OFDM` (802.11g) — what the jail reports.
pub const WIFI_NETWORK_TYPE_OFDM: u32 = 6;

pub const SUPPORTED_OIDS: &[u32] = &[
    OID_GEN_SUPPORTED_LIST,
    OID_GEN_HARDWARE_INFORMATION,
    OID_GEN_MAXIMUM_FRAME_SIZE,
    OID_GEN_MAXIMUM_PACKET_SIZE,
    OID_GEN_MEDIA_SUPPORTED,
    OID_GEN_LINK_SPEED,
    OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_MAXIMUM_PACKET_COUNT,
    OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_MAC_RETRY_COUNT,
    OID_GEN_MAXIMUM_LOOKAHEAD,
    OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_DRIVER_REVISION,
    OID_GEN_CURRENT_PACKET_FILTER,
    OID_GEN_MAXIMUM_MULTICAST_LIST_SIZE,
    OID_GEN_VENDOR_ID,
    OID_GEN_VENDOR_DESCRIPTION,
    OID_GEN_MEDIA_CONNECT_STATUS,
    OID_GEN_LINK_STATE,
    OID_GEN_PHYSICAL_MEDIUM,
    OID_GEN_XMIT_OK,
    OID_GEN_RCV_OK,
    OID_GEN_XMIT_ERROR,
    OID_GEN_RCV_ERROR,
    OID_GEN_RCV_NO_BUFFER,
    OID_802_3_PERMANENT_ADDRESS,
    OID_802_3_CURRENT_ADDRESS,
    OID_802_3_MULTICAST_LIST,
    OID_802_3_MAXIMUM_LIST_SIZE,
    OID_802_3_MAC_OPTIONS,
    OID_802_3_RCV_ERROR_ALIGNMENT,
    OID_802_3_XMIT_ONE_COLLISION,
    OID_802_3_XMIT_MORE_COLLISIONS,
    OID_802_3_XMIT_MAX_COLLISIONS,
    OID_802_3_RCV_ERROR_RUNT,
    OID_802_3_RCV_ERROR_CRC,
    OID_802_11_BSSID,
    OID_802_11_SSID,
    OID_802_11_INFRASTRUCTURE_MODE,
    OID_802_11_AUTHENTICATION_MODE,
    OID_802_11_PRIVACY_FILTER,
    OID_802_11_BSSID_LIST_SCAN,
    OID_802_11_NETWORK_TYPE_IN_USE,
    OID_802_11_CONFIGURATION,
    OID_802_11_SUPPORTED_RATES,
    OID_802_11_SSID_LIST,
];

/// Packet filter bits (`NDIS_PACKET_TYPE_*`, Microsoft Learn).
pub const PACKET_FILTER_PROMISCUOUS: u32 = 0x0000_0001;
pub const PACKET_FILTER_BROADCAST: u32 = 0x0000_0002;
pub const PACKET_FILTER_MULTICAST: u32 = 0x0000_0004;
pub const PACKET_FILTER_DIRECTED: u32 = 0x0000_0008;
pub const PACKET_FILTER_ALL_LOCAL: u32 = 0x0000_0020;
pub const PACKET_FILTER_GROUP: u32 = 0x0000_2000;
pub const PACKET_FILTER_FUNCTIONAL: u32 = 0x0000_4000;
pub const PACKET_FILTER_ALL_FUNCTIONAL: u32 = 0x0000_8000;

/// `NdisMedium802_3` (first `NDIS_MEDIUM` value).
pub const MEDIA_802_3: u32 = 0;
/// `NdisPhysicalMediumEthernet` (`NDIS_PHYSICAL_MEDIUM` enumeration).
pub const PHYSICAL_MEDIUM_ETHERNET: u32 = 22;
/// `NdisMediaStateConnected` / `NdisMediaStateDisconnected`.
pub const MEDIA_CONNECTED: u32 = 0;
pub const MEDIA_DISCONNECTED: u32 = 1;

const ETHERNET_HEADER_LEN: usize = 14;
const MIN_FRAME_SIZE: u32 = 64;

// ---------------------------------------------------------------------------
// Frame ring (sDDF-style SPSC ownership model, in-shim copy)
// ---------------------------------------------------------------------------

/// Frames held per direction ring.
pub const FRAME_RING_CAPACITY: usize = 64;
/// Largest frame the shim will queue (covers jumbo frames).
pub const MAX_FRAME_BYTES: usize = 16_384;

/// Bounded single-producer/single-consumer frame ring.
///
/// Ownership mirrors the sDDF state machine from the roadmap: the producer
/// owns a slot until `push` transfers it to the ring; the consumer owns
/// the frame from `pop_into` until it is done with the copy. Slots are
/// recycled in FIFO order; pushes onto a full ring are counted, never
/// silently dropped.
#[derive(Debug, Clone)]
pub struct FrameRing {
    slots: [Option<Vec<u8>>; FRAME_RING_CAPACITY],
    head: u64,
    tail: u64,
    overflow_drops: u64,
}

impl FrameRing {
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| None),
            head: 0,
            tail: 0,
            overflow_drops: 0,
        }
    }

    pub fn len(&self) -> usize {
        (self.tail - self.head) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.tail == self.head
    }

    pub const fn capacity(&self) -> usize {
        FRAME_RING_CAPACITY
    }

    /// Pushes refused because the ring was full.
    pub fn overflow_drops(&self) -> u64 {
        self.overflow_drops
    }

    fn slot_index(seq: u64) -> usize {
        (seq % FRAME_RING_CAPACITY as u64) as usize
    }

    /// Queue `frame` (copied). Oversize frames and full rings are errors.
    pub fn push(&mut self, frame: &[u8]) -> Result<(), i32> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.len() >= FRAME_RING_CAPACITY {
            self.overflow_drops = self.overflow_drops.saturating_add(1);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let idx = Self::slot_index(self.tail);
        self.slots[idx] = Some(frame.to_vec());
        self.tail = self.tail.saturating_add(1);
        Ok(())
    }

    /// Dequeue the oldest frame into `out`; returns its length.
    pub fn pop_into(&mut self, out: &mut Vec<u8>) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let idx = Self::slot_index(self.head);
        let frame = self.slots[idx].take()?;
        self.head = self.head.saturating_add(1);
        let len = frame.len();
        out.clear();
        out.extend_from_slice(&frame);
        Some(len)
    }
}

impl Default for FrameRing {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Host bridge trait (implemented by driver-host-win64 later)
// ---------------------------------------------------------------------------

/// Movement surface between the shim's rings and the native network stack.
/// The host bridges these calls to `huesos-net` (`ingest_frame` /
/// pending-tx queue); tests use a loopback fake.
pub trait NetStackBridge {
    /// Consume one frame drained from the shim TX ring.
    fn drain_tx(&mut self, frame: &[u8]);
    /// Produce the next inbound frame for the shim RX ring; `false` when
    /// the stack has nothing pending.
    fn next_rx(&mut self, out: &mut Vec<u8>) -> bool;
}

// ---------------------------------------------------------------------------
// Adapter configuration / state
// ---------------------------------------------------------------------------

/// Static adapter identity reported through OID queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdisAdapterConfig {
    pub permanent_mac: [u8; 6],
    pub max_frame_size: u32,
    /// Link speed in units of 100 bits/second (`OID_GEN_LINK_SPEED`).
    pub link_speed_100bps: u32,
    pub media_type: u32,
    pub max_packet_count: u32,
    pub max_lookahead: u32,
    pub vendor_id: u32,
}

impl NdisAdapterConfig {
    /// 1 Gbps Ethernet defaults (e1000e-class synthetic adapter).
    pub const fn ethernet_default() -> Self {
        Self {
            permanent_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            max_frame_size: 1518,
            link_speed_100bps: 10_000_000,
            media_type: MEDIA_802_3,
            max_packet_count: 256,
            max_lookahead: 1518,
            vendor_id: 0,
        }
    }
}

impl Default for NdisAdapterConfig {
    fn default() -> Self {
        Self::ethernet_default()
    }
}

/// Legacy per-OID packet counters (`OID_GEN_XMIT_OK` etc.).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NdisStats {
    pub xmit_ok: u32,
    pub rcv_ok: u32,
    pub xmit_error: u32,
    pub rcv_error: u32,
    pub rcv_no_buffer: u32,
}

/// One miniport adapter's shim-side state.
#[derive(Debug, Clone)]
pub struct NdisState {
    config: NdisAdapterConfig,
    current_mac: [u8; 6],
    packet_filter: u32,
    current_lookahead: u32,
    multicast: [[u8; 6]; MAX_MULTICAST_LIST],
    multicast_count: usize,
    link_up: bool,
    halted: bool,
    wifi_ssid_len: u8,
    wifi_ssid: [u8; 32],
    wifi_bssid: [u8; 6],
    wifi_auth_mode: u32,
    wifi_privacy: u32,
    wifi_infra_mode: u32,
    stats: NdisStats,
    denied_ops: u64,
    tx_ring: FrameRing,
    rx_ring: FrameRing,
}

fn write_u32_le(out: &mut [u8], value: u32) -> Result<usize, i32> {
    if out.len() < 4 {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    out[0..4].copy_from_slice(&value.to_le_bytes());
    Ok(4)
}

fn read_u32_le(data: &[u8]) -> Result<u32, i32> {
    if data.len() < 4 {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

impl NdisState {
    pub fn new(config: NdisAdapterConfig) -> Self {
        Self {
            config,
            current_mac: config.permanent_mac,
            packet_filter: PACKET_FILTER_DIRECTED
                | PACKET_FILTER_BROADCAST
                | PACKET_FILTER_MULTICAST,
            current_lookahead: config.max_lookahead,
            multicast: [[0; 6]; MAX_MULTICAST_LIST],
            multicast_count: 0,
            link_up: true,
            halted: false,
            wifi_ssid_len: 0,
            wifi_ssid: [0; 32],
            wifi_bssid: config.permanent_mac,
            wifi_auth_mode: 0,
            wifi_privacy: 0,
            wifi_infra_mode: 1,
            stats: NdisStats::default(),
            denied_ops: 0,
            tx_ring: FrameRing::new(),
            rx_ring: FrameRing::new(),
        }
    }

    pub fn config(&self) -> &NdisAdapterConfig {
        &self.config
    }

    pub fn current_mac(&self) -> [u8; 6] {
        self.current_mac
    }

    pub fn permanent_mac(&self) -> [u8; 6] {
        self.config.permanent_mac
    }

    pub fn packet_filter(&self) -> u32 {
        self.packet_filter
    }

    pub fn multicast_list(&self) -> &[[u8; 6]] {
        &self.multicast[..self.multicast_count]
    }

    pub fn link_up(&self) -> bool {
        self.link_up
    }

    pub fn is_halted(&self) -> bool {
        self.halted
    }

    pub fn stats(&self) -> NdisStats {
        self.stats
    }

    pub fn denied_ops(&self) -> u64 {
        self.denied_ops
    }

    pub fn tx_len(&self) -> usize {
        self.tx_ring.len()
    }

    pub fn rx_len(&self) -> usize {
        self.rx_ring.len()
    }

    fn deny(&mut self) -> i32 {
        self.denied_ops = self.denied_ops.saturating_add(1);
        STATUS_NOT_SUPPORTED
    }

    fn live(&mut self) -> Result<(), i32> {
        if self.halted {
            Err(self.deny())
        } else {
            Ok(())
        }
    }

    /// Miniport halt: adapter stops answering OIDs and moving packets.
    /// Teardown-only (never journaled); recovery uses a fresh instance.
    pub fn halt(&mut self) {
        self.halted = true;
        self.link_up = false;
    }

    /// Link-state change driven by the host (media sense). Journaling is
    /// the runtime wrapper's job (`ndis_set_link`).
    pub fn set_link(&mut self, up: bool) {
        self.link_up = up;
    }

    /// Current multicast list as a journal op (for ShadowProxy replay).
    pub fn multicast_op(&self) -> ShadowOp {
        ShadowOp::NetSetMulticast {
            count: self.multicast_count as u8,
            entries: self.multicast,
        }
    }

    /// Current desired-SSID state for journaling (OID_802_11 set path).
    pub fn wifi_ssid(&self) -> (u8, [u8; 32]) {
        (self.wifi_ssid_len, self.wifi_ssid)
    }

    /// Apply one journaled class op during crash recovery. Returns `false`
    /// for non-net ops (the caller routes those elsewhere).
    pub fn apply_config_op(&mut self, op: &ShadowOp) -> bool {
        match *op {
            ShadowOp::NetSetMac { mac } => {
                self.current_mac = mac;
                true
            }
            ShadowOp::NetSetMtu { max_frame_size } => {
                self.config.max_frame_size = max_frame_size;
                true
            }
            ShadowOp::NetSetMulticast { count, entries } => {
                let n = (count as usize).min(MAX_MULTICAST_LIST);
                self.multicast = entries;
                self.multicast_count = n;
                true
            }
            ShadowOp::NetSetLink { up } => {
                self.link_up = up;
                true
            }
            ShadowOp::NetSetPacketFilter { filter } => {
                self.packet_filter = filter;
                true
            }
            ShadowOp::WifiSetSsid { ssid_len, ssid } => {
                self.wifi_ssid_len = ssid_len.min(32);
                self.wifi_ssid = ssid;
                true
            }
            ShadowOp::WdfBound { .. } => true,
            _ => false,
        }
    }

    /// Answer an OID query into `out`, returning bytes written.
    /// Short buffers yield `STATUS_BUFFER_TOO_SMALL` (retry-sized NDIS
    /// flow, not counted as a denial); unknown OIDs and post-halt queries
    /// are counted denials.
    pub fn oid_query(&mut self, oid: u32, out: &mut [u8]) -> Result<usize, i32> {
        self.live()?;
        let cfg = self.config;
        match oid {
            OID_GEN_SUPPORTED_LIST => {
                let needed = SUPPORTED_OIDS.len() * 4;
                if out.len() < needed {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                for (i, supported) in SUPPORTED_OIDS.iter().enumerate() {
                    out[i * 4..i * 4 + 4].copy_from_slice(&supported.to_le_bytes());
                }
                Ok(needed)
            }
            OID_GEN_HARDWARE_INFORMATION => {
                if out.len() < 16 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[0..16].fill(0);
                Ok(16)
            }
            OID_GEN_MAXIMUM_FRAME_SIZE => write_u32_le(out, cfg.max_frame_size),
            OID_GEN_MAXIMUM_PACKET_SIZE => write_u32_le(out, cfg.max_frame_size),
            OID_GEN_MEDIA_SUPPORTED => write_u32_le(out, cfg.media_type),
            OID_GEN_LINK_SPEED => write_u32_le(out, cfg.link_speed_100bps),
            OID_GEN_TRANSMIT_BUFFER_SPACE | OID_GEN_MAXIMUM_TOTAL_SIZE => {
                write_u32_le(out, cfg.max_packet_count.saturating_mul(cfg.max_frame_size))
            }
            OID_GEN_MAXIMUM_PACKET_COUNT => write_u32_le(out, cfg.max_packet_count),
            OID_GEN_MAC_RETRY_COUNT => write_u32_le(out, 0),
            OID_GEN_MAXIMUM_LOOKAHEAD => write_u32_le(out, cfg.max_lookahead),
            OID_GEN_CURRENT_LOOKAHEAD => write_u32_le(out, self.current_lookahead),
            OID_GEN_DRIVER_REVISION => write_u32_le(out, 0x0001_0000),
            OID_GEN_CURRENT_PACKET_FILTER => write_u32_le(out, self.packet_filter),
            OID_GEN_MAXIMUM_MULTICAST_LIST_SIZE => write_u32_le(out, MAX_MULTICAST_LIST as u32),
            OID_GEN_VENDOR_ID => write_u32_le(out, cfg.vendor_id),
            OID_GEN_VENDOR_DESCRIPTION => {
                let text = b"HuesOS NDIS shim";
                if out.len() < text.len() {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[..text.len()].copy_from_slice(text);
                Ok(text.len())
            }
            OID_GEN_MEDIA_CONNECT_STATUS => write_u32_le(
                out,
                if self.link_up {
                    MEDIA_CONNECTED
                } else {
                    MEDIA_DISCONNECTED
                },
            ),
            OID_GEN_PHYSICAL_MEDIUM => write_u32_le(out, PHYSICAL_MEDIUM_ETHERNET),
            OID_GEN_LINK_STATE => {
                if out.len() < 16 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let connect = if self.link_up {
                    MEDIA_CONNECTED
                } else {
                    MEDIA_DISCONNECTED
                };
                out[0..4].copy_from_slice(&connect.to_le_bytes());
                out[4..8].copy_from_slice(&1u32.to_le_bytes()); // full duplex
                out[8..16].copy_from_slice(&u64::from(cfg.link_speed_100bps).to_le_bytes());
                Ok(16)
            }
            OID_GEN_XMIT_OK => write_u32_le(out, self.stats.xmit_ok),
            OID_GEN_RCV_OK => write_u32_le(out, self.stats.rcv_ok),
            OID_GEN_XMIT_ERROR => write_u32_le(out, self.stats.xmit_error),
            OID_GEN_RCV_ERROR => write_u32_le(out, self.stats.rcv_error),
            OID_GEN_RCV_NO_BUFFER => write_u32_le(out, self.stats.rcv_no_buffer),
            OID_802_3_PERMANENT_ADDRESS => {
                if out.len() < 6 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[0..6].copy_from_slice(&cfg.permanent_mac);
                Ok(6)
            }
            OID_802_3_CURRENT_ADDRESS => {
                if out.len() < 6 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[0..6].copy_from_slice(&self.current_mac);
                Ok(6)
            }
            OID_802_3_MULTICAST_LIST => {
                let needed = self.multicast_count * 6;
                if out.len() < needed {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                for (i, entry) in self.multicast_list().iter().enumerate() {
                    out[i * 6..i * 6 + 6].copy_from_slice(entry);
                }
                Ok(needed)
            }
            OID_802_3_MAXIMUM_LIST_SIZE => write_u32_le(out, MAX_MULTICAST_LIST as u32),
            OID_802_3_MAC_OPTIONS => write_u32_le(out, 1), // full-duplex capable
            OID_802_3_RCV_ERROR_ALIGNMENT
            | OID_802_3_XMIT_ONE_COLLISION
            | OID_802_3_XMIT_MORE_COLLISIONS
            | OID_802_3_XMIT_MAX_COLLISIONS
            | OID_802_3_RCV_ERROR_RUNT
            | OID_802_3_RCV_ERROR_CRC => write_u32_le(out, 0),
            OID_802_11_BSSID => {
                if out.len() < 6 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[0..6].copy_from_slice(&self.wifi_bssid);
                Ok(6)
            }
            OID_802_11_SSID => {
                // NDIS_802_11_SSID { Length: u32, Ssid: [u8; 32] }.
                if out.len() < 36 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[0..4].copy_from_slice(&u32::from(self.wifi_ssid_len).to_le_bytes());
                out[4..36].copy_from_slice(&self.wifi_ssid);
                Ok(36)
            }
            OID_802_11_INFRASTRUCTURE_MODE => write_u32_le(out, self.wifi_infra_mode),
            OID_802_11_AUTHENTICATION_MODE => write_u32_le(out, self.wifi_auth_mode),
            OID_802_11_PRIVACY_FILTER => write_u32_le(out, self.wifi_privacy),
            OID_802_11_NETWORK_TYPE_IN_USE => write_u32_le(out, WIFI_NETWORK_TYPE_OFDM),
            OID_802_11_SUPPORTED_RATES => {
                if out.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                out[0..4].copy_from_slice(&[2, 4, 11, 22]);
                Ok(4)
            }
            // No radio behind the jail: scan lists are honestly empty.
            OID_802_11_SSID_LIST | OID_802_11_BSSID_LIST_SCAN => write_u32_le(out, 0),
            OID_802_11_CONFIGURATION => {
                // NDIS_802_11_CONFIGURATION (32B): Length, BeaconPeriod,
                // ATIMWindow, DSConfigFrequency, HopPattern,
                // TransmitPower, BasicRateSet[8].
                if out.len() < 32 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let mut cfg = [0u8; 32];
                cfg[0..4].copy_from_slice(&32u32.to_le_bytes());
                cfg[4..8].copy_from_slice(&100u32.to_le_bytes());
                cfg[12..16].copy_from_slice(&2437u32.to_le_bytes());
                cfg[28..32].copy_from_slice(&[2, 4, 11, 22]);
                out[0..32].copy_from_slice(&cfg);
                Ok(32)
            }
            _ => Err(self.deny()),
        }
    }

    /// Apply an OID set. Wrong-sized buffers yield
    /// `STATUS_BUFFER_TOO_SMALL`; semantically rejected values (oversized
    /// multicast list, lookahead above maximum, absurd frame size) yield
    /// `STATUS_INVALID_PARAMETER`; anything else is a counted denial.
    /// Journaling of accepted config changes is the caller's job.
    pub fn oid_set(&mut self, oid: u32, data: &[u8]) -> Result<(), i32> {
        self.live()?;
        match oid {
            OID_GEN_CURRENT_PACKET_FILTER => {
                self.packet_filter = read_u32_le(data)?;
                Ok(())
            }
            OID_GEN_CURRENT_LOOKAHEAD => {
                let value = read_u32_le(data)?;
                if value > self.config.max_lookahead {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.current_lookahead = value;
                Ok(())
            }
            OID_GEN_MAXIMUM_FRAME_SIZE => {
                let value = read_u32_le(data)?;
                if !(MIN_FRAME_SIZE..=(MAX_FRAME_BYTES as u32)).contains(&value) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.config.max_frame_size = value;
                Ok(())
            }
            OID_802_3_CURRENT_ADDRESS => {
                if data.len() < 6 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                self.current_mac.copy_from_slice(&data[0..6]);
                Ok(())
            }
            OID_802_3_MULTICAST_LIST => {
                if !data.len().is_multiple_of(6) {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let count = data.len() / 6;
                if count > MAX_MULTICAST_LIST {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                for i in 0..count {
                    self.multicast[i].copy_from_slice(&data[i * 6..i * 6 + 6]);
                }
                self.multicast_count = count;
                Ok(())
            }
            OID_802_11_SSID => {
                // NDIS_802_11_SSID { Length, Ssid[32] } (desired SSID).
                if data.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let n = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
                if n > 32 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if data.len() < 4 + n {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                self.wifi_ssid = [0; 32];
                self.wifi_ssid[..n].copy_from_slice(&data[4..4 + n]);
                self.wifi_ssid_len = n as u8;
                Ok(())
            }
            OID_802_11_BSSID => {
                if data.len() < 6 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                self.wifi_bssid.copy_from_slice(&data[0..6]);
                Ok(())
            }
            OID_802_11_INFRASTRUCTURE_MODE => {
                self.wifi_infra_mode = read_u32_le(data)?;
                Ok(())
            }
            OID_802_11_AUTHENTICATION_MODE => {
                self.wifi_auth_mode = read_u32_le(data)?;
                Ok(())
            }
            OID_802_11_PRIVACY_FILTER => {
                self.wifi_privacy = read_u32_le(data)?;
                Ok(())
            }
            // Scan trigger: accepted, results stay empty (no radio).
            OID_802_11_BSSID_LIST_SCAN => Ok(()),
            _ => Err(self.deny()),
        }
    }

    fn frame_accepted(&self, frame: &[u8]) -> bool {
        if frame.len() < ETHERNET_HEADER_LEN {
            return false;
        }
        if self.packet_filter & PACKET_FILTER_PROMISCUOUS != 0 {
            return true;
        }
        let Ok(dst) = <[u8; 6]>::try_from(&frame[0..6]) else {
            return false;
        };
        if dst == [0xFF; 6] {
            return self.packet_filter & PACKET_FILTER_BROADCAST != 0;
        }
        if dst[0] & 1 != 0 {
            // Multicast / functional group address.
            let listed = self.multicast_list().contains(&dst);
            let bits = PACKET_FILTER_MULTICAST
                | PACKET_FILTER_ALL_LOCAL
                | PACKET_FILTER_FUNCTIONAL
                | PACKET_FILTER_ALL_FUNCTIONAL;
            return listed && (self.packet_filter & bits) != 0;
        }
        dst == self.current_mac && (self.packet_filter & PACKET_FILTER_DIRECTED != 0)
    }

    /// Queue one Ethernet frame for transmission (driver → shim TX ring).
    /// Transmission is counted when [`NdisState::pump`] drains it.
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
        self.live()?;
        if frame.len() < ETHERNET_HEADER_LEN {
            self.stats.xmit_error = self.stats.xmit_error.saturating_add(1);
            return Err(STATUS_INVALID_PARAMETER);
        }
        match self.tx_ring.push(frame) {
            Ok(()) => Ok(()),
            Err(code) => {
                self.stats.xmit_error = self.stats.xmit_error.saturating_add(1);
                Err(code)
            }
        }
    }

    /// Indicate one received frame (host → shim RX path). Returns whether
    /// the frame was accepted by the packet filter and queued; filtered or
    /// malformed frames are dropped and counted, never an error.
    pub fn receive_frame(&mut self, frame: &[u8]) -> Result<bool, i32> {
        self.live()?;
        if frame.len() < ETHERNET_HEADER_LEN || frame.len() > MAX_FRAME_BYTES {
            self.stats.rcv_error = self.stats.rcv_error.saturating_add(1);
            return Ok(false);
        }
        if !self.frame_accepted(frame) {
            return Ok(false);
        }
        match self.rx_ring.push(frame) {
            Ok(()) => {
                self.stats.rcv_ok = self.stats.rcv_ok.saturating_add(1);
                Ok(true)
            }
            Err(_) => {
                self.stats.rcv_no_buffer = self.stats.rcv_no_buffer.saturating_add(1);
                Ok(false)
            }
        }
    }

    /// Dequeue one received frame for the miniport (shim RX ring → driver).
    pub fn poll_rx(&mut self, out: &mut Vec<u8>) -> Option<usize> {
        self.rx_ring.pop_into(out)
    }

    /// Move packets between the rings and the host bridge: drain TX into
    /// the stack, then pull pending RX from the stack through the packet
    /// filter. No-ops while halted.
    pub fn pump(&mut self, bridge: &mut impl NetStackBridge) {
        let mut frame: Vec<u8> = Vec::new();
        while !self.halted {
            match self.tx_ring.pop_into(&mut frame) {
                Some(_) => {
                    bridge.drain_tx(&frame);
                    self.stats.xmit_ok = self.stats.xmit_ok.saturating_add(1);
                }
                None => break,
            }
        }
        while !self.halted && bridge.next_rx(&mut frame) {
            let _ = self.receive_frame(&frame);
        }
    }
}

impl Default for NdisState {
    fn default() -> Self {
        Self::new(NdisAdapterConfig::ethernet_default())
    }
}

/// Success marker for OID paths (keeps `STATUS_SUCCESS` referenced for
/// callers mapping shim results onto `NDIS_STATUS`).
pub const NDIS_STATUS_SUCCESS: i32 = STATUS_SUCCESS;
