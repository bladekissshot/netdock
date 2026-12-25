use std::{ptr::NonNull, slice};

use windows_sys::Win32::NetworkManagement::{
    IpHelper::{
        FreeMibTable, GetIfTable2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2,
        MIB_IF_TABLE2,
    },
    Ndis::{IfOperStatusUp, TUNNEL_TYPE_NONE},
};

use super::{Counters, InterfaceCounters};

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) enum InterfaceKey {
    Guid(u32, u16, u16, [u8; 8]),
    Index(u32),
}

pub(crate) struct Table(NonNull<MIB_IF_TABLE2>);

impl Table {
    pub(crate) fn read() -> Option<Self> {
        let mut raw = std::ptr::null_mut();
        // On success Windows owns the layout and transfers an allocation for FreeMibTable.
        if unsafe { GetIfTable2(&mut raw) } != 0 {
            return None;
        }
        NonNull::new(raw).map(Self)
    }

    pub(crate) fn rows(&self) -> &[MIB_IF_ROW2] {
        let table = self.0.as_ptr();
        // The binding has a one-element placeholder for the trailing C array. Use the
        // field's ABI offset and the OS-supplied row count while the allocation is live.
        unsafe {
            let count = (*table).NumEntries as usize;
            if count == 0 {
                return &[];
            }
            let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>();
            slice::from_raw_parts(rows, count)
        }
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        // This pointer came from a successful GetIfTable2 and is released once.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

pub(super) fn read() -> Option<Vec<InterfaceCounters>> {
    let table = Table::read()?;
    let interfaces = table
        .rows()
        .iter()
        .filter(|row| row.OperStatus == IfOperStatusUp)
        .map(|row| {
            // Use the system GUID only for continuity; never return it or the native name.
            let guid = row.InterfaceGuid;
            let key = match (guid.data1, guid.data2, guid.data3, guid.data4) {
                (0, 0, 0, [0, 0, 0, 0, 0, 0, 0, 0]) => InterfaceKey::Index(row.InterfaceIndex),
                (a, b, c, d) => InterfaceKey::Guid(a, b, c, d),
            };
            InterfaceCounters {
                key,
                label: interface_label(row),
                counters: Counters {
                    rx: row.InOctets,
                    tx: row.OutOctets,
                },
            }
        })
        .collect();
    Some(interfaces)
}

fn interface_label(row: &MIB_IF_ROW2) -> &'static str {
    // Classify locally, never send the adapter's native name or description to the UI.
    let description = String::from_utf16_lossy(&row.Description).to_ascii_lowercase();
    if description.contains("tap-windows")
        || description.contains("wintun")
        || description.contains("openconnect")
    {
        return "VPN 网卡";
    }
    const HARDWARE_INTERFACE: u8 = 1; // The first bit in the MIB_IF_ROW2 status bitfield.
    if row.TunnelType != TUNNEL_TYPE_NONE || row.Type == IF_TYPE_TUNNEL {
        return "隧道";
    }
    match row.Type {
        IF_TYPE_ETHERNET_CSMACD
            if row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE == 0 =>
        {
            "虚拟网卡"
        }
        IF_TYPE_ETHERNET_CSMACD => "以太网",
        IF_TYPE_IEEE80211 => "无线网络",
        IF_TYPE_PPP => "点对点接口",
        IF_TYPE_PROP_VIRTUAL => "虚拟网卡",
        IF_TYPE_SOFTWARE_LOOPBACK => "回环接口",
        _ => "网络接口",
    }
}
