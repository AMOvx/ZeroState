//! Hardware Form-Factor & CPU Topology Detector.
//!
//! Uses official Win32 APIs (`GetSystemPowerStatus`, `GetSystemCpuSetInformation`) to:
//! 1. Distinguish Laptops (shared CPU+GPU thermal/TDP envelope) from Desktops.
//! 2. Detect Intel Hybrid P/E cores, AMD Dual-CCD L3 cache groups, or homogeneous SMT CPUs.
//! 3. Select the exact optimal Background Quarantine CPU Set IDs without hurting sibling threads.

use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::SystemInformation::{
    CpuSetInformation, GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION,
};
use zs_common::ipc::{CpuTopologyKind, HardwareFormFactor, HardwareSummary, PowerGovernorMode};

#[derive(Debug, Clone)]
struct CpuSetEntry {
    id: u32,
    core_index: u8,
    last_level_cache_index: u8,
    efficiency_class: u8,
    logical_processor_index: u8,
}

/// Detect the current machine's form factor, power state, CPU topology, and optimal quarantine cores.
pub fn detect_hardware_summary() -> Result<HardwareSummary> {
    let (form_factor, on_ac_power, battery_percent) = detect_power_and_form_factor();
    let entries = enumerate_cpu_sets().context("Failed to enumerate Windows CPU Sets")?;

    let logical_core_count = entries.len();
    let physical_cores: BTreeSet<u8> = entries.iter().map(|e| e.core_index).collect();
    let physical_core_count = physical_cores.len();

    let efficiency_classes: BTreeSet<u8> = entries.iter().map(|e| e.efficiency_class).collect();
    let l3_groups: BTreeSet<u8> = entries.iter().map(|e| e.last_level_cache_index).collect();

    let (topology_kind, p_core_logical_count, e_core_logical_count, quarantine_ids, topo_note) =
        compute_quarantine_pool(&entries, &efficiency_classes, &l3_groups);

    let recommended_power_mode = match form_factor {
        HardwareFormFactor::Laptop => PowerGovernorMode::LaptopGpuPriorityThermalBoost,
        HardwareFormFactor::Desktop => PowerGovernorMode::DesktopUnparked,
        HardwareFormFactor::Unknown => PowerGovernorMode::Auto,
    };

    let form_str = match form_factor {
        HardwareFormFactor::Laptop => {
            if on_ac_power {
                "Laptop (AC Power — Shared CPU/GPU Thermal Envelope detected)"
            } else {
                "Laptop (On Battery — High-Wattage Boost Guard active)"
            }
        }
        HardwareFormFactor::Desktop => "Desktop PC (Dedicated TDP — Unparked Low-Latency mode)",
        HardwareFormFactor::Unknown => "Unknown Form Factor",
    };

    Ok(HardwareSummary {
        form_factor,
        on_ac_power,
        battery_percent,
        topology_kind,
        logical_core_count,
        physical_core_count,
        p_core_logical_count,
        e_core_logical_count,
        l3_cache_group_count: l3_groups.len(),
        quarantine_cpu_set_ids: quarantine_ids,
        recommended_power_mode,
        explanation: format!("{form_str}; {topo_note}"),
    })
}

fn detect_power_and_form_factor() -> (HardwareFormFactor, bool, Option<u8>) {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a valid mutable stack-allocated `SYSTEM_POWER_STATUS`.
    let ok = unsafe { GetSystemPowerStatus(&mut status).is_ok() };
    if !ok {
        return (HardwareFormFactor::Unknown, true, None);
    }

    // BatteryFlag bit 128 (0x80) = No system battery present; 255 = Unknown.
    let has_battery = status.BatteryFlag != 255 && (status.BatteryFlag & 128) == 0;
    let form_factor = if has_battery {
        HardwareFormFactor::Laptop
    } else if status.BatteryFlag != 255 {
        HardwareFormFactor::Desktop
    } else {
        HardwareFormFactor::Unknown
    };

    // ACLineStatus: 0 = Offline (battery), 1 = Online (AC), 255 = Unknown.
    let on_ac_power = status.ACLineStatus != 0;
    let battery_percent = if has_battery && status.BatteryLifePercent <= 100 {
        Some(status.BatteryLifePercent)
    } else {
        None
    };

    (form_factor, on_ac_power, battery_percent)
}

fn enumerate_cpu_sets() -> Result<Vec<CpuSetEntry>> {
    let mut required_len: u32 = 0;

    // SAFETY: Querying required buffer length with null pointer and 0 buffer size is documented Win32 usage.
    let _ = unsafe { GetSystemCpuSetInformation(None, 0, &mut required_len, None, 0) };
    if required_len == 0 {
        anyhow::bail!("GetSystemCpuSetInformation returned 0 bytes");
    }

    let mut buffer = vec![0u8; required_len as usize];
    let mut returned_len: u32 = 0;

    // SAFETY: `buffer` is allocated with `required_len` bytes, aligned cleanly for reading structs via unaligned pointer offset.
    let ok = unsafe {
        GetSystemCpuSetInformation(
            Some(buffer.as_mut_ptr() as *mut SYSTEM_CPU_SET_INFORMATION),
            required_len,
            &mut returned_len,
            None,
            0,
        )
    };

    if !ok.as_bool() {
        let last_err = windows::core::Error::from_win32();
        if last_err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() {
            return Err(anyhow::anyhow!(
                "GetSystemCpuSetInformation failed: {last_err}"
            ));
        }
    }

    let mut result = Vec::new();
    let mut offset = 0usize;
    let total = (returned_len as usize).min(buffer.len());

    while offset + std::mem::size_of::<SYSTEM_CPU_SET_INFORMATION>() <= total {
        // SAFETY: `offset + size_of::<SYSTEM_CPU_SET_INFORMATION>() <= total <= buffer.len()`.
        let info = unsafe {
            std::ptr::read_unaligned(
                buffer.as_ptr().add(offset) as *const SYSTEM_CPU_SET_INFORMATION
            )
        };
        let struct_size = info.Size as usize;
        if struct_size == 0 {
            break;
        }
        if info.Type == CpuSetInformation {
            // SAFETY: Union tag `info.Type == CpuSetInformation` guarantees `Anonymous.CpuSet` is active.
            let cs = unsafe { info.Anonymous.CpuSet };
            result.push(CpuSetEntry {
                id: cs.Id,
                core_index: cs.CoreIndex,
                last_level_cache_index: cs.LastLevelCacheIndex,
                efficiency_class: cs.EfficiencyClass,
                logical_processor_index: cs.LogicalProcessorIndex,
            });
        }
        offset = offset.saturating_add(struct_size);
    }

    result.sort_by_key(|e| e.logical_processor_index);
    Ok(result)
}

fn compute_quarantine_pool(
    entries: &[CpuSetEntry],
    efficiency_classes: &BTreeSet<u8>,
    l3_groups: &BTreeSet<u8>,
) -> (CpuTopologyKind, usize, usize, Vec<u32>, String) {
    if entries.is_empty() {
        return (
            CpuTopologyKind::HomogeneousSmt,
            0,
            0,
            Vec::new(),
            "No CPU sets reported".to_string(),
        );
    }

    // Case 1: Intel Hybrid P/E (multiple distinct EfficiencyClass values; higher = faster P-core).
    if efficiency_classes.len() > 1 {
        let max_eff = *efficiency_classes.iter().max().unwrap_or(&0);
        let p_count = entries
            .iter()
            .filter(|e| e.efficiency_class == max_eff)
            .count();
        let e_entries: Vec<&CpuSetEntry> = entries
            .iter()
            .filter(|e| e.efficiency_class < max_eff)
            .collect();
        let e_count = e_entries.len();
        let quarantine_ids: Vec<u32> = e_entries.iter().map(|e| e.id).collect();
        let note = format!(
            "Intel Hybrid P/E detected ({p_count} P-logical, {e_count} E-logical) -> Quarantining background OS threads exclusively to {} E-cores",
            quarantine_ids.len()
        );
        return (
            CpuTopologyKind::IntelHybridPE,
            p_count,
            e_count,
            quarantine_ids,
            note,
        );
    }

    // Case 2: AMD Dual-CCD / Multi-L3 Topology (e.g. 7900X3D/7950X3D/9950X3D).
    // Pin OS noise to the last physical core(s) on the highest-index L3 CCD, keeping CCD0 (3D V-Cache) clean.
    if l3_groups.len() > 1 {
        let last_l3 = *l3_groups.iter().max().unwrap_or(&0);
        let mut cores_on_last_ccd: BTreeMap<u8, Vec<u32>> = BTreeMap::new();
        for entry in entries
            .iter()
            .filter(|e| e.last_level_cache_index == last_l3)
        {
            cores_on_last_ccd
                .entry(entry.core_index)
                .or_default()
                .push(entry.id);
        }
        // Take the last 2 physical cores of the secondary CCD (or 1 if CCD has <= 2 physical cores).
        let take_phys = if cores_on_last_ccd.len() > 3 { 2 } else { 1 };
        let quarantine_ids: Vec<u32> = cores_on_last_ccd
            .into_values()
            .rev()
            .take(take_phys)
            .flatten()
            .collect();
        let note = format!(
            "Multi-CCD / Multi-L3 CPU detected ({} L3 groups) -> Quarantining OS noise to {} logical cores on secondary CCD (CCD0 stays spotless)",
            l3_groups.len(),
            quarantine_ids.len()
        );
        return (
            CpuTopologyKind::AmdMultiCcd,
            entries.len(),
            0,
            quarantine_ids,
            note,
        );
    }

    // Case 3: Homogeneous Multi-Core / SMT CPU (e.g., 4-core/8-thread or 6-core/12-thread laptop/PC).
    // Always quarantine a COMPLETE physical core (both SMT siblings) so OS noise never stalls a game sibling thread!
    let mut by_physical_core: BTreeMap<u8, Vec<u32>> = BTreeMap::new();
    for entry in entries {
        by_physical_core
            .entry(entry.core_index)
            .or_default()
            .push(entry.id);
    }

    let phys_count = by_physical_core.len();
    let quarantine_ids: Vec<u32> = if phys_count >= 2 {
        // Reserve strictly the final physical core (all of its SMT logical threads).
        by_physical_core
            .into_values()
            .next_back()
            .unwrap_or_default()
    } else {
        // Single-core safety fallback: never starve the only core.
        Vec::new()
    };

    let note = format!(
        "Homogeneous {phys_count}C/{}T CPU -> Quarantining OS noise to final complete physical core ({} logical threads) to prevent SMT sibling contention",
        entries.len(),
        quarantine_ids.len()
    );

    (
        CpuTopologyKind::HomogeneousSmt,
        entries.len(),
        0,
        quarantine_ids,
        note,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_pe_selects_only_e_cores() {
        let entries = vec![
            CpuSetEntry {
                id: 256,
                core_index: 0,
                last_level_cache_index: 0,
                efficiency_class: 1,
                logical_processor_index: 0,
            },
            CpuSetEntry {
                id: 257,
                core_index: 0,
                last_level_cache_index: 0,
                efficiency_class: 1,
                logical_processor_index: 1,
            },
            CpuSetEntry {
                id: 258,
                core_index: 1,
                last_level_cache_index: 0,
                efficiency_class: 0,
                logical_processor_index: 2,
            },
            CpuSetEntry {
                id: 259,
                core_index: 2,
                last_level_cache_index: 0,
                efficiency_class: 0,
                logical_processor_index: 3,
            },
        ];
        let eff: BTreeSet<u8> = [0, 1].into_iter().collect();
        let l3: BTreeSet<u8> = [0].into_iter().collect();

        let (kind, p, e, q, _) = compute_quarantine_pool(&entries, &eff, &l3);
        assert_eq!(kind, CpuTopologyKind::IntelHybridPE);
        assert_eq!(p, 2);
        assert_eq!(e, 2);
        assert_eq!(q, vec![258, 259]);
    }

    #[test]
    fn four_core_smt_quarantines_full_last_physical_core_pair() {
        let mut entries = Vec::new();
        for core in 0..4u8 {
            for smt in 0..2u8 {
                let lp = core * 2 + smt;
                entries.push(CpuSetEntry {
                    id: 256 + lp as u32,
                    core_index: core,
                    last_level_cache_index: 0,
                    efficiency_class: 0,
                    logical_processor_index: lp,
                });
            }
        }
        let eff: BTreeSet<u8> = [0].into_iter().collect();
        let l3: BTreeSet<u8> = [0].into_iter().collect();

        let (kind, _, _, q, _) = compute_quarantine_pool(&entries, &eff, &l3);
        assert_eq!(kind, CpuTopologyKind::HomogeneousSmt);
        assert_eq!(q, vec![262, 263]);
    }
}
