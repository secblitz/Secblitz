//! Local calendar days for counters that reset at midnight.

pub fn local_day(t: u64) -> u64 {
    local_seconds(t) / 86_400
}

#[cfg(windows)]
pub fn local_seconds(t: u64) -> u64 {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };
    const EPOCH_GAP_SECS: u64 = 11_644_473_600;
    const EMPTY_TIME: SYSTEMTIME = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    let ticks = (t + EPOCH_GAP_SECS) * 10_000_000;
    let utc_file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    // SAFETY: all pointers refer to live local values of the right type.
    unsafe {
        let mut utc = EMPTY_TIME;
        let mut local = EMPTY_TIME;
        let mut local_file = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        if FileTimeToSystemTime(&utc_file, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0
            || SystemTimeToFileTime(&local, &mut local_file) == 0
        {
            return t;
        }
        let ticks =
            (u64::from(local_file.dwHighDateTime) << 32) | u64::from(local_file.dwLowDateTime);
        (ticks / 10_000_000).saturating_sub(EPOCH_GAP_SECS)
    }
}

#[cfg(unix)]
pub fn local_seconds(t: u64) -> u64 {
    let Ok(time) = libc::time_t::try_from(t) else {
        return t;
    };
    // SAFETY: localtime_r only writes the tm it is given, and an all-zero tm is a valid value.
    let offset = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&time, &mut tm).is_null() {
            return t;
        }
        tm.tm_gmtoff
    };
    t.saturating_add_signed(offset)
}

#[cfg(not(any(windows, unix)))]
pub fn local_seconds(t: u64) -> u64 {
    t
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn local_time_is_shifted_by_the_offset_the_system_reports() {
        let t = 1_780_000_000u64;
        let Ok(out) = std::process::Command::new("date")
            .args(["-d", &format!("@{t}"), "+%z"])
            .output()
        else {
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let text = text.trim();
        let Some((sign, digits)) = text.split_at_checked(1).filter(|(_, d)| d.len() == 4) else {
            return;
        };
        let (Ok(hours), Ok(minutes)) = (digits[..2].parse::<i64>(), digits[2..].parse::<i64>())
        else {
            return;
        };
        let offset = (hours * 3600 + minutes * 60) * if sign == "-" { -1 } else { 1 };
        assert_eq!(super::local_seconds(t) as i64 - t as i64, offset);
    }
}
