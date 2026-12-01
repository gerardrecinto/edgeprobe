from __future__ import annotations

import re

from edgeprobe.models import Category, Report, Severity, Signal, Snapshot, severity_rank


_DRIVER_PATTERNS = (
    re.compile(r"\b(reset|timeout|firmware|dma|pcie|xid)\b", re.IGNORECASE),
    re.compile(r"\b(iommu|irq|napi|rx queue|tx queue)\b", re.IGNORECASE),
)
_NETWORK_PATTERNS = (
    re.compile(r"\b(retrans|drop|unreachable|mtu|conntrack|tcp)\b", re.IGNORECASE),
    re.compile(r"\bdefault via|cni|calico|flannel|vxlan\b", re.IGNORECASE),
)
_KUBE_PATTERNS = (
    re.compile(r"\b(backoff|evicted|notready|failedscheduling|imagepull)\b", re.IGNORECASE),
    re.compile(r"\bcrashloopbackoff|nodepressure|readiness probe failed\b", re.IGNORECASE),
)
_WIRELESS_PATTERNS = (
    re.compile(r"\b(rsrp|rsrq|sinr|lte|5g|nr|wifi|wlan|roam)\b", re.IGNORECASE),
)
_WIRELESS_METRICS = re.compile(r"\b(rsrp|sinr)=(-?\d+)\b", re.IGNORECASE)
_REALTIME_BOOT_FLAGS = re.compile(r"\b(isolcpus|nohz_full|rcu_nocbs|preempt=rt)\b", re.IGNORECASE)
_REALTIME_STALL_PATTERNS = re.compile(
    r"\b(rcu_sched self-detected stall|rcu_preempt.*stall|soft lockup|hard lockup|"
    r"scheduling while atomic|blocked for more than \d+ seconds|hrtimer interrupt took)",
    re.IGNORECASE,
)


def classify(snapshot: Snapshot) -> Report:
    signals: list[Signal] = []
    passed: list[str] = []

    _classify_drivers(snapshot, signals, passed)
    _classify_network(snapshot, signals, passed)
    _classify_kubernetes(snapshot, signals, passed)
    _classify_runtime(snapshot, signals, passed)
    _classify_heterogeneous_compute(snapshot, signals, passed)
    _classify_wireless(snapshot, signals, passed)
    _classify_realtime(snapshot, signals, passed)
    _classify_ci_delivery(snapshot, signals, passed)
    _classify_raid(snapshot, signals, passed)
    _classify_nfs(snapshot, signals, passed)
    _classify_bonding(snapshot, signals, passed)
    _classify_zfs(snapshot, signals, passed)
    _classify_bmc_events(snapshot, signals, passed)
    _classify_bmc_sensors(snapshot, signals, passed)
    _classify_ecc(snapshot, signals, passed)
    _classify_nic(snapshot, signals, passed)
    _classify_smart(snapshot, signals, passed)
    _classify_validator_tuning(snapshot, signals, passed)
    _classify_ssh_access(snapshot, signals, passed)
    _classify_audit(snapshot, signals, passed)

    signals.sort(key=lambda signal: severity_rank(signal.severity))

    confidence = min(0.98, 0.56 + (len(signals) * 0.07) + (len(passed) * 0.02))
    summary = _summary(signals)
    return Report(
        snapshot=snapshot,
        signals=tuple(signals),
        confidence=confidence,
        summary=summary,
        passed_checks=tuple(passed),
    )


def _classify_drivers(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    hits = [
        line
        for line in snapshot.dmesg_lines
        if any(pattern.search(line) for pattern in _DRIVER_PATTERNS)
    ]
    if hits:
        signals.append(
            Signal(
                Category.DEVICE_DRIVER,
                Severity.CRITICAL if any("timeout" in hit.lower() for hit in hits) else Severity.WARN,
                "Kernel or device-driver instability detected",
                hits[0],
                "Capture dmesg with monotonic timestamps, compare driver/firmware versions, "
                "and isolate DMA/IRQ pressure before redeploying the workload.",
            )
        )
    else:
        passed.append("driver log scan")


def _classify_network(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    corpus = (*snapshot.routes, *snapshot.sockets, *snapshot.ip_addresses, *snapshot.dmesg_lines)
    hits = [line for line in corpus if any(pattern.search(line) for pattern in _NETWORK_PATTERNS)]
    if hits:
        signals.append(
            Signal(
                Category.NETWORK_PATH,
                Severity.WARN,
                "Full-stack network path needs inspection",
                hits[0],
                "Verify route selection, MTU, conntrack pressure, and application socket state "
                "from OS to service endpoint.",
            )
        )
    else:
        passed.append("network route and socket scan")


def _classify_kubernetes(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    hits = [line for line in snapshot.kube_events if any(p.search(line) for p in _KUBE_PATTERNS)]
    if hits:
        signals.append(
            Signal(
                Category.CONTAINER_ORCHESTRATION,
                Severity.CRITICAL,
                "Kubernetes readiness is blocking delivery",
                hits[0],
                "Correlate pod events with node pressure, image pulls, readiness probes, and "
                "container runtime logs before rolling forward.",
            )
        )
    else:
        passed.append("kubernetes event scan")


def _classify_runtime(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    unhealthy = [row for row in snapshot.docker_rows if "unhealthy" in row.lower()]
    if unhealthy:
        signals.append(
            Signal(
                Category.RESOURCE_PRESSURE,
                Severity.WARN,
                "Container runtime reports unhealthy workloads",
                unhealthy[0],
                "Inspect cgroup CPU/memory pressure and container health checks before restarting blindly.",
            )
        )
    else:
        passed.append("docker runtime health")


def _classify_heterogeneous_compute(
    snapshot: Snapshot, signals: list[Signal], passed: list[str]
) -> None:
    if snapshot.gpu_devices:
        signals.append(
            Signal(
                Category.GPU_CPU_HETEROGENEOUS,
                Severity.INFO,
                "GPU/CPU heterogeneous node detected",
                snapshot.gpu_devices[0],
                "Pin device-plugin versions and validate NUMA, PCIe, and driver compatibility in CI.",
            )
        )
    else:
        passed.append("gpu inventory")


def _is_weak_wireless_line(line: str) -> bool:
    for metric, value in _WIRELESS_METRICS.findall(line):
        reading = int(value)
        if metric.lower() == "rsrp" and reading <= -110:
            return True
        if metric.lower() == "sinr" and reading < 0:
            return True
    return False


def _classify_wireless(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    hits = [line for line in snapshot.wireless_lines if any(p.search(line) for p in _WIRELESS_PATTERNS)]
    weak_signal = [line for line in hits if _is_weak_wireless_line(line)]
    if weak_signal:
        signals.append(
            Signal(
                Category.CELLULAR_WIFI,
                Severity.WARN,
                "Cellular or WiFi signal quality may affect readiness",
                weak_signal[0],
                "Track RSRP/RSRQ/SINR or WLAN roam events alongside application latency before blaming code.",
            )
        )
    elif hits:
        passed.append("cellular and wifi telemetry")
    else:
        passed.append("wireless telemetry absent")


def _classify_realtime(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    is_rt_provisioned = bool(
        (snapshot.kernel_cmdline and _REALTIME_BOOT_FLAGS.search(snapshot.kernel_cmdline))
        or (snapshot.kernel_release and "-rt" in snapshot.kernel_release.lower())
    )
    stalls = [line for line in snapshot.dmesg_lines if _REALTIME_STALL_PATTERNS.search(line)]

    if stalls:
        signals.append(
            Signal(
                Category.REALTIME_LATENCY,
                Severity.CRITICAL if is_rt_provisioned else Severity.WARN,
                "Kernel scheduling latency or CPU stall detected",
                stalls[0],
                "Correlate isolcpus/nohz_full/rcu_nocbs boot flags with the stall trace, check "
                "housekeeping-CPU IRQ affinity, and re-run cyclictest before trusting this node "
                "for latency-sensitive workloads.",
            )
        )
    else:
        passed.append("realtime kernel latency scan")


def _classify_ci_delivery(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if snapshot.kernel_release and snapshot.kernel_cmdline:
        passed.append("os build provenance")
        return
    signals.append(
        Signal(
            Category.CI_DELIVERY,
            Severity.WARN,
            "OS build provenance is incomplete",
            "missing kernel_release.txt or proc_cmdline.txt",
            "Export kernel release, boot parameters, image digest, and Git SHA in every CI artifact.",
        )
    )


def _summary(signals: list[Signal]) -> str:
    if not signals:
        return "No blocking readiness signals found."
    critical = sum(1 for signal in signals if signal.severity == Severity.CRITICAL)
    warn = sum(1 for signal in signals if signal.severity == Severity.WARN)
    return f"{critical} critical and {warn} warning signal(s) found across Linux edge readiness checks."



_MD_STATUS = re.compile(r"\[(\d+)/(\d+)\]\s+\[([U_]+)\]")
_MD_REBUILD = re.compile(r"(recovery|resync|reshape)\s*=\s*([0-9.]+)%")


def _classify_raid(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if not snapshot.mdstat_lines:
        return
    array = ""
    degraded: list[str] = []
    rebuilding: list[str] = []
    for line in snapshot.mdstat_lines:
        if line.startswith("md") and " : " in line:
            array = line.split(" : ", 1)[0]
        match = _MD_STATUS.search(line)
        if match and int(match.group(2)) < int(match.group(1)):
            degraded.append(f"{array} {match.group(0)}")
        rebuild = _MD_REBUILD.search(line)
        if rebuild:
            rebuilding.append(f"{array} {rebuild.group(1)} {rebuild.group(2)}%")
    if degraded:
        signals.append(
            Signal(
                Category.STORAGE,
                Severity.CRITICAL,
                "Software RAID array is degraded",
                degraded[0],
                "Replace the failed member and start a rebuild now. Another failure on a RAID 5 or "
                "RAID 10 pair loses data. Check smartctl on the survivors first.",
            )
        )
    elif rebuilding:
        signals.append(
            Signal(
                Category.STORAGE,
                Severity.WARN,
                "Software RAID is rebuilding",
                rebuilding[0],
                "Expect lower throughput until the rebuild ends. Hold heavy ingest or benchmarks.",
            )
        )
    else:
        passed.append("md raid health")


def _classify_nfs(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    mounts = []
    for line in snapshot.mount_lines:
        fields = line.split()
        if len(fields) >= 4 and fields[2].startswith("nfs"):
            mounts.append((line, fields[3].split(",")))
    if not mounts:
        return
    for line, opts in mounts:
        problems = []
        if "soft" in opts:
            problems.append("soft mount can return I/O errors and lose writes")
        if "vers=3" in opts or any(o.startswith("vers=2") for o in opts):
            problems.append("NFS version below 4")
        if "proto=udp" in opts:
            problems.append("UDP transport")
        sizes = [int(o.split("=", 1)[1]) for o in opts if o.startswith(("rsize=", "wsize=")) and o.split("=", 1)[1].isdigit()]
        if sizes and min(sizes) < 1048576:
            problems.append(f"transfer size {min(sizes)} bytes is below 1 MiB")
        if problems:
            signals.append(
                Signal(
                    Category.STORAGE,
                    Severity.WARN,
                    "NFS mount options are wrong for large sequential writes",
                    f"{line} ({'; '.join(problems)})",
                    "Mount with vers=4.2, hard, proto=tcp, rsize and wsize of 1 MiB, and nconnect where the "
                    "server supports it.",
                )
            )
            return
    passed.append("nfs mount options")


def _classify_bonding(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if not snapshot.bonding_lines:
        return
    slave = ""
    down: list[str] = []
    bond_down = False
    for line in snapshot.bonding_lines:
        if line.startswith("Slave Interface:"):
            slave = line.split(":", 1)[1].strip()
        elif line.startswith("MII Status:") and line.split(":", 1)[1].strip() == "down":
            if slave:
                down.append(slave)
            else:
                bond_down = True
    if bond_down:
        signals.append(
            Signal(
                Category.NETWORK_PATH,
                Severity.CRITICAL,
                "Bonded interface is down",
                "MII Status: down on the bond",
                "Check cables, switch ports and the LACP partner. Nothing is passing traffic on this bond.",
            )
        )
    elif down:
        signals.append(
            Signal(
                Category.NETWORK_PATH,
                Severity.WARN,
                "A bond member link is down",
                f"slave {down[0]} reports MII Status: down",
                "The bond has lost redundancy and bandwidth. Check the cable, optic and switch port.",
            )
        )
    else:
        passed.append("bond link state")


def _classify_zfs(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if not snapshot.zpool_lines:
        return
    bad = [line for line in snapshot.zpool_lines
           if re.match(r"state:\s*(DEGRADED|FAULTED|UNAVAIL|SUSPENDED)", line)]
    errors = [line for line in snapshot.zpool_lines
              if line.startswith("errors:") and "No known data errors" not in line]
    if bad:
        signals.append(
            Signal(
                Category.STORAGE,
                Severity.CRITICAL,
                "ZFS pool is not healthy",
                bad[0],
                "Run zpool status -v, replace the faulted device, and scrub after the resilver.",
            )
        )
    elif errors:
        signals.append(
            Signal(
                Category.STORAGE,
                Severity.WARN,
                "ZFS reports data errors",
                errors[0],
                "Run zpool status -v to see the affected files, then scrub.",
            )
        )
    else:
        passed.append("zfs pool health")


# Substrings of an `ipmitool sel list` event that mean the machine itself is
# failing. Matched case-insensitively against sensor and event text.
_SEL_FATAL = (
    "uncorrectable",
    "ierr",
    "thermal trip",
    "power supply ac lost",
    "power supply failure",
    "drive fault",
    "critical - going high",
    "critical - going low",
    "non-recoverable",
)


def _sel_active_events(lines: tuple[str, ...]) -> list[str]:
    """Return `sensor: event` for SEL entries asserted and not cleared later."""
    state: dict[str, str] = {}
    for line in lines:
        fields = [f.strip() for f in line.split("|")]
        if len(fields) < 6:
            continue
        sensor, event, action = fields[3], fields[4], fields[5].lower()
        key = f"{sensor}: {event}"
        if action == "asserted":
            state[key] = line.strip()
        elif action == "deasserted":
            state.pop(key, None)
    return list(state)


def _classify_bmc_events(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if not snapshot.ipmi_sel_lines:
        return
    active = _sel_active_events(snapshot.ipmi_sel_lines)
    fatal = [e for e in active if any(word in e.lower() for word in _SEL_FATAL)]
    if fatal:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.CRITICAL,
                "BMC system event log has an active hardware fault",
                fatal[0],
                "This is hardware, not software. Drain the node, open a vendor ticket with `ipmitool sel "
                "elist` attached, and swap the part before returning it to the pool.",
            )
        )
    elif active:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.WARN,
                "BMC system event log has unreviewed events",
                active[0],
                "Read `ipmitool sel elist`, then clear the log with `ipmitool sel clear` once reviewed so "
                "new faults stand out.",
            )
        )
    else:
        passed.append("bmc event log")


_SDR_STATUS = {"cr": Severity.CRITICAL, "nr": Severity.CRITICAL, "nc": Severity.WARN}


def _classify_bmc_sensors(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if not snapshot.ipmi_sdr_lines:
        return
    worst: tuple[Severity, str] | None = None
    for line in snapshot.ipmi_sdr_lines:
        fields = [f.strip() for f in line.split("|")]
        if len(fields) < 3:
            continue
        severity = _SDR_STATUS.get(fields[2].lower())
        if severity is None:
            continue
        if worst is None or severity_rank(severity) < severity_rank(worst[0]):
            worst = (severity, f"{fields[0]}: {fields[1]} ({fields[2]})")
    if worst is None:
        passed.append("bmc sensors")
        return
    severity, evidence = worst
    signals.append(
        Signal(
            Category.HARDWARE,
            severity,
            "BMC sensor is outside its threshold",
            evidence,
            "Check fans, airflow and PSU redundancy on site. A dead fan or a hot inlet fails parts weeks "
            "later, so fix it before the node takes load.",
        )
    )


def _classify_ecc(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    if not snapshot.edac_lines:
        return
    corrected: list[str] = []
    uncorrected: list[str] = []
    for line in snapshot.edac_lines:
        fields = line.split()
        if len(fields) != 3 or not fields[2].isdigit() or int(fields[2]) == 0:
            continue
        if fields[1] == "ue_count":
            uncorrected.append(f"{fields[0]} ue_count {fields[2]}")
        elif fields[1] == "ce_count":
            corrected.append(f"{fields[0]} ce_count {fields[2]}")
    if uncorrected:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.CRITICAL,
                "Memory reports uncorrectable ECC errors",
                uncorrected[0],
                "Replace the DIMM on this memory controller. Uncorrectable errors can corrupt data and "
                "panic the kernel.",
            )
        )
    elif corrected:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.WARN,
                "Memory is correcting ECC errors",
                corrected[0],
                "Find the DIMM with `edac-util -v`. A rising corrected count usually ends in an "
                "uncorrectable one, so schedule a swap.",
            )
        )
    else:
        passed.append("ecc counters")


# Counters in `ethtool -S` that point at a bad cable, optic or port rather than
# at software.
_NIC_ERROR_COUNTERS = ("rx_crc_errors", "rx_symbol_err", "rx_missed_errors", "tx_carrier_errors", "rx_fcs_errors")


def _classify_nic(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    """Read `ethtool IFACE` and `ethtool -S IFACE` output, one `== IFACE` header per interface."""
    if not snapshot.ethtool_lines:
        return
    iface = ""
    state: dict[str, dict[str, str]] = {}
    for line in snapshot.ethtool_lines:
        if line.startswith("== "):
            iface = line[3:].strip()
            state[iface] = {}
        elif iface and ":" in line:
            key, value = line.split(":", 1)
            state[iface][key.strip().lower()] = value.strip()
    down: list[str] = []
    slow: list[str] = []
    errors: list[str] = []
    for name, info in state.items():
        if info.get("link detected") == "no":
            down.append(name)
            continue
        speed = re.match(r"(\d+)Mb/s", info.get("speed", ""))
        if info.get("duplex", "").lower() == "half":
            slow.append(f"{name} half duplex")
        elif speed and "supported link modes" in info:
            top = max((int(m) for m in re.findall(r"(\d+)base", info["supported link modes"])), default=0)
            if top and int(speed.group(1)) < top:
                slow.append(f"{name} linked at {speed.group(1)}Mb/s, port supports {top}Mb/s")
        for counter in _NIC_ERROR_COUNTERS:
            value = info.get(counter, "0")
            if value.isdigit() and int(value) > 0:
                errors.append(f"{name} {counter}={value}")
    if down:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.CRITICAL,
                "NIC has no link",
                f"{down[0]}: Link detected: no",
                "Check the cable, optic and switch port. If another cable on the same port links, the first "
                "cable or optic is bad. If the port is dead on both, escalate to the switch owner.",
            )
        )
    if slow:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.WARN,
                "NIC linked below its capability",
                slow[0],
                "A link that falls to a lower speed or half duplex is usually a marginal cable, optic or "
                "bad autonegotiation. Re-seat or swap the cable before blaming the application.",
            )
        )
    if errors:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.WARN,
                "NIC counters show physical-layer errors",
                errors[0],
                "CRC and symbol errors come from the cable, optic or port, not from software. Clear the "
                "counters, watch for growth, and replace the cable or optic if they keep rising.",
            )
        )
    if not (down or slow or errors):
        passed.append("nic link and counters")


_SMART_ATTRS = ("Reallocated_Sector_Ct", "Current_Pending_Sector", "Offline_Uncorrectable")


def _classify_smart(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    """Read `smartctl -H -A DEVICE` output, one `== DEVICE` header per disk."""
    if not snapshot.smart_lines:
        return
    disk = ""
    failed: list[str] = []
    bad_attrs: list[str] = []
    wear: list[str] = []
    for line in snapshot.smart_lines:
        if line.startswith("== "):
            disk = line[3:].strip()
        elif "overall-health" in line and "PASSED" not in line and "OK" not in line:
            failed.append(f"{disk}: {line.strip()}")
        elif line.lower().startswith("critical warning:") and not line.split(":", 1)[1].strip().startswith("0x00"):
            failed.append(f"{disk}: {line.strip()}")
        elif line.lower().startswith("percentage used:"):
            used = line.split(":", 1)[1].strip().rstrip("%")
            if used.isdigit() and int(used) >= 90:
                wear.append(f"{disk}: {line.strip()}")
        else:
            fields = line.split()
            if len(fields) >= 10 and fields[1] in _SMART_ATTRS and fields[-1].isdigit() and int(fields[-1]) > 0:
                bad_attrs.append(f"{disk}: {fields[1]} raw {fields[-1]}")
    if failed:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.CRITICAL,
                "Disk reports a failed SMART health check",
                failed[0],
                "Replace the disk now. Check the RAID or pool is redundant first, then rebuild.",
            )
        )
    if bad_attrs:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.WARN,
                "Disk is remapping or failing to read sectors",
                bad_attrs[0],
                "Pending and reallocated sectors rise before a disk dies. Schedule a replacement and take "
                "a backup while the array is still healthy.",
            )
        )
    if wear:
        signals.append(
            Signal(
                Category.HARDWARE,
                Severity.WARN,
                "NVMe drive is near its rated write endurance",
                wear[0],
                "Order a replacement. Drives past 100% used can go read-only without warning.",
            )
        )
    if not (failed or bad_attrs or wear):
        passed.append("smart disk health")


# Minimums from the Agave validator setup guide (docs.anza.xyz, system tuning).
_VALIDATOR_SYSCTL = {
    "net.core.rmem_max": 134217728,
    "net.core.wmem_max": 134217728,
    "vm.max_map_count": 1000000,
    "fs.nr_open": 1000000,
}
_VALIDATOR_NOFILE = 1000000


def _classify_validator_tuning(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    """Check a Solana validator or RPC host against the documented sysctl and file limit minimums."""
    if not snapshot.sysctl_lines and not snapshot.nofile_lines:
        return
    values: dict[str, int] = {}
    for line in snapshot.sysctl_lines:
        key, sep, value = line.partition("=")
        if sep and value.strip().isdigit():
            values[key.strip()] = int(value.strip())
    low = [f"{k}={values[k]} (needs {m})" for k, m in _VALIDATOR_SYSCTL.items() if k in values and values[k] < m]
    missing = [k for k in _VALIDATOR_SYSCTL if k not in values] if snapshot.sysctl_lines else []
    nofile = [int(n) for line in snapshot.nofile_lines for n in re.findall(r"(\d+)\s*$", line.strip())]
    if nofile and min(nofile) < _VALIDATOR_NOFILE:
        low.append(f"open files limit {min(nofile)} (needs {_VALIDATOR_NOFILE})")
    if low:
        signals.append(
            Signal(
                Category.RESOURCE_PRESSURE,
                Severity.CRITICAL,
                "Host is below the Solana validator tuning minimums",
                "; ".join(low),
                "Set the values in /etc/sysctl.d and LimitNOFILE in the validator unit, then reload. Low UDP "
                "buffers drop shreds and a low map count or file limit crashes the validator under load.",
            )
        )
    elif missing:
        signals.append(
            Signal(
                Category.RESOURCE_PRESSURE,
                Severity.WARN,
                "Validator tuning keys missing from the sysctl snapshot",
                ", ".join(missing),
                "Re-collect with `sysctl net.core.rmem_max net.core.wmem_max vm.max_map_count fs.nr_open`.",
            )
        )
    else:
        passed.append("validator host tuning")


def _classify_ssh_access(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    """Check `sshd -T` output for shared-credential access instead of short-lived SSH certificates."""
    if not snapshot.sshd_lines:
        return
    cfg: dict[str, str] = {}
    for line in snapshot.sshd_lines:
        key, _, value = line.strip().partition(" ")
        cfg[key.lower()] = value.strip()
    critical: list[str] = []
    warn: list[str] = []
    if cfg.get("passwordauthentication") == "yes":
        critical.append("PasswordAuthentication yes")
    if cfg.get("permitrootlogin") in ("yes", "without-password", "prohibit-password"):
        critical.append(f"PermitRootLogin {cfg['permitrootlogin']}")
    if cfg.get("permitemptypasswords") == "yes":
        critical.append("PermitEmptyPasswords yes")
    if cfg.get("trustedusercakeys", "none") == "none":
        warn.append("no TrustedUserCAKeys, access depends on long-lived authorized_keys")
    elif cfg.get("authorizedprincipalsfile", "none") == "none":
        warn.append("CA trusted but no AuthorizedPrincipalsFile, any cert the CA signs can log in as any user")
    if cfg.get("loglevel", "").upper() not in ("VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"):
        warn.append(f"LogLevel {cfg.get('loglevel', 'unset').upper()} does not log the key or cert used")
    if critical:
        signals.append(
            Signal(
                Category.ACCESS,
                Severity.CRITICAL,
                "SSH allows password or root login",
                "; ".join(critical),
                "Set PasswordAuthentication no and PermitRootLogin no. Reach hosts through the jump host "
                "with a short-lived certificate tied to the person's SSO identity.",
            )
        )
    if warn:
        signals.append(
            Signal(
                Category.ACCESS,
                Severity.WARN,
                "SSH access is not certificate based or not auditable",
                warn[0],
                "Trust an SSH CA with TrustedUserCAKeys, map principals with AuthorizedPrincipalsFile, and "
                "set LogLevel VERBOSE so each login records who and which cert.",
            )
        )
    if not (critical or warn):
        passed.append("ssh access policy")


# Auditd rules that make privilege and access changes traceable after the fact.
_AUDIT_WATCHES = ("/etc/ssh/sshd_config", "/etc/sudoers", "/etc/passwd", "/var/log/lastlog")


def _classify_audit(snapshot: Snapshot, signals: list[Signal], passed: list[str]) -> None:
    """Check `auditctl -l` output covers the files that decide who can log in."""
    if not snapshot.auditd_lines:
        return
    text = "\n".join(snapshot.auditd_lines)
    if "No rules" in text:
        missing = list(_AUDIT_WATCHES)
    else:
        missing = [path for path in _AUDIT_WATCHES if path not in text]
    if missing:
        signals.append(
            Signal(
                Category.ACCESS,
                Severity.WARN,
                "Audit rules do not cover access control files",
                ", ".join(missing),
                "Add `-w PATH -p wa -k access` rules so a change to who can log in leaves an audit trail, "
                "and ship the audit log off the host.",
            )
        )
    else:
        passed.append("audit trail rules")
