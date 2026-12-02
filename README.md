# edgeprobe

**Live site:** [https://gerardrecinto.github.io/edgeprobe/](https://gerardrecinto.github.io/edgeprobe/)

![edgeprobe logo](docs/assets/logo.svg)

> From "the Linux edge node is weird" to driver, container, network, and readiness signals in one command.

Python command-line tool for Linux systems, container orchestration, and full-stack network triage. It analyzes captured host snapshots from `/proc`, `dmesg`, `ip`, `ss`, Docker, Kubernetes events, and wireless telemetry, then produces an operator-readable report or JSON for CI.

Built to demonstrate hands-on depth across Linux internals, Docker/Kubernetes, Python automation, Bash, Ansible, networking, device-driver debugging, heterogeneous GPU/CPU systems, CI/CD, and cellular/WiFi readiness.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-edge%20systems-FCC624?logo=linux&logoColor=black)
![Kubernetes](https://img.shields.io/badge/Kubernetes-DaemonSet-326CE5?logo=kubernetes&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-40%20passed-brightgreen)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

## Business impact

No standard tooling exists for triaging Linux edge device readiness before deploying 5G/6G workloads: engineers spend hours on manual checks per site. edgeprobe runs a full readiness audit in seconds and exits non-zero in CI when a node fails, blocking broken deployments before they reach the fleet. Target buyers: telco operators, OEM edge platform teams, and systems integrators running O-RAN deployments at scale.

---

## What it looks like in practice

```bash
$ edgeprobe analyze tests/fixtures/host-snapshot

────────────────────────────────────────────────────────────
  edgeprobe
────────────────────────────────────────────────────────────
  ✗  ACTION REQUIRED
  snapshot:   host-snapshot
  kernel:     6.6.32-edge-rt
  confidence: 98%

  SUMMARY
  2 critical and 3 warning signal(s) found across Linux edge readiness checks.

  SIGNALS
  - CRITICAL · device_driver
    Kernel or device-driver instability detected
    evidence: [  144.712340] ixgbe 0000:5e:00.0 eth0: tx queue 3 timeout, resetting adapter
    fix: Capture dmesg with monotonic timestamps, compare driver/firmware versions, and isolate DMA/IRQ pressure before redeploying the workload.

  - CRITICAL · container_orchestration
    Kubernetes readiness is blocking delivery
    evidence: Warning  Unhealthy          pod/video-ingest-7c5c  Readiness probe failed: HTTP probe failed with statuscode: 503
    fix: Correlate pod events with node pressure, image pulls, readiness probes, and container runtime logs before rolling forward.
────────────────────────────────────────────────────────────
```

Write Prometheus metrics for the node_exporter textfile collector, with alert rules in `prometheus/`:

```bash
edgeprobe analyze /var/lib/edgeprobe/snapshot --output prometheus > /var/lib/node_exporter/textfile/edgeprobe.prom.tmp \
  && mv /var/lib/node_exporter/textfile/edgeprobe.prom.tmp /var/lib/node_exporter/textfile/edgeprobe.prom
```

`edgeprobe_status` is 0 ready, 1 watch, 2 action required. `edgeprobe_signals{category,severity}` is written for every category, so a fixed problem reads 0 instead of vanishing. `prometheus/edgeprobe.rules.yml` pages on a critical hardware signal for 5 minutes and tickets on weak SSH access, a stuck ACTION REQUIRED, or a host that has not reported for two hours. CI runs `promtool check rules` and `promtool test rules` on them. Exit codes are unchanged, so the command still gates CI.

Use JSON when Jenkins, GitHub Actions, or another delivery system needs to archive the result:

```bash
edgeprobe analyze tests/fixtures/host-snapshot --output json
```

For a pager or chat message, `--output tldr` prints one line: status, counts and the first fix.

```bash
$ edgeprobe analyze tests/fixtures/host-snapshot --output tldr
ACTION REQUIRED host-snapshot: 2 critical, 3 warn. Fix first: Kernel or device-driver instability detected. Capture dmesg with monotonic timestamps, ...
```

---

## Architecture

```
/proc, dmesg, ip, ss, Docker, Kubernetes, WiFi, cellular
          │
          ▼
┌─────────────────────────────────────────────────────────┐
│                       edgeprobe                         │
│                                                         │
│  ┌──────────────────┐   ┌────────────────────────────┐  │
│  │ Snapshot loader  │   │ Fixture/collector contract │  │
│  │ pathlib + types  │   │ portable text artifacts    │  │
│  └────────┬─────────┘   └────────────┬───────────────┘  │
│           └──────────────┬───────────┘                  │
│                          ▼                              │
│  ┌───────────────────────────────────────────────────┐  │
│  │ Classifier                                         │  │
│  │ Linux driver, network, K8s, Docker, GPU, wireless │  │
│  │ rules with deterministic confidence scoring        │  │
│  └──────────────────────┬────────────────────────────┘  │
│                         ▼                               │
│  ┌───────────────────────────────────────────────────┐  │
│  │ Reporters                                          │  │
│  │ Terminal for operators · JSON for CI/CD pipelines │  │
│  └──────────────────────┬────────────────────────────┘  │
│                         ▼                               │
│       Jenkins / GitHub Actions / Kubernetes DaemonSet    │
└─────────────────────────────────────────────────────────┘
```

---

## Skills demonstrated

| Job signal | Where it shows up |
|---|---|
| Linux internals and system debugging | `dmesg`, kernel release, boot cmdline, IRQ/DMA/driver timeout rules |
| Docker and Kubernetes | `Dockerfile`, `k8s/daemonset.yaml`, Kubernetes event triage, Docker health parsing |
| Python/Bash automation | Typed Python package plus `scripts/make_demo.sh` |
| Infrastructure provisioning | `ansible/playbooks/linux-edge-readiness.yml` captures and runs snapshots |
| Full-stack networking | Route, socket, MTU/CNI, TCP retransmission, OS-to-service reasoning |
| Device drivers | `ebpf/packet_latency_kprobe.c` and driver timeout/Xid/PCIe detection |
| Real-time and embedded systems | RT kernel fixture, isolated CPU boot flags, rcu-stall/lockup dmesg detection |
| GPU/CPU heterogeneous systems | GPU inventory detection and device-plugin readiness guidance |
| CI/CD delivery | `Jenkinsfile` plus GitHub Actions workflow and archived JSON reports |
| Storage and bonded links | md RAID, NFS mount options, bond members and ZFS pool state from `/proc` and `zpool status` |
| Bare-metal hardware | BMC event log and sensors from `ipmitool`, ECC counters from EDAC, hardware faults kept apart from software ones |
| Solana validator hosts | UDP buffer, map count and open file minimums from the Agave validator setup guide |
| Access and audit | SSH password or root login, missing SSH CA and principals, audit rules on the files that decide who can log in |
| Cellular and WiFi | RSRP/RSRQ/SINR/WLAN roam telemetry classification |

---

## Install

```bash
git clone https://github.com/gerardrecinto/edgeprobe.git
cd edgeprobe
python3 -m pip install -e .
```

---

## Usage

```bash
# Analyze included fixture
edgeprobe analyze tests/fixtures/host-snapshot

# Machine-readable report
edgeprobe analyze tests/fixtures/host-snapshot --output json

# Run without installing
PYTHONPATH=src python3 -m edgeprobe analyze tests/fixtures/host-snapshot

# Fail the build on warnings too, not just critical signals
edgeprobe analyze tests/fixtures/host-snapshot --fail-on warn
```

`--fail-on` controls the exit code threshold: `critical` (default) only fails on
critical signals, `warn` fails on warning or critical, `info` fails if any signal
at all is present. The report itself always lists every signal regardless of
this setting.

---

## Snapshot contract

`edgeprobe` reads plain text artifacts so it can run in CI without privileged host access:

| File | Typical source |
|---|---|
| `kernel_release.txt` | `uname -r` |
| `proc_cmdline.txt` | `/proc/cmdline` |
| `proc_cpuinfo.txt` | `/proc/cpuinfo` |
| `lspci.txt` | `lspci` |
| `dmesg.log` | `dmesg -T` or journal export |
| `ip_addr.txt` | `ip addr` |
| `ip_route.txt` | `ip route` |
| `ss.txt` | `ss -tinp` |
| `kube_events.log` | `kubectl get events -A` |
| `docker_ps.txt` | `docker ps --format ...` |
| `wireless.log` | modem/WiFi telemetry export |
| `proc_mdstat.txt` | `/proc/mdstat` (optional) |
| `proc_mounts.txt` | `/proc/mounts` (optional) |
| `proc_net_bonding.txt` | `cat /proc/net/bonding/*` (optional) |
| `zpool_status.txt` | `zpool status` (optional) |
| `ipmi_sel.txt` | `ipmitool sel list` (optional) |
| `ipmi_sdr.txt` | `ipmitool sdr` (optional) |
| `ethtool.txt` | `ethtool IFACE` and `ethtool -S IFACE`, one `== IFACE` header each (optional) |
| `smartctl.txt` | `smartctl -H -A DISK`, one `== DISK` header each (optional) |
| `sysctl.txt` | `sysctl net.core.rmem_max net.core.wmem_max vm.max_map_count fs.nr_open` (optional) |
| `nofile.txt` | `systemctl show UNIT -p LimitNOFILE` (optional) |
| `sshd_config.txt` | `sshd -T`, six keys (optional) |
| `auditd_rules.txt` | `auditctl -l` (optional) |
| `edac_counts.txt` | `mc* ce_count/ue_count` from `/sys/devices/system/edac` (optional) |

The storage files are optional. Without them nothing changes. With them, edgeprobe flags a degraded or rebuilding md RAID array, NFS mounts that are soft, below version 4, on UDP or under 1 MiB transfers, a down bond member, and an unhealthy ZFS pool. `scripts/collect_storage.sh OUTDIR` writes these files from the local host. Fixtures: `tests/fixtures/storage-degraded` and `storage-healthy`.

The BMC and ECC files are optional too. With them, edgeprobe flags an active fatal entry in the BMC event log (an event later deasserted is ignored), a sensor the BMC marks `cr`, `nr` or `nc`, and corrected or uncorrectable memory errors. These are reported under the `hardware` category so on-call can see at once that no config change will fix it. `scripts/collect_hardware.sh OUTDIR` writes the files (run as root with `ipmitool` installed). `scripts/collect_hardware_extra.sh OUTDIR` adds `ethtool.txt` and `smartctl.txt`; with them edgeprobe flags a NIC with no link, one linked below its best supported speed or in half duplex, CRC and symbol error counters, a failed SMART health check, pending or reallocated sectors, and an NVMe drive at 90% of its rated writes. Fixtures: `tests/fixtures/hardware-failing` and `hardware-healthy`.

---

## CI/CD

The included `Jenkinsfile` runs unit tests, builds a Docker image, executes the golden snapshot analysis, and archives the JSON result:

```groovy
stage('Analyze Golden Snapshot') {
    steps {
        sh 'PYTHONPATH=src python3 -m edgeprobe analyze tests/fixtures/host-snapshot --output json > edgeprobe-report.json || test $? -eq 2'
        archiveArtifacts artifacts: 'edgeprobe-report.json', fingerprint: true
    }
}
```

---

## Test

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```
