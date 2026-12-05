# Temporal Architecture: Discrete-Event Simulation, Real-Time Ethernet HIL, PTP, and TrustZone Timing

This document explains in depth how time is modeled, synchronized, compensated, and measured across **Secure-Handover-Protocol-For-V2X-Networks** — specifically how a **discrete-event OMNeT++ / CrowNet 5G NR simulation** interoperates cleanly with **real physical Raspberry Pi 3 OP-TEE hardware over Ethernet**, how **IEEE 1588 PTP** interacts with that bridge, and every protocol, cryptographic, and hardware timing mechanism that affects execution.

---

## 1. The Core Temporal Problem

In a normal OMNeT++ discrete-event simulation (`NR_5G` / `HOST_SIM`), `simTime()` is a virtual clock starting at `0.0 s` that jumps instantaneously from one event timestamp to the next — an `85 s` scenario finishes in ~`3 s` of wall-clock time.

In **Hardware-in-the-Loop (HIL)** mode (`HIL_RPi3_QuadRsu*`), all four RSUs (`rsu[0]`..`rsu[3]`) run as real processes (`/root/app rsu`) backed by **ARM TrustZone (OP-TEE)** on a physical **Raspberry Pi 3** connected to the host PC over raw Layer-2 Ethernet (`AF_PACKET`). This creates four simultaneous timing challenges:

1. **Clock Rate Mismatch**: Discrete simulation time normally runs ~28× faster than real time, whereas physical Ethernet frames and OP-TEE cryptographic operations (`~4 ms` marshaling, `~220 ms` Secure Storage sealing, `~900 ms` P-256 ECDH) happen in real wall-clock time.
2. **Clock Epoch Mismatch**: OMNeT++ begins at `simTime() = 0 s`, whereas the Raspberry Pi 3's OS clock runs Unix epoch time (`~1.79 × 10⁹ s`), yet the protocol enforces tight `[t_0, t_f]` (`5.0 s`) activation windows and `0.5 s` OTP slots.
3. **Asynchronous External I/O**: Ethernet frames arrive asynchronously from the Linux kernel, whereas OMNeT++ only processes discrete events inside its Future Event Set (FES).
4. **Protocol-Level Synchronization (PTP) & Inside-TEE Latency**: The Secure Bootstrap protocol requires an in-band **IEEE 1588 PTP** exchange between the vehicle and RSU, and OP-TEE Secure Storage writes (`saveState()`) inside the TA can themselves cross a `0.5 s` OTP slot boundary before a reply leaves the TA.

---

## 2. Unified Time Abstraction (`SimTime`)

All shared protocol code (`protocol/`, `common/`) uses a single nanosecond-precision `SimTime` wrapper ([`include/common/SimTime.h`](../include/common/SimTime.h#L15-L72)):

- **Inside OMNeT++ (`-DWITH_OMNETPP`, CrowNet / `libtee_v2x.so`)**: `SimTime::now()` returns `omnetpp::simTime().inUnit(omnetpp::SIMTIME_NS)`.
- **Outside OMNeT++ (standalone `./app selftest` and `./app rsu`)**: `SimTime::now()` returns `std::chrono::system_clock::now()` in nanoseconds — **unless** overridden by `PacketManager::setClock(...)` (used in HIL mode to anchor the RPi3 to `simTime()`).

Because both sides speak integer nanoseconds (`int64_t`), timestamps in `PTP`, `[t_0, t_f]`, `SmartData` JSON `"Timing"`, and OTP slot calculations have identical resolution across `HOST_SIM` and physical RPi3 `OPTEE` hardware.

---

## 3. Bridging Discrete-Event OMNeT++ and Physical Ethernet (HIL)

Four cooperating mechanisms lock OMNeT++'s discrete event loop to real physical hardware:

```mermaid
sequenceDiagram
    participant Sched as OMNeT++ cRealTimeScheduler
    participant Veh as VehicleTeeService (5G NR UE)
    participant Bridge as TeeRsuService (HIL Bridge)
    participant Pi as RPi3 /root/app rsu (Normal World)
    participant TA as OP-TEE TA (TrustZone)

    Note over Bridge,TA: Pre-t=0 initialize() — blocking wall-clock setup
    Pi->>Bridge: Session_Hello(Y_gw) [0x88b6]
    Bridge->>Pi: Session_Ack(CA, gwCert, esaCert, otpAlgo) [0x88b6]
    Bridge->>Pi: Cloud PEM -> TA initCloudSession (pre-warms 4 sessions)
    Pi->>Bridge: Cloud_Ready [0x88b6]
    Bridge->>Pi: Peer_Cert -> TA registerPeerRsu (K_rsu) -> Peer_Cert_Ack
    Note over Sched: LF_ON_SIMULATION_START -> executionResumed() resets t=0 wall base

    Note over Sched,TA: t >= 0 — 1.0x real-time discrete event loop
    Bridge->>Pi: Clock_Anchor(simTime_ns) [0x88b6]
    Note over Pi: wallRef = steady_clock::now(), simRefNs = simTime_ns

    Veh->>Bridge: PTP (over 5G NR UDP/IP)
    Bridge->>Pi: PTP [0x88b5]
    Pi->>Bridge: PTP_Sync(t1 = simRefNs + steady_elapsed) [0x88b5]
    Note over Bridge: mHilPollMsg (every 1 ms) drains socket -> sendRadio()
    Bridge->>Veh: PTP_Sync(t1) -> Veh records t2, sends PTP_Delay_Request(t3)
    Bridge->>Pi: PTP_Delay_Request [0x88b5]
    Pi->>Bridge: PTP_Delay_Response(t4) [0x88b5]
    Bridge->>Veh: PTP_Delay_Response(t4) -> Veh adjusts mClockOffset

    Veh->>Bridge: Secure_Data (10 Hz, Timing = tx_ns)
    Bridge->>Pi: Secure_Data [0x88b5]
    Pi->>TA: TA_GATEWAY_CMD_SECURE_MARSHAL_OT_TO_IT (~3.9 ms)
    TA-->>Pi: IT HTTP/AES-GCM SmartData
    Pi->>Bridge: Data_Fragment (IT) [0x88b6]
    Note over Bridge: pollHil() picks up reply -> BackhaulBroker::postToCloud()
```

### 3.1 Real-Time Scheduler (`omnetpp::cRealTimeScheduler`)
In HIL configurations (`HIL_RPi3_QuadRsu*`), [`artery-sim/run-sim.sh`](../artery-sim/run-sim.sh#L248-L251) passes:
```bash
--scheduler-class=omnetpp::cRealTimeScheduler
```
Instead of advancing `simTime()` immediately to the next event in the FES, `cRealTimeScheduler` sleeps until the host's wall-clock elapsed time reaches that event's timestamp. Thus `simTime()` advances at **`1.0×` real time** (`simsec/sec ≈ 1.0`, so an `85 s` simulation runs for `85 s` of wall-clock time).

### 3.2 Pre-`t = 0` Initialization Isolation (`HilSchedulerSync`)
Before `t = 0` starts, all slow one-time RPi3 TrustZone provisioning (`Session_Hello`/`Session_Ack`, Cloud certificate pinning + pre-warming 4 P-256 Cloud sessions, and `Peer_Cert` pairwise `K_rsu` derivation across all 4 RSUs) completes synchronously inside `TeeRsuService::initHil()` and `syncHilPeers()` ([`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc#L175-L266)).

Because those blocking handshakes take several seconds of wall-clock time, `HilSchedulerSync` ([`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc#L27-L47)) hooks OMNeT++'s `LF_POST_NETWORK_INITIALIZE` and `LF_ON_SIMULATION_START` lifecycle events and calls `sched->executionResumed()`, re-anchoring `cRealTimeScheduler`'s wall-clock origin to `t = 0` so the simulation does not try to "catch up" for initialization time.

### 3.3 1 ms Non-Blocking Polling (`mHilPollMsg` / `pollHil()`)
In HIL mode, each `TeeRsuService` opens two `AF_PACKET` / `SOCK_RAW` sockets (`0x88b5` radio and `0x88b6` backhaul via [`RawSocket`](../src/net/RawSocket.cpp)) and schedules a repeating **`1 ms` self-message (`mHilPollMsg`)** ([`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc#L230-L231), [`handleMessage()`](../src/sim/TeeRsuService.cc#L459-L465)):

- **Simulation → RPi3 (Outbound)**: Immediate. As soon as a 5G NR packet or backhaul message arrives at `TeeRsuService`, it is written straight to the raw Ethernet socket.
- **RPi3 → Simulation (Inbound)**: Every `1 ms` of `simTime()` (≈ `1 ms` real time), `pollHil()` ([`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc#L529-L560)) performs a non-blocking `drain()` on both sockets and injects any received frames into OMNeT++ at the current `simTime()`.

**Consequence**: Any real execution time spent on the Raspberry Pi 3 — Ethernet wire propagation, Linux kernel scheduling, OP-TEE SMC world switch, TrustZone AES/Ascon/Poly1305/ECDH, or Secure Storage flash I/O — **naturally elapses on `simTime()`** before `pollHil()` injects the reply back into the 5G NR network. The only quantization introduced by the bridge is `0–1 ms` (mean `0.5 ms`) of poll alignment.

### 3.4 Simulation-to-Hardware Clock Anchoring (`Clock_Anchor`)
To align the Raspberry Pi 3 RSUs with OMNeT++'s `0..85 s` timeline (the HIL equivalent of GPS/NTP synchronization between RSUs and the ESA in a real deployment):

1. **Host side (`maybeSyncHilClock()` & `onRadioRx()`, [`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc))**:
   - `rsu[0]` transmits `FrameKind::Clock_Anchor` carrying `simTime().inUnit(SIMTIME_NS)` over the shared `0x88b6` backhaul bus:
     - Once at simulation start;
     - On a steady **`100 ms` wall-clock heartbeat** (or immediately whenever `wallDelta >= 50 ms` and `|wallDelta - simDelta| > 20 ms`), ensuring an RSU waking up from a blocking ~1–3 s OP-TEE ECDH call never drains a stale anchor;
     - Immediately before every `Activation_Token` (`onBackhaul()`) and before time-sensitive OT frames (`PTP`, `PTP_Delay_Request`, `Auth_Request`, `Forwarding_Request` in `onRadioRx()`), guaranteeing `< 5 ms` anchor freshness right before TA OTP verification.
2. **RPi3 side ([`src/gateway/rsu_node.cpp`](../src/gateway/rsu_node.cpp#L38-L49), [`L117-L122`](../src/gateway/rsu_node.cpp#L117-L122))**:
   - Each of the 4 `/root/app rsu` processes receives the broadcast `Clock_Anchor` and stores:
     ```cpp
     wallRef = std::chrono::steady_clock::now();
     simRefNs = *simNs;
     clockAnchored = true;
     ```
   - Whenever `PacketManager::now()` is queried (for PTP timestamps, `[t_0, t_f]` checks, OTP slot verification, or handover TTL), it computes:
     $$t_{\text{RSU}} = \text{simRefNs} + (\text{steady\_clock::now()} - \text{wallRef})$$
   - Using `std::chrono::steady_clock` guarantees monotonicity (immune to NTP jumps) and tracks `cRealTimeScheduler` at `1.0×` real time with sub-millisecond drift between anchors.

---

## 4. Protocol-Level Clock Synchronization: IEEE 1588 PTP

Even though `Clock_Anchor` aligns the **IT domain** (ESA ↔ RPi3 RSUs), the **vehicle (OT domain)** is an independent node with its own `mClockOffset` (which can be deliberately skewed via the `clockOffset` parameter in `omnetpp.ini` or `+0.25 s` in Scenario 1 of `selftest.cpp`).

Therefore, every bootstrap (and every re-bootstrap in Baseline 1) runs the full 4-message **IEEE 1588 PTP** handshake **end-to-end over 5G NR and physical Ethernet (`0x88b5`)**:

1. **Vehicle → RSU (`PTP`)**: Vehicle initiates synchronization ([`BootstrapClient.cpp`](../src/protocol/BootstrapClient.cpp#L95)).
2. **RSU → Vehicle (`PTP_Sync(t₁)`)**: Physical RPi3 stamps $t_1 = \text{now()}$ ([`packet_manager.cpp`](../src/gateway/packet_manager.cpp#L120-L128)) and sends it back over `0x88b5` → `pollHil()` → 5G NR; Vehicle stamps local arrival $t_2$.
3. **Vehicle → RSU (`PTP_Delay_Request`)**: Vehicle records local send time $t_3$ ([`BootstrapClient.cpp`](../src/protocol/BootstrapClient.cpp#L98-L116)) and transmits over 5G NR → Ethernet.
4. **RSU → Vehicle (`PTP_Delay_Response(t₄)`)**: Physical RPi3 stamps arrival $t_4 = \text{now()}$ ([`packet_manager.cpp`](../src/gateway/packet_manager.cpp#L129-L137)) and replies over Ethernet → `pollHil()` → 5G NR.
5. **Offset & Delay Calculation (`correctClock()`, [`BootstrapClient.cpp`](../src/protocol/BootstrapClient.cpp#L118-L127))**:
   $$\text{delay} = \frac{(t_2 - t_1) + (t_4 - t_3)}{2}, \qquad \text{offset} = \frac{(t_2 - t_1) - (t_4 - t_3)}{2}$$
   Vehicle applies `mSession.adjustClock(offset)` (`mClockOffset -= offset`).

### How Discrete Simulation + Ethernet Affects PTP
- Both the host (`cRealTimeScheduler`) and the RPi3 (`steady_clock`) tick at `1.0×` wall clock, so clock rate skew over an `85 s` run is negligible (< `1 ms`).
- The measured PTP `delay` includes real **5G NR UL/DL latency + Ethernet propagation + RPi3 OS scheduling + `0–1 ms` `pollHil()` quantization** (~`6–10 ms` round-trip).
- Any asymmetry between uplink (immediate socket send) and downlink (`0–1 ms` `pollHil()` wait) introduces at most **`~1–2 ms`** of residual clock error — which is **250× smaller** than the `500 ms` OTP slot width (`kOtpTimeStep = 0.5 s`).

---

## 5. Cryptographic Time Windows & Inside-TEE Compensation

Once clocks are aligned, five temporal rules inside the OP-TEE TA ([`src/ta/gateway_session.cpp`](../src/ta/gateway_session.cpp)) govern protocol security:

### 5.1 Slotted OTPs (`kOtpTimeStep = 0.5 s`, `kOtpWindow = 1`)
- Time is quantized into discrete `0.5 s` slots ([`include/common/Traits.h`](../include/common/Traits.h#L40-L41), [`src/ta/gateway_session.cpp`](../src/ta/gateway_session.cpp#L33-L43)):
  $$t_{\text{slot}} = \left\lfloor \frac{t_{\text{ns}} / 10^9}{0.5} \right\rfloor$$
- Every OTP/MAC (`Auth_Request`, `Auth_Granted`, `Active_01`, `Secure_Data`, `Handover_Predict`, `Forwarding_Request`, `Forwarding_Granted`) is verified across a **3-slot tolerance window** `[t_now - 1, t_now, t_now + 1]` (up to `±500 ms`–`1000 ms` depending on slot phase).
- If a packet queues behind a stall longer than ~`1 s`, its slot falls outside `t_now ± 1` and the TA legitimately refuses it (`GW_IGNORED`).

### 5.2 Operator Activation Window (`[t_0, t_f]`, `kActivationWindow = 5.0 s`)
- During Phase A, `HumanOperator` sets `[t_0, t_f] = [now, now + 5.0 s]` ([`Traits.h`](../include/common/Traits.h#L32), [`VehicleTeeService.cc`](../src/sim/VehicleTeeService.cc#L339)).
- Inside the TA, `Auth_Request` is only matched against pending `Activation_Token`s satisfying `t_0 <= now <= t_f`.
- Tokens with `now > t_f` are purged and their `Auth_d` is permanently added to the compromised exclusion blocklist (`purgeExpiredActivations`).

### 5.3 Inside-TA `saveState()` Elapsed-Time Compensation (`TEE_GetSystemTime`)
On the physical Raspberry Pi 3, sealing active session state to OP-TEE Secure Storage (`saveState()`, RPMB/REE-FS write) takes **`~220–250 ms`**. During `authGranted()` and `forwardingGranted()`, the Normal World passed `now` at TA entry — *before* `saveState()` ran. If `now` sat near the end of a `0.5 s` slot, computing the reply's fresh `OTP_dt` using the entry `now` could already be stale by the time `Auth_Granted` or `Forwarding_Granted` reached the vehicle!

To prevent this, both `authGranted()` ([`src/ta/gateway_session.cpp`](../src/ta/gateway_session.cpp#L461-L585)) and `forwardingGranted()` ([`L734`](../src/ta/gateway_session.cpp#L734)) measure actual Secure-World elapsed time using `ta_crypto::monotonicTimeMs()` (backed by **`TEE_GetSystemTime()`** in OP-TEE):
```cpp
const uint64_t taStartMs = ta_crypto::monotonicTimeMs();
// ... verify request & run saveState() (~220 ms on RPi3) ...
const uint64_t taEndMs = ta_crypto::monotonicTimeMs();
const uint64_t elapsedNs = (taEndMs >= taStartMs) ? (taEndMs - taStartMs) * 1000000ULL : 0ULL;
const uint64_t tReply = otpSlot(now + elapsedNs);
```
This ensures the reply's fresh `OTP_dt` is stamped at the **actual post-`saveState()` send time**.

### 5.4 Volatile Handover Slot $t_i$, Pending TTL & DoS Rate Window
- **Volatile `authTime` ($t_i$)**: The OTP slot at which a vehicle authenticated (`Auth_Request` or `Forwarding_Request`) is kept strictly in TA RAM (zeroed on Secure Storage flash) and used to derive the Secrecy Forwarding token $\tau_{i+2} = \text{MAC}(K_{dg}, t_i, m)$. Both the vehicle (`mLastAuthSlot`) and the serving RSU TA (`active.authTime`) must agree on $t_i$ for the next handover to succeed.
- **Pending Handover TTL**: `kHandoverPendingTtlNs = 30 s` ([`gateway_session.cpp`](../src/ta/gateway_session.cpp#L15)) bounds how long a pre-fetched or flooded `Forwarding_Notice` stays valid in `mHandovers` before `purgeExpiredHandovers()` cleanses and erases it.
- **DoS Rate-Limit Window**: `kForwardingRateWindowNs = 1 s` (`kMaxForwardingReqsPerSec = 5`, [`gateway_session.cpp`](../src/ta/gateway_session.cpp#L17-L18)) throttles `Forwarding_Request` floods per sender.

### 5.5 RPi3 Hardware Concurrency & Cloud Session Pre-Warming
Because `0.5 s` OTP slots leave little room for multi-second stalls on a Cortex-A53:
- **Multi-Instance TA (`TA_FLAG_EXEC_DDR`, [`include/ta/user_ta_header_defines.h`](../include/ta/user_ta_header_defines.h))**: Each of the 4 RSU processes gets its own TA instance running concurrently across the Raspberry Pi 3's 4 Cortex-A53 cores — eliminating the `~1.1 s` cross-RSU serialization stall that occurred when a single-instance TA blocked `rsu[0]`'s `marshal()` calls while `rsu[1]` ran a `~900 ms` P-256 handover ECDH.
- **Pre-Warmed Cloud Session Pool (`kCloudSessionPreload = 3`, [`src/ta/gateway_session.cpp`](../src/ta/gateway_session.cpp#L19))**: Each RSU pre-derives 4 ephemeral P-256 Cloud sessions (`400` packets/RSU) during pre-`t = 0` initialization, eliminating the `~1.6 s` on-demand ECDH rotation stall every `kMessagesPerSession = 100` packets and achieving **`100.00%` PDR / `0` refused packets** on physical RPi3 hardware.

---

## 6. Mobility, Prediction, and Handover Timing Across Modes

- **SUMO Mobility & Telemetry**: SUMO advances vehicle `node[0]` at `20 m/s` along the 400 m × 400 m Manhattan Grid (`sim-time-limit = 85 s`). `VehicleTeeService` ticks every **`dataInterval = 100 ms` (10 Hz)**, updating kinematics from TraCI, evaluating prediction/handover, and sending `Secure_Data`.
- **5G NR & Backhaul Latencies**: Simu5G 5G NR (`3.5 GHz` n78, $\mu = 1$ / `30 kHz` SCS) models `handoverLatency = 50 ms` for X2 gNodeB handovers and `broadcastMessageInterval = 0.2 s`; `BackhaulBroker` adds `latency = 20 ms` on IT/RSU-to-RSU links; `Reassembler` drops incomplete multi-fragment frames after `kReassemblyTimeout = 2 s`.
- **Per-Mode Handover Timing**:
  - **Full Protocol (`secrecy_forwarding` + CTRA)**: `CtraPredictor` integrates $X = [x, y, v, \psi, a, \omega]^T$ over `predictionHorizon = 8.0 s` (`predictionStep = 0.1 s`), firing `Handover_Predict` **`2900 ms` ahead** of the `160 m` handover zone so the target RSU's `~900 ms` TrustZone ECDH finishes well off the critical path (yielding `~227–310 ms` handover delay on RPi3 — essentially `saveState()` + 5G NR RTT).
  - **Baseline 1 (`rebootstrap`)**: Tears down the current session at `dTarget <= 160 m`, waits `100 ms` for Phase A `Activation_Token` delivery, then runs full PTP + ECDH + Auth + Active_01 (`~1923 ms` handover delay, `~2180 ms` HIT blackout).
  - **Baseline 2 (`reactive_secrecy_forwarding`)**: Sends `Handover_Predict` at `dTarget <= 160 m`, sends Attempt #1 `Forwarding_Request` after `40 ms`, and retries every **`1400 ms`** ([`VehicleTeeService.cc`](../src/sim/VehicleTeeService.cc#L404-L408)). The `1400 ms` cadence strictly exceeds `~900 ms` (target ECDH) + `~220 ms` (`saveState()`) + RTT, guaranteeing a retry never overwrites `mPending->slot` while an earlier accepted `Forwarding_Granted` is in flight (which would desynchronize volatile $t_i$ for the next handover).
  - **Baseline 3 (`flooding_secrecy_forwarding`)**: Floods all $N - 1 = 3$ neighbor RSUs upon exiting the serving RSU's `160 m` boundary moving outward (`~7700 ms` lead time, well above `~900 ms` ECDH and below the `30 s` TA TTL).

---

## 7. End-to-End Latency, Jitter & HIT Measurement

All latency metrics in [`BackhaulBroker::postToCloud()`](../src/sim/BackhaulBroker.cc#L473-L532) are computed in OMNeT++ `simTime()` nanoseconds without adding any extra wire headers:

1. **Transmit Timestamp ($t_{\text{tx}}$)**: Embedded by the vehicle inside the `SmartData` JSON `"Timing"` field (`SimTime::now().ns()`), decrypted by the Cloud sink.
2. **RSU Radio Arrival ($t_{\text{rsu}}$)**: Recorded by `TeeRsuService` when the 5G NR UDP packet arrives at the RSU (`recordRsuSecureDataRx`), *before* forwarding over Ethernet to the Pi.
3. **Cloud Arrival ($t_{\text{cloud}}$)**: Recorded by `BackhaulBroker::postToCloud()` when the marshaled IT packet arrives back from the Pi (via `pollHil()`).

From these three timestamps per packet:
- **5G NR Uplink Latency**: $t_{\text{rsu}} - t_{\text{tx}}$ (`~5.2–5.6 ms` mean)
- **RSU OP-TEE + Ethernet Turnaround**: $t_{\text{cloud}} - t_{\text{rsu}}$ (`~3.8–4.2 ms` mean on RPi3, vs. `0.00 ms` sim-time in `HOST_SIM`)
- **End-to-End Latency**: $t_{\text{cloud}} - t_{\text{tx}}$ (`~9.0–9.5 ms` mean on RPi3)
- **RFC 3550 Jitter (IPDV)**: $|\text{E2E}_k - \text{E2E}_{k-1}|$
- **Handover Interruption Time (HIT)**: $t_{\text{cloud}}(\text{first pkt from } G_{i+2}) - t_{\text{cloud}}(\text{last pkt from } G_{i+1})$ (`~100 ms` — the exact 10 Hz packet period — for Secrecy Forwarding modes, vs. `~2180 ms` for Baseline 1 re-bootstrap).

---

## 8. Quick Reference of Temporal Constants

| Constant / Parameter | Value | Location | Purpose |
|---|---|---|---|
| `cRealTimeScheduler` | `1.0×` wall clock | [`artery-sim/run-sim.sh`](../artery-sim/run-sim.sh#L250) | Paces OMNeT++ discrete events to real time in HIL |
| `mHilPollMsg` interval | `1 ms` | [`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc#L231) | Drains raw Ethernet `0x88b5`/`0x88b6` frames into OMNeT++ |
| `Clock_Anchor` drift / rate | `> 20 ms` / `>= 50 ms` | [`src/sim/TeeRsuService.cc`](../src/sim/TeeRsuService.cc#L508) | Keeps RPi3 `steady_clock` anchored to `simTime()` |
| `kOtpTimeStep` / `kOtpWindow` | `0.5 s` / `±1` slot | [`include/common/Traits.h`](../include/common/Traits.h#L40-L41) | Slotted OTP quantization and 3-slot tolerance window |
| `kActivationWindow` | `5.0 s` | [`include/common/Traits.h`](../include/common/Traits.h#L32) | Operator `[t_0, t_f]` bootstrap validity window |
| `kHandoverPendingTtlNs` | `30 s` | [`src/ta/gateway_session.cpp`](../src/ta/gateway_session.cpp#L15) | Expiration TTL for pre-fetched/flooded `Forwarding_Notice` |
| `kForwardingRateWindowNs` | `1 s` (`<= 5` req/s) | [`src/ta/gateway_session.cpp`](../src/ta/gateway_session.cpp#L17-L18) | Per-sender `Forwarding_Request` DoS rate-limit window |
| `dataInterval` | `100 ms` (`10 Hz`) | [`src/sim/VehicleTeeService.ned`](../src/sim/VehicleTeeService.ned#L28) | `Secure_Data` telemetry & kinematics update period |
| `predictionHorizon` / `Step` | `8.0 s` / `0.1 s` | [`src/sim/VehicleTeeService.ned`](../src/sim/VehicleTeeService.ned#L32-L33) | CTRA kinematic lookahead (`~2900 ms` pre-fetch lead) |
| Reactive retry cadence | `40 ms` then `1400 ms` | [`src/sim/VehicleTeeService.cc`](../src/sim/VehicleTeeService.cc#L407) | Prevents `mPending->slot` overwrite during RPi3 ECDH + `saveState()` |
| Backhaul `latency` | `20 ms` | [`artery-sim/scenario/omnetpp.ini`](../artery-sim/scenario/omnetpp.ini) | Simulated IT/RSU-to-RSU backhaul propagation delay |
| 5G NR `handoverLatency` | `50 ms` | [`artery-sim/scenario/omnetpp.ini`](../artery-sim/scenario/omnetpp.ini) | Simu5G X2 gNodeB radio handover execution latency |
| `kReassemblyTimeout` | `2 s` | [`include/net/Link.h`](../include/net/Link.h) | Raw Ethernet multi-fragment reassembly timeout |

