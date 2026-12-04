# V2X Secrecy Forwarding Protocol Specification

**Source Paper:** *A V2X Secrecy Forwarding Protocol for Intelligent Transport Systems*  
**Authors:** Thiago A. Bewiahn, Antônio A. Fröhlich (2025 IEEE 29th International Symposium on Distributed Simulation and Real Time Applications — DS-RT)

> **Purpose of this Document:** This file defines the theoretical specification of the V2X Secrecy Forwarding (handover) Protocol, its cryptographic primitives, exact byte layouts, state transitions, pre-computation rules, and security invariants.

---

## 1. System Architecture & Entities

The protocol enables low-latency, seamless authentication handover (roaming) for vehicles moving across Roadside Units (RSUs / Gateways) in Intelligent Transport Systems (ITS / V2X).

1. **Vehicle ($V$):** A roaming node equipped with an ECU. Possesses a factory-defined serial number ($UUID_d$), firmware signature ($fw_d$), an ECDH key pair (public key $Y_V$, private key), and a synchronized clock (via PTP).
2. **Current / Previous Gateway — RSU ($G_{i+1}$):** The RSU to which $V$ is currently authenticated. Maintains a **lookup table** mapping each authenticated vehicle's identity (e.g., public key $Y_V$) to its last authentication / `Forwarding Granted` timestamp ($t_i$).
3. **Target / Next Gateway — RSU ($G_{i+2}$):** A neighboring RSU along the vehicle's potential trajectory. Communicates with $G_{i+1}$ over a **Secure Channel** (backhaul) and with $V$ over a **Non-secure Wireless V2X Channel** (e.g., IEEE 802.11p / 5G).
4. **Certificate Authority (CA) / Root CA (RCA):** Pre-authenticates all RSUs prior to vehicle bootstrapping.

---

## 2. Prerequisites (Initial Bootstrapping Context)

Before secrecy forwarding begins, the vehicle completes the initial bootstrapping protocol (Fröhlich et al. [6], summarized in Section III of this paper) with an initial RSU ($G_i$):

1. **Clock Sync:** Vehicle synchronizes its clock with the RSU using **PTP**.
2. **ECDH Key Exchange:** Vehicle sends $Y_V$, RSU replies with $Y_{G_i}$, and both compute $K_{dh}$.
3. **Device Identity & Auth:**
   - $Id_d = \text{SHA256}(UUID_d + \text{SHA256}(fw_d))$
   - $auth_d = \text{AES}(Id_d, Id_d)$
   - $OTP_{d_t} = \text{Poly1305}(K_{dh}, auth_d \oplus t, m)$
4. **Bootstrap Completion (`Auth Granted`):** Vehicle validates $auth_{eg} = \text{AES}(Id_d, CY_e)$ and saves:
   - The ECDH master secret ($K_{dh}$)
   - The current RSU's group key ($K_{G_i}$) for encrypting/decrypting V2X (e.g., CAM) messages
   - The public key(s) of the **next gateway(s)** ($Y_{G_{i+1}}$) to prepare for roaming.

---

## 3. Cryptographic Primitives & Algorithms

| Function | Algorithm Specified in Paper | Size / Parameters |
| :--- | :--- | :--- |
| **Key Agreement** | ECDH | Public key $Y_{dh}$ = **32 bytes** (two 16-byte elliptic curve coordinates). |
| **Symmetric Encryption** | AES-128 | 16-byte key ($KT_i$ for handover, $K_{G_i}$ for group CAM traffic). |
| **MAC / Token / KDF** | $\text{Poly1305}_{\text{AES}}$ | 16-byte key, 16-byte OTP output. |
| **Hashing** | SHA-256 | 32-byte digest ($auth_i$). |
| **Clock Sync** | PTP | Required for timestamp freshness ($t_i$, $t_c$). |
| **V2X Stack / Lower Layers** | ETSI C-ITS (Vanetza) | 72-byte lower-layer header; security messages have higher priority than CAMs. |

---

## 4. Data Dictionary & Cryptographic Formulas

| Symbol | Name | Definition / Formula | Notes |
| :--- | :--- | :--- | :--- |
| $Y_V$ | Vehicle Public Key | Vehicle's ECDH public key (32 bytes) | Used as vehicle identity in RSU lookup table and forwarded in `Forwarding Notice`. |
| $Y_{G_{i+2}}$ | Next RSU Public Key | Target RSU's ECDH public key (32 bytes) | Delivered to $V$ inside the previous `Auth Granted` or `Forwarding Granted` message. |
| $t_i$ | Previous Auth Timestamp | Timestamp of last completed authentication (`Auth Request` / previous `Forwarding Request` / `Forwarding Granted`) | Resolution is set according to the worst-case one-way delay of `Forwarding Granted`. Stored temporarily in RSU lookup table; **never transmitted**. |
| $t_c$ | Current Timestamp | Current synchronized timestamp at handover | Used for freshness in $OTP$ and $OTP'$ to prevent replay attacks. |
| $K_{dh_i}$ | Pairwise ECDH Secret | ECDH shared secret between $V$ and $G_{i+2}$ | Computed by both $V$ (using $Y_{G_{i+2}}$ and $V$'s private key) and $G_{i+2}$ (using $Y_V$ and $G_{i+2}$'s private key). |
| $\tau_{i+1}$ / $\tau_{i+2}$ | Forwarding Token | $$\tau_{i+1} = \text{Poly1305}_{\text{AES}}(Id_d, t_i)$$ | *(Eq. 2)* Derived independently by $V$ and $G_{i+1}$ to forward trust to the next RSU. |
| $KT_i$ | Ephemeral Session Key | $$KT_i = \text{Poly1305}_{\text{AES}}(K_{dh_i}, K_{dh_i} \oplus \tau)$$ | *(Eq. 3)* 16-byte ephemeral AES-128 key derived by both $V$ and $G_{i+2}$ using $K_{dh_i}$ and $\tau_{i+2}$. |
| $auth_{i+2}$ | Vehicle Auth Token | $$auth_{i+2} = \text{SHA256}(\tau_{i+2})$$ | 32-byte token sent in `Forwarding Request`. |
| $auth'_{i+2}$ | Gateway Auth Token | Gateway-side authentication token (32 bytes) | Sent encrypted inside `Forwarding Granted` so $V$ can authenticate $G_{i+2}$. |
| $OTP$ / $OTP'$ | One-Time Password (MAC) | 16-byte $\text{Poly1305}_{\text{AES}}$ MAC | Uses $KT_i$ and current timestamp $t_c$ over the entire packet (120 B for Request, 264 B for Granted). |
| $K_{G_{i+2}}$ | Next RSU Group Key | 16-byte AES-128 symmetric key | Single-group-per-RSU key for encrypting/decrypting V2X (CAM) traffic after handover. |

---

## 5. Step-by-Step Protocol Execution Flow

The flow below maps directly to **Figure 1** and **Section IV** of the paper (illustrating a handover from $G_{i+1}$ to $G_{i+2}$).

### Step 0: Pre-Handover State
- $V$ is currently authenticated with $G_{i+1}$ and has already received $Y_{G_{i+2}}$ (or a list of up to $n$ candidate next-RSU public keys) inside the previous `Auth Granted` or `Forwarding Granted` message.
- Both $G_{i+1}$ and $V$ know the timestamp $t_i$ from the previous authentication.

### Step 1: Forwarding Notice (`G_{i+1} -> G_{i+2}`)
- **Channel:** **Secure Channel** (inter-RSU backhaul).
- **Action ($G_{i+1}$):**
  1. Looks up $V$'s identity ($Y_V$) and previous timestamp ($t_i$) in its local lookup table.
  2. Computes the forwarding token $\tau_{i+2}$ using Eq. (2).
  3. Sends `Forwarding Notice` to $G_{i+2}$.
     - *Multi-RSU Roaming:* If a tracking algorithm cannot determine a single next RSU, $G_{i+1}$ sends `Forwarding Notice` to **multiple** candidate RSUs (at most 4 in the paper's scenario).
- **Message:** `Forwarding_Notice(Y_V, tau_{i+2})`
- **Pre-Computation ($G_{i+2}$, latency optimization):**
  1. Upon receiving `Forwarding Notice`, $G_{i+2}$ immediately pre-computes:
     - Pairwise ECDH shared key $K_{dh_i}$ (from $Y_V$ and $G_{i+2}$'s private key).
     - Ephemeral key $KT_i = \text{Poly1305}_{\text{AES}}(K_{dh_i}, K_{dh_i} \oplus \tau_{i+2})$ (Eq. 3).
     - Expected vehicle token $auth_{i+2} = \text{SHA256}(\tau_{i+2})$.
  2. Stores the pending handover state for $V$ before $V$ enters $G_{i+2}$'s coverage area.

### Step 2: Forwarding Request (`V -> G_{i+2}`)
- **Channel:** **Non-secure Channel** (wireless V2X).
- **Pre-Computation / Action ($V$):**
  1. Computes (or uses pre-computed) ECDH shared key $K_{dh_i}$ (from $Y_{G_{i+2}}$ and $V$'s private key), $\tau_{i+2}$ (Eq. 2), $KT_i$ (Eq. 3), and $auth_{i+2} = \text{SHA256}(\tau_{i+2})$.
  2. Generates $OTP$ using $KT_i$ and the current timestamp $t_c$ via $\text{Poly1305}_{\text{AES}}$ over the full packet (120 bytes).
  3. Sends `Forwarding Request` to $G_{i+2}$ (or to **each** candidate RSU if multiple $Y_G$ were received).
- **Message:** `Forwarding_Request(auth_{i+2}, OTP)`
- **Verification ($G_{i+2}$):**
  1. Looks up pending handover entry matching $auth_{i+2}$.
  2. Verifies $auth_{i+2} == \text{SHA256}(\tau_{i+2})$.
  3. Verifies $OTP$ using $KT_i$ and the current timestamp window around $t_c$.
  4. **On Failure / Outdated Timestamp / Duplicate:** Reject/drop request.
  5. **On Success:** Proceed to Step 3.

### Step 3: Forwarding Granted (`G_{i+2} -> V`)
- **Channel:** **Non-secure Channel** (wireless V2X), **encrypted with $KT_i$ (AES-128)**.
- **Action ($G_{i+2}$):**
  1. Prepares the payload:
     - $Y_{G_{i+3}}$: Public key(s) of the next candidate RSU(s) ($n$ keys).
     - $auth'_{i+2}$: Token allowing $V$ to authenticate $G_{i+2}$.
     - $K_{G_{i+2}}$: $G_{i+2}$'s group symmetric key.
     - $OTP'$: Freshness MAC computed with $\text{Poly1305}_{\text{AES}}$ over the entire message (264 bytes for $n=4$) using $KT_i$ and current timestamp.
  2. Encrypts the payload fields using AES-128 with key $KT_i$.
  3. Sends `Forwarding Granted` to $V$.
  4. Records $V$'s identity ($Y_V$) and the handover timestamp in its lookup table.
  5. Proactively triggers Step 1 (`Forwarding Notice`) to the next RSU(s) $G_{i+3}$.
- **Message:** `Forwarding_Granted({Y_{G_{i+3}}, auth'_{i+2}, K_{G_{i+2}}, OTP'}_{KT_i})`
- **Verification & Update ($V$):**
  1. Decrypts payload using AES-128 with $KT_i$.
  2. Verifies $OTP'$ (freshness / replay check) and $auth'_{i+2}$ (gateway authenticity).
  3. **On Match:**
     - Adopts $K_{G_{i+2}}$ as the active group key for encrypting/decrypting V2X (CAM) messages.
     - Stores $Y_{G_{i+3}}$ (list of next candidate RSU public keys).
     - Updates stored handover timestamp for the next $\tau$ derivation.
     - Pre-computes ECDH shared key(s), $\tau_{i+3}$, and $auth_{i+3}$ for the next handover.

---

## 6. Wire Format & Exact Message Sizes (Table II & Section V.C)

An implementation targeting the paper's ETSI C-ITS (Vanetza) profile has the following exact size budget:

| Message | Formula | Field Breakdown | Total Size | Cryptographic Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **`Forwarding Request`** | $\|auth_i\| + \|OTP\| + \text{Header}$ | $32 + 16 + 72$ | **120 bytes** | $\text{Poly1305}_{\text{AES}}$ over entire 120 bytes. |
| **`Forwarding Granted`** | $n \times \|Y_{dh}\| + \|auth_i\| + \|OTP\| + \|K_{G_i}\| + \text{Header}$ | $32n + 32 + 16 + 16 + 72$ | **$32n + 136$ bytes**<br>(**264 bytes** for $n = 4$) | **AES-128** encrypts/decrypts the $32n + 64$ bytes of payload (192 B for $n=4$).<br>**$\text{Poly1305}_{\text{AES}}$** covers the entire 264-byte message. |

---

## 7. Security Requirements & DoS Mitigations (Section V.A)

The implementation must uphold the five security conjectures analyzed in the paper:

1. **Mutual Authentication (Conjecture 1):**
   - $G_{i+2}$ verifies $V$ via $auth_{i+2}$ and $OTP$.
   - $V$ verifies $G_{i+2}$ via decrypted $auth'_{i+2}$ and $OTP'$.
2. **Replay Resistance (Conjecture 2):**
   - $OTP$ and $OTP'$ must bind to the **current timestamp** $t_c$.
   - $\tau_{i+2}$ must bind to the **previous handover timestamp** $t_i$.
   - Outdated or duplicate requests must be rejected.
3. **MITM Resistance (Conjecture 3):**
   - Private keys are never exposed; pairwise $K_{dh_i}$ is derived via ECDH using CA-certified RSU keys and vehicle keys.
4. **DoS Resistance (Conjecture 4):**
   - Because multi-RSU roaming allows a vehicle to send `Forwarding Request` to multiple gateways, the RSU should enforce:
     1. Rate-limiting `Forwarding Request` messages per vehicle.
     2. Bounding the number of `Forwarding Notice` messages per vehicle (e.g., max $n = 4$).
     3. Timestamp-based rejection of outdated or duplicate requests.
5. **Forward Secrecy (Conjecture 5):**
   - Each handover must derive a **unique ephemeral key $KT_i$** from a fresh timestamp-dependent $\tau$ and fresh pairwise ECDH computation.
   - Handover timestamps $t_i$ must **never be transmitted** over the air and must be stored only temporarily.

