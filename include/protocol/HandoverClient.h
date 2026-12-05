#ifndef PROTOCOL_HANDOVERCLIENT_H_
#define PROTOCOL_HANDOVERCLIENT_H_

// Vehicle-side RSU-to-RSU Secrecy Forwarding handover & selective CTRA pre-fetch client.
// Completely independent of the initial bootstrap / ESA flow:
//   pre-loaded Y_G_{i+2} -> encrypted Handover_Predict -> Forwarding_Request -> Forwarding_Granted.

#include "Crypto.h"
#include "Handover.h"
#include "VehicleSession.h"
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>

class ProtocolMsg;

struct HandoverResult
{
    std::string vehicle;
    std::string rsu;    // the new target RSU (G_{i+2})
    Bytes kDg;          // K_dh_i promoted as K_dg with the new RSU
    Bytes kG;           // K_G_{i+2}: the new RSU's group key
    Bytes authD;
    double authLatencyMs = 0.0;     // Forwarding_Request -> Forwarding_Granted verified
    double groupKeyLatencyMs = 0.0; // Forwarding_Request -> K_G_{i+2} installed
};

using HandoverCallback = std::function<void(const HandoverResult&)>;
using PrefetchCallback = std::function<void(const std::string& targetRsu)>;

class HandoverClient
{
    public:
        explicit HandoverClient(VehicleSession& session);

        void setPrefetchCallback(PrefetchCallback onPrefetch) { mOnPrefetchReady = std::move(onPrefetch); }
        void setHandoverCallback(HandoverCallback onHandover) { mOnHandoverCompleted = std::move(onHandover); }

        // CTRA predictor: pre-compute keys with targetRsu's pre-loaded Y_G and notify current RSU
        void requestPrediction(const std::string& targetRsu);
        // Baseline 3 (naive flooding): pre-compute keys and notify current RSU for ALL N-1 neighbor RSUs
        size_t requestFloodAllNeighbors();
        // Re-send encrypted Handover_Predict if an OT/backhaul frame may have been lost
        void resendPrediction();
        // Send Forwarding_Request to the pre-computed target RSU
        void requestForwarding();
        // Send Forwarding_Request to a specific previously flooded neighbor RSU
        void requestForwardingTo(const std::string& targetRsu);

        void handleMessage(const ProtocolMsg& msg);

        bool pending() const { return mPending && !mPending->requested; }
        bool inFlight() const { return mPending && mPending->requested; }
        bool hasFlooded() const { return !mFlooded.empty(); }
        bool hasFloodedTarget(const std::string& targetRsu) const { return mFlooded.find(targetRsu) != mFlooded.end(); }
        const std::string& targetRsu() const;

    private:
        void sendEncryptedPredict(const std::string& targetRsu);
        void onForwardingGranted(const ProtocolMsg& received);

        void printStep(const char* step, const ProtocolMsg* received = nullptr) const;
        void printDetail(const std::string& text) const;
        void printCheck(bool ok, const std::string& text) const;

        struct PendingHandover
        {
            std::string target;     // G_{i+2}
            HandoverKeys keys;      // K_dh_i, KT_i, KT_i^32, auth_{i+2}
            bool requested = false; // Forwarding_Request sent
            Block otp{};            // OTP echoed by Forwarding_Granted
            uint64_t slot = 0;      // t_c: becomes mLastAuthSlot on completion
            std::vector<uint64_t> sentSlots; // All t_c slots sent (prevents retry t_i desync)
            simtime_t firstReqSim;
            std::chrono::steady_clock::time_point firstReqWall{};
        };

        VehicleSession& mSession;
        PrefetchCallback mOnPrefetchReady;
        HandoverCallback mOnHandoverCompleted;
        std::optional<PendingHandover> mPending;
        std::map<std::string, PendingHandover> mFlooded;
};

#endif /* PROTOCOL_HANDOVERCLIENT_H_ */

