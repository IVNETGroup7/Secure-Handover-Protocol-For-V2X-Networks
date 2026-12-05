// Include INET 4 / Artery / OMNeT++ headers BEFORE project headers (common/SimTime.h defines global ::SimTime).
#include "artery/application/Middleware.h"
#include "artery/traci/VehicleController.h"
#include <inet/common/ModuleAccess.h>
#include <inet/common/packet/Packet.h>
#include <inet/common/packet/chunk/BytesChunk.h>
#include <inet/mobility/contract/IMobility.h>
#include <inet/networklayer/common/L3AddressResolver.h>
#include <inet/networklayer/contract/IInterfaceTable.h>
#include <inet/networklayer/ipv4/IIpv4RoutingTable.h>
#include <inet/networklayer/ipv4/Ipv4Route.h>
#include <omnetpp.h>

#include "VehicleTeeService.h"
#include "BackhaulBroker.h"
#include "HandoverPayload.h"
#include "MessageType.h"
#include "Trace.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <vector>

Define_Module(VehicleTeeService)

namespace
{
constexpr double kPi = 3.14159265358979323846;
} // namespace

VehicleTeeService::~VehicleTeeService()
{
    unsubscribeNrSignals();
    cancelAndDelete(mStartTimer);
    cancelAndDelete(mBootstrapLaunchTimer);
    cancelAndDelete(mRebootstrapLaunchTimer);
    cancelAndDelete(mReactiveForwardTimer);
    cancelAndDelete(mBootstrapTimeoutTimer);
    cancelAndDelete(mDataTimer);
    cancelAndDelete(mV2vTimer);
    cancelAndDelete(mImpostorTimer);
}

void VehicleTeeService::initialize(int stage)
{
    cSimpleModule::initialize(stage);

    if (stage == inet::INITSTAGE_LOCAL) {
        mName = getParentModule()->getFullName(); // <node>.app[0]
        mLocalPort = par("localPort").intValue();
        mDestPort = par("destPort").intValue();
        mHandoverMode = par("handoverMode").stdstringValue();
        if (mHandoverMode != "secrecy_forwarding" && mHandoverMode != "rebootstrap"
            && mHandoverMode != "reactive_secrecy_forwarding"
            && mHandoverMode != "flooding_secrecy_forwarding") {
            throw omnetpp::cRuntimeError(
                "%s: invalid handoverMode '%s' (expected 'secrecy_forwarding', 'rebootstrap', 'reactive_secrecy_forwarding', or 'flooding_secrecy_forwarding')",
                mName.c_str(), mHandoverMode.c_str());
        }
        mEnableCtra = par("enableCtra").boolValue();
        mPredictionHorizon = par("predictionHorizon").doubleValue();
        mPredictionStep = par("predictionStep").doubleValue();
        mPredictRadius = par("predictRadius").doubleValue();
        mHandoverRadius = par("handoverRadius").doubleValue();
        mRadioDropRate = par("radioDropRate").doubleValue();
        mRadioCorruptRate = par("radioCorruptRate").doubleValue();
        mIsImpostor = par("isImpostor").boolValue();

        mBootstrapDelaySignal = registerSignal("bootstrapDelay");
        mHandoverDelaySignal = registerSignal("handoverE2EDelayMs");
        mPrefetchLeadTimeSignal = registerSignal("prefetchLeadTimeMs");
        mCtraPredictionSignal = registerSignal("ctraPredictions");
        mSecureDataSignal = registerSignal("secureDataSent");
        mNrServingCellSignal = registerSignal("nrServingCellId");
        mNrRadioHandoversSignal = registerSignal("nrRadioHandovers");
    } else if (stage == inet::INITSTAGE_APPLICATION_LAYER) {
        mBroker = dynamic_cast<BackhaulBroker*>(getSimulation()->getSystemModule()->getSubmodule(
            par("backhaulModule").stringValue()));
        if (!mBroker) {
            throw omnetpp::cRuntimeError("%s: no BackhaulBroker '%s' in the network", mName.c_str(),
                par("backhaulModule").stringValue());
        }
        mBroker->otpAlgo();
        mBroker->setHandoverMode(mHandoverMode);

        ensureDefaultCellularRoute();

        mSocket.setOutputGate(gate("socketOut"));
        mSocket.setCallback(this);
        mSocket.bind(mLocalPort);

        discoverRsus();
        subscribeNrSignals();

        mStartTimer = new omnetpp::cMessage("bootstrap");
        mBootstrapLaunchTimer = new omnetpp::cMessage("bootstrapOtLaunch");
        mRebootstrapLaunchTimer = new omnetpp::cMessage("rebootstrapOtLaunch");
        mReactiveForwardTimer = new omnetpp::cMessage("reactiveForwardReq");
        mBootstrapTimeoutTimer = new omnetpp::cMessage("bootstrapTimeout");
        mDataTimer = new omnetpp::cMessage("Secure_Data");
        mV2vTimer = new omnetpp::cMessage("V2V_Data");
        mImpostorTimer = new omnetpp::cMessage("impostorAttack");
        scheduleAt(omnetpp::simTime() + par("startDelay"), mStartTimer);
    }
}

void VehicleTeeService::ensureDefaultCellularRoute()
{
    omnetpp::cModule* host = getParentModule();
    auto* rt = inet::L3AddressResolver().findIpv4RoutingTableOf(host);
    auto* ift = inet::L3AddressResolver().findInterfaceTableOf(host);
    if (!rt || !ift) {
        return;
    }
    inet::NetworkInterface* cellIf = ift->findInterfaceByName("cellular");
    if (!cellIf) {
        return;
    }
    if (!rt->getDefaultRoute()) {
        auto* defaultRoute = new inet::Ipv4Route();
        defaultRoute->setDestination(inet::Ipv4Address::UNSPECIFIED_ADDRESS);
        defaultRoute->setNetmask(inet::Ipv4Address::UNSPECIFIED_ADDRESS);
        defaultRoute->setInterface(cellIf);
        rt->addRoute(defaultRoute);
    }
    cellIf->setBroadcast(false);
}

void VehicleTeeService::discoverRsus()
{
    std::vector<CtraPredictor::RsuCandidate> candidates;
    omnetpp::cModule* sys = getSimulation()->getSystemModule();
    for (int i = 0; ; ++i) {
        omnetpp::cModule* rsu = sys->getSubmodule("rsu", i);
        if (!rsu) {
            break;
        }
        if (omnetpp::cModule* mobMod = rsu->getSubmodule("mobility")) {
            double rx = 0.0;
            double ry = 0.0;
            if (auto* mob = dynamic_cast<inet::IMobility*>(mobMod)) {
                const inet::Coord pos = mob->getCurrentPosition();
                rx = pos.x;
                ry = pos.y;
            } else {
                rx = mobMod->par("initialX").doubleValue();
                ry = mobMod->par("initialY").doubleValue();
            }
            candidates.push_back({ rsu->getFullName(), rx, ry });
        }
    }
    mPredictor.setCandidates(std::move(candidates));
}

void VehicleTeeService::updateKinematics()
{
    omnetpp::cModule* host = getParentModule();
    if (auto* mw = dynamic_cast<artery::Middleware*>(
            findModuleByPath(par("middlewareModule").stringValue()))) {
        if (const auto* vc = mw->getFacilities().get_const_ptr<traci::VehicleController>()) {
            const auto pos = vc->getPosition();
            const double x = pos.x.value();
            const double y = pos.y.value();
            const double v = vc->getSpeed().value();
            // Convert Artery TrueNorth clockwise angle to OMNeT++ Cartesian heading psi (dx/dt = v*cos(psi), dy/dt = v*sin(psi))
            const double psi = vc->getHeading().getTrueNorth().value() - (kPi / 2.0);
            mPredictor.update(x, y, v, psi, std::numeric_limits<double>::quiet_NaN(), omnetpp::simTime().dbl());
            return;
        }
    }

    if (auto* mob = dynamic_cast<inet::IMobility*>(host->getSubmodule("mobility"))) {
        const inet::Coord pos = mob->getCurrentPosition();
        const inet::Coord vel = mob->getCurrentVelocity();
        const double v = std::hypot(vel.x, vel.y);
        const double psi = (v > 1e-4) ? std::atan2(vel.y, vel.x) : mPredictor.state().psi;
        mPredictor.update(pos.x, pos.y, v, psi, std::numeric_limits<double>::quiet_NaN(), omnetpp::simTime().dbl());
    }
}

void VehicleTeeService::subscribeNrSignals()
{
    omnetpp::cModule* host = getParentModule();
    if (host && host->hasPar("nrServingNodeId")) {
        const int initCell = static_cast<int>(host->par("nrServingNodeId").intValue());
        if (initCell > 0) {
            onNrServingCellChanged(initCell);
        }
    }
    if (omnetpp::cModule* nrPhy = findModuleByPath("^.cellularNic.nrPhy")) {
        mNrPhyModule = nrPhy;
        mServingCellSignal = registerSignal("servingCell");
        mAverageCqiDlSignal = registerSignal("averageCqiDl");
        mAverageCqiUlSignal = registerSignal("averageCqiUl");
        mNrPhyModule->subscribe(mServingCellSignal, this);
        mNrPhyModule->subscribe(mAverageCqiDlSignal, this);
        mNrPhyModule->subscribe(mAverageCqiUlSignal, this);
    }
    if (omnetpp::cModule* nrCh = findModuleByPath("^.cellularNic.nrChannelModel[0]")) {
        mNrChannelModule = nrCh;
        mMeasuredSinrDlSignal = registerSignal("measuredSinrDl");
        mMeasuredSinrUlSignal = registerSignal("measuredSinrUl");
        mNrChannelModule->subscribe(mMeasuredSinrDlSignal, this);
        mNrChannelModule->subscribe(mMeasuredSinrUlSignal, this);
    }
}

void VehicleTeeService::unsubscribeNrSignals()
{
    if (mNrPhyModule) {
        for (omnetpp::simsignal_t sig : { mServingCellSignal, mAverageCqiDlSignal, mAverageCqiUlSignal }) {
            if (sig != SIMSIGNAL_NULL && mNrPhyModule->isSubscribed(sig, this)) {
                mNrPhyModule->unsubscribe(sig, this);
            }
        }
    }
    if (mNrChannelModule) {
        for (omnetpp::simsignal_t sig : { mMeasuredSinrDlSignal, mMeasuredSinrUlSignal }) {
            if (sig != SIMSIGNAL_NULL && mNrChannelModule->isSubscribed(sig, this)) {
                mNrChannelModule->unsubscribe(sig, this);
            }
        }
    }
    mNrPhyModule = nullptr;
    mNrChannelModule = nullptr;
}

void VehicleTeeService::receiveSignal(omnetpp::cComponent*, omnetpp::simsignal_t signalID, long value,
    omnetpp::cObject*)
{
    const double nan = std::numeric_limits<double>::quiet_NaN();
    if (signalID == mServingCellSignal) {
        onNrServingCellChanged(static_cast<int>(value));
    } else if (mBroker && signalID == mAverageCqiDlSignal) {
        mBroker->recordNrRadioSample(nan, nan, static_cast<double>(value), nan);
    } else if (mBroker && signalID == mAverageCqiUlSignal) {
        mBroker->recordNrRadioSample(nan, nan, nan, static_cast<double>(value));
    } else if (mBroker && signalID == mMeasuredSinrDlSignal) {
        mBroker->recordNrRadioSample(static_cast<double>(value), nan, nan, nan);
    } else if (mBroker && signalID == mMeasuredSinrUlSignal) {
        mBroker->recordNrRadioSample(nan, static_cast<double>(value), nan, nan);
    }
}

void VehicleTeeService::receiveSignal(omnetpp::cComponent*, omnetpp::simsignal_t signalID, double value,
    omnetpp::cObject*)
{
    if (!mBroker) {
        return;
    }
    const double nan = std::numeric_limits<double>::quiet_NaN();
    if (signalID == mAverageCqiDlSignal) {
        mBroker->recordNrRadioSample(nan, nan, value, nan);
    } else if (signalID == mAverageCqiUlSignal) {
        mBroker->recordNrRadioSample(nan, nan, nan, value);
    } else if (signalID == mMeasuredSinrDlSignal) {
        mBroker->recordNrRadioSample(value, nan, nan, nan);
    } else if (signalID == mMeasuredSinrUlSignal) {
        mBroker->recordNrRadioSample(nan, value, nan, nan);
    }
}

void VehicleTeeService::onNrServingCellChanged(int cellId)
{
    if (cellId <= 0 || cellId == mLastNrServingCellId) {
        return;
    }
    if (mLastNrServingCellId != 0) {
        ++mNrRadioHandovers;
        emit(mNrRadioHandoversSignal, mNrRadioHandovers);
        if (mBroker) {
            mBroker->recordNrRadioHandover(mName, omnetpp::simTime().dbl(), mLastNrServingCellId, cellId);
        }
        char detail[128];
        std::snprintf(detail, sizeof(detail), "gNodeB macNodeId %d -> %d (5G NR X2 handover #%ld)",
            mLastNrServingCellId, cellId, mNrRadioHandovers);
        trace::step(mName, "5G NR Radio Handover");
        trace::detail(mName, detail);
        EV_INFO << mName << ": [5G NR] " << detail << "\n";
    }
    mLastNrServingCellId = cellId;
    emit(mNrServingCellSignal, static_cast<long>(cellId));
}

void VehicleTeeService::startBootstrap()
{
    updateKinematics();

    const std::string firstRsu = par("firstRsu").stdstringValue();

    VehicleAgent::Config config;
    config.name = mName;
    config.targetRsu = firstRsu;
    config.autoStart = false;
    config.clockOffset = par("clockOffset").doubleValue();
    config.seed = static_cast<unsigned>(intuniform(0, std::numeric_limits<int>::max()));
    mAgent = std::make_unique<VehicleAgent>(config);

    mAgent->setTransport([this](const ProtocolMsg& msg) { sendRadio(msg); });

    mAgent->handover().setPrefetchCallback([this](const std::string& targetRsu) {
        if (isReactiveMode()) {
            return; // Baseline 2 has no proactive CTRA pre-fetch
        }
        mPrefetchReadyAt = omnetpp::simTime();
        ++mPrefetchesCompleted;
        const double rttMs = (mPrefetchReadyAt - mPredictSentAt).dbl() * 1000.0;
        if (mBroker) {
            mBroker->recordPrefetchReady(mName, mPrefetchReadyAt.dbl(), targetRsu, rttMs);
        }
        EV_INFO << mName << ": [CTRA pre-compute ready] keys for " << targetRsu
                << " pre-computed in " << rttMs << " ms (holding keys until handover zone)\n";
    });

    mAgent->handover().setHandoverCallback([this](const HandoverResult& result) {
        ++mHandovers;
        mPredictedRsu.clear();
        mPrefetchReadyAt = omnetpp::SimTime::ZERO;
        mFloodSentAt = omnetpp::SimTime::ZERO;
        mFloodedForCurrentRsu = false;
        mPrevCurrRsuDist = -1.0;
        mReactiveInFlight = false;
        cancelEvent(mReactiveForwardTimer);
        const double ms = (omnetpp::simTime() - mRequestSentAt).dbl() * 1000.0;
        emit(mHandoverDelaySignal, ms);
        if (mBroker) {
            if (mIsImpostor) {
                mBroker->recordImpostorHandoverGranted();
            } else {
                mBroker->recordHandoverComplete(mName, omnetpp::simTime().dbl(), mHandoverFromRsu, result.rsu, ms,
                    isReactiveMode() ? 0.0 : mLastPrefetchLeadMs);
                mBroker->recordAuthLatencyMs(result.authLatencyMs);
                mBroker->recordGroupKeyLatencyMs(result.groupKeyLatencyMs);
            }
        }
        mHandoverFromRsu.clear();
        mLastPrefetchLeadMs = -1.0;
        EV_INFO << mName << ": handed over to " << result.rsu << " in " << ms << " ms\n";
        getParentModule()->bubble(("handover: " + result.rsu).c_str());
    });

    mAgent->bootstrap().setFailureCallback([this](const std::string& reason) {
        cancelEvent(mBootstrapTimeoutTimer);
        throw omnetpp::cRuntimeError("%s: bootstrap failed (%s)", mName.c_str(), reason.c_str());
    });

    const VehicleTraits& traits = mAgent->session().traits();
    if (mIsImpostor) {
        mImpostorFakeKg = randomBytes(kGroupKeySize);
        mImpostorFakeKdg = randomBytes(32);
        mBroker->registerVehicle(mName, true, traits.authD);
        mBroker->recordImpostorBootstrapAttempt();
        // Impostor has NO Operator Activation_Request: launch OT bootstrap directly to test TA rejection
        scheduleAt(omnetpp::simTime() + omnetpp::simtime_t(150, omnetpp::SIMTIME_MS), mBootstrapLaunchTimer);
        return;
    }

    // Phase A (IT Domain): Human Operator out-of-band sends Activation_Request(CY_g, t_0, t_f, UUID_d, SHA256(fw_d))
    // directly to the ESA -> encrypted Activation_Token delivered to firstRsu's TEE before OT bootstrap begins.
    mBroker->registerVehicle(mName, false, traits.authD);
    const simtime_t now = SimTime::now();
    mBroker->requestActivation(firstRsu, now, now + kActivationWindow, traits.uuid, traits.firmwareHash);

    // Allow Phase A backhaul delivery (Operator -> ESA -> RSU = 2 * backhaul latency) before Phase B starts over 5G NR
    const double bhSec = backhaulLatencySec();
    const double phaseADelaySec = (bhSec <= 0.025) ? 0.1 : (2.0 * bhSec + 0.15);
    scheduleAt(omnetpp::simTime() + omnetpp::SimTime(phaseADelaySec), mBootstrapLaunchTimer);
}

void VehicleTeeService::launchOtBootstrap()
{
    if (!mAgent) {
        return;
    }
    mStartedAt = omnetpp::simTime();
    mAgent->bootstrap().start([this](const BootstrapResult& result) {
        mReady = true;
        cancelEvent(mBootstrapTimeoutTimer);
        emit(mBootstrapDelaySignal, omnetpp::simTime() - mStartedAt);
        if (mBroker) {
            if (mIsImpostor) {
                mBroker->recordImpostorBootstrapGranted();
            } else {
                mBroker->recordBootstrapTiming(mName, mStartedAt.dbl(), omnetpp::simTime().dbl());
                mBroker->recordAuthLatencyMs(result.authLatencyMs);
                mBroker->recordGroupKeyLatencyMs(result.groupKeyLatencyMs);
                mBroker->recordEcdhExchangeMs(result.ecdhExchangeMs);
            }
        }
        getParentModule()->bubble(("bootstrap OK: " + result.rsu).c_str());
        if (!mIsImpostor && !mDataTimer->isScheduled()) {
            scheduleAt(omnetpp::simTime() + par("dataInterval"), mDataTimer);
        }
        if (!mIsImpostor && par("v2vInterval").doubleValue() > 0.0 && !mV2vTimer->isScheduled()) {
            scheduleAt(omnetpp::simTime() + par("v2vInterval"), mV2vTimer);
        }
    });
    if (!mReady && par("bootstrapTimeout").doubleValue() > 0.0 && !mBootstrapTimeoutTimer->isScheduled()) {
        const double timeoutSec = mIsImpostor
            ? std::min(2.5, par("bootstrapTimeout").doubleValue())
            : par("bootstrapTimeout").doubleValue();
        scheduleAt(omnetpp::simTime() + omnetpp::SimTime(timeoutSec), mBootstrapTimeoutTimer);
    }
}

void VehicleTeeService::launchRebootstrap()
{
    if (!mAgent || !mRebootstrapping) {
        return;
    }
    mAgent->bootstrap().restartForRsu(mRebootstrapTarget, [this](const BootstrapResult& result) {
        mReady = true;
        mRebootstrapping = false;
        cancelEvent(mBootstrapTimeoutTimer);
        ++mHandovers;
        const double ms = (omnetpp::simTime() - mRequestSentAt).dbl() * 1000.0;
        emit(mHandoverDelaySignal, ms);
        if (mBroker) {
            mBroker->recordHandoverComplete(mName, omnetpp::simTime().dbl(), mHandoverFromRsu, result.rsu, ms, -1.0);
            mBroker->recordAuthLatencyMs(result.authLatencyMs);
            mBroker->recordGroupKeyLatencyMs(result.groupKeyLatencyMs);
            mBroker->recordEcdhExchangeMs(result.ecdhExchangeMs);
        }
        mHandoverFromRsu.clear();
        mRebootstrapTarget.clear();
        EV_INFO << mName << ": [Baseline 1 Re-Bootstrap] handed over to " << result.rsu << " in " << ms << " ms\n";
        getParentModule()->bubble(("re-bootstrap: " + result.rsu).c_str());
    });
    if (!mReady && par("bootstrapTimeout").doubleValue() > 0.0 && !mBootstrapTimeoutTimer->isScheduled()) {
        const double timeoutSec = mIsImpostor
            ? std::min(2.5, par("bootstrapTimeout").doubleValue())
            : par("bootstrapTimeout").doubleValue();
        scheduleAt(omnetpp::simTime() + omnetpp::SimTime(timeoutSec), mBootstrapTimeoutTimer);
    }
}

void VehicleTeeService::sendReactiveForwardingRequest()
{
    if (!mAgent || !mReactiveInFlight) {
        return;
    }
    if (!mAgent->handover().pending() && !mAgent->handover().inFlight()) {
        mReactiveInFlight = false;
        return;
    }
    // Re-send Handover_Predict only if 5.0 s have elapsed without Forwarding_Granted (never interrupt RPi3 ECDH)
    if ((omnetpp::simTime() - mRequestSentAt).dbl() >= 5.0
        && (omnetpp::simTime() - mPredictSentAt).dbl() >= 5.0) {
        mPredictSentAt = omnetpp::simTime();
        mAgent->handover().resendPrediction();
    }
    mAgent->handover().requestForwarding();
    // Retry cadence: strictly exceeds backhaul latency + target RSU reactive ECDH (~900 ms on RPi3)
    // plus saveState() (~220 ms) + RTT, ensuring a retry never overwrites mPending->slot while
    // an earlier accepted Forwarding_Request's Forwarding_Granted is still in flight.
    const double bhSec = backhaulLatencySec();
    const int retryMs = (bhSec <= 0.025) ? 1400 : (static_cast<int>(bhSec * 1000.0) + 1400);
    scheduleAt(omnetpp::simTime() + omnetpp::simtime_t(retryMs, omnetpp::SIMTIME_MS), mReactiveForwardTimer);
}

void VehicleTeeService::sendSecureData()
{
    const std::string rsu = mAgent->session().currentRsu();
    mAgent->data().send(randomBytes(static_cast<size_t>(par("dataSize").intValue())),
        static_cast<uint32_t>(std::max(0.0, positionX())), 1);
    ++mSecureDataSent;
    ++mSentTo[rsu];
    emit(mSecureDataSignal, mSecureDataSent);
}

void VehicleTeeService::checkPrediction()
{
    if (!mReady || isRebootstrapMode() || isReactiveMode() || !mAgent || mAgent->handover().inFlight()) {
        return;
    }

    const std::string current = mAgent->session().currentRsu();
    if (current.empty()) {
        return;
    }

    // Baseline 3: Naive proactive backhaul flooding (NO CTRA trajectory prediction).
    // When moving away from the serving RSU past its handoverRadius (160 m cell edge), the vehicle
    // does not know which turn/RSU comes next and floods Secrecy Forwarding to ALL N-1 neighbor RSUs.
    if (isFloodingMode()) {
        const double dCurr = mPredictor.distanceToRsu(current);
        const bool movingAway = (mPrevCurrRsuDist >= 0.0 && dCurr > mPrevCurrRsuDist);
        mPrevCurrRsuDist = dCurr;
        if (!mFloodedForCurrentRsu && movingAway && dCurr >= mHandoverRadius) {
            mFloodedForCurrentRsu = true;
            mFloodSentAt = omnetpp::simTime();
            const size_t flooded = mAgent->handover().requestFloodAllNeighbors();
            if (mBroker) {
                mBroker->recordFloodEvent(mName, mFloodSentAt.dbl(), current, flooded, dCurr);
            }
            EV_INFO << mName << ": [Baseline 3 Naive Flood] exiting " << current
                    << " (d_curr=" << dCurr << " m) -> flooded ALL " << flooded << " neighbor RSUs\n";
            getParentModule()->bubble(("flood ALL " + std::to_string(flooded) + " RSUs").c_str());
        }
        return;
    }

    if (!mEnableCtra) {
        return;
    }

    const auto pred = mPredictor.predictNextRsu(current, mPredictionHorizon, mPredictionStep, mPredictRadius);
    if (!pred) {
        return;
    }

    const bool newTarget = (pred->targetRsu != mPredictedRsu);
    const bool retryLostPrefetch = (!mAgent->handover().pending()
        && (omnetpp::simTime() - mPredictSentAt).dbl() >= 3.0);
    if (!newTarget && !retryLostPrefetch) {
        return;
    }

    mPredictedRsu = pred->targetRsu;
    mPredictSentAt = omnetpp::simTime();
    ++mPredictionsSent;
    emit(mCtraPredictionSignal, mPredictionsSent);
    if (mBroker) {
        mBroker->recordCtraPrediction(mName, mPredictSentAt.dbl(), current, pred->targetRsu, pred->currentDistance,
            pred->minDistance, pred->timeToClosest);
    }

    const auto& st = mPredictor.state();
    char summary[256];
    std::snprintf(summary, sizeof(summary),
        "CTRA state [x=%.1f m, y=%.1f m, v=%.1f m/s, psi=%.1f deg, a=%.2f m/s^2, omega=%.2f rad/s] "
        "-> most likely RSU: %s (d_curr=%.1f m, d_min=%.1f m in %.1f s)",
        st.x, st.y, st.v, st.psi * 180.0 / kPi, st.a, st.omega,
        pred->targetRsu.c_str(), pred->currentDistance, pred->minDistance, pred->timeToClosest);
    trace::step(mName, "CTRA Trajectory Predictor");
    trace::detail(mName, summary);
    trace::detail(mName, "notifying ONLY " + pred->targetRsu + " via " + current
        + " (selective token pre-fetch over 5G NR, other candidate RSUs untouched)");

    EV_INFO << mName << ": " << summary << "\n";
    getParentModule()->bubble(("CTRA predict: " + pred->targetRsu).c_str());
    mAgent->handover().requestPrediction(pred->targetRsu);
}

void VehicleTeeService::checkHandover()
{
    if (!mAgent) {
        return;
    }

    // Baseline 1: Full Re-Bootstrap handover (no Secrecy Forwarding, no CTRA pre-fetch).
    // Uses the exact same geometric trigger (dTarget <= handoverRadius && dTarget <= dCurr) as Secrecy Forwarding.
    if (isRebootstrapMode()) {
        if (!mReady || mRebootstrapping) {
            return;
        }
        const std::string current = mAgent->session().currentRsu();
        if (current.empty()) {
            return;
        }
        const auto targetOpt = mPredictor.findHandoverCandidate(current, mHandoverRadius);
        if (!targetOpt) {
            return;
        }
        mRebootstrapping = true;
        mReady = false;
        mHandoverFromRsu = current;
        mRebootstrapTarget = *targetOpt;
        mRequestSentAt = omnetpp::simTime();
        const double distM = mPredictor.distanceToRsu(mRebootstrapTarget);
        if (mBroker) {
            mBroker->recordHandoverRequest(mName, mRequestSentAt.dbl(), mHandoverFromRsu, mRebootstrapTarget, distM);
        }
        EV_INFO << mName << ": [Baseline 1 Re-Bootstrap] entering " << mRebootstrapTarget
                << " zone (dist=" << distM << " m) -> full Operator+ESA+OP-TEE re-bootstrap\n";

        // Hard handover: tear down old RSU session and run Phase A (IT Activation_Request) -> Phase B/C (OT bootstrap)
        mAgent->session().clearActiveKeys();
        const simtime_t now = SimTime::now();
        const VehicleTraits& traits = mAgent->session().traits();
        mBroker->requestActivation(mRebootstrapTarget, now, now + kActivationWindow, traits.uuid, traits.firmwareHash);
        const double bhSec = backhaulLatencySec();
        const double phaseADelaySec = (bhSec <= 0.025) ? 0.1 : (2.0 * bhSec + 0.15);
        scheduleAt(omnetpp::simTime() + omnetpp::SimTime(phaseADelaySec), mRebootstrapLaunchTimer);
        return;
    }

    // Baseline 2: Reactive Secrecy Forwarding (NO CTRA pre-fetch).
    // Uses the exact same geometric trigger (dTarget <= handoverRadius && dTarget <= dCurr).
    // Sends Handover_Predict -> Forwarding_Notice only upon entering the handover zone, then
    // sends Forwarding_Request once the notice reaches the target RSU (incurring target TA ECDH latency).
    if (isReactiveMode()) {
        if (!mReady || mReactiveInFlight) {
            return;
        }
        const std::string current = mAgent->session().currentRsu();
        if (current.empty()) {
            return;
        }
        const auto targetOpt = mPredictor.findHandoverCandidate(current, mHandoverRadius);
        if (!targetOpt) {
            return;
        }
        mReactiveInFlight = true;
        mHandoverFromRsu = current;
        mRequestSentAt = omnetpp::simTime();
        mPredictSentAt = mRequestSentAt;
        const std::string target = *targetOpt;
        const double distM = mPredictor.distanceToRsu(target);
        if (mBroker) {
            mBroker->recordHandoverRequest(mName, mRequestSentAt.dbl(), mHandoverFromRsu, target, distM);
        }
        EV_INFO << mName << ": [Baseline 2 Reactive Secrecy Fwd] entering " << target
                << " zone (dist=" << distM << " m) -> reactive Handover_Predict + Forwarding_Request\n";
        mAgent->handover().requestPrediction(target);
        // Allow Handover_Predict -> RSU_i TA -> Forwarding_Notice backhaul delivery to target RSU
        const double bhSec = backhaulLatencySec();
        const int initialWaitMs = (bhSec <= 0.025) ? 40 : (static_cast<int>(bhSec * 1000.0) + 40);
        scheduleAt(omnetpp::simTime() + omnetpp::simtime_t(initialWaitMs, omnetpp::SIMTIME_MS), mReactiveForwardTimer);
        return;
    }

    // Baseline 3: Naive proactive backhaul flooding (NO CTRA selective prediction).
    // All N-1 neighbor RSUs were already pre-loaded when exiting the current RSU's cell edge.
    // Upon entering the geometric handover zone (dTarget <= handoverRadius && dTarget <= dCurr),
    // immediately send Forwarding_Request to the actual entered RSU.
    if (isFloodingMode()) {
        if (mAgent->handover().inFlight()) {
            if ((omnetpp::simTime() - mRequestSentAt).dbl() >= 2.5) {
                mRequestSentAt = omnetpp::simTime();
                mAgent->handover().resendPrediction();
                mAgent->handover().requestForwarding();
            }
            return;
        }
        if (!mReady) {
            return;
        }
        const std::string current = mAgent->session().currentRsu();
        if (current.empty()) {
            return;
        }
        const auto targetOpt = mPredictor.findHandoverCandidate(current, mHandoverRadius);
        if (!targetOpt) {
            return;
        }
        const std::string target = *targetOpt;
        if (!mAgent->handover().hasFloodedTarget(target)) {
            mFloodedForCurrentRsu = true;
            mFloodSentAt = omnetpp::simTime();
            const size_t flooded = mAgent->handover().requestFloodAllNeighbors();
            if (mBroker) {
                mBroker->recordFloodEvent(mName, mFloodSentAt.dbl(), current, flooded, mPredictor.distanceToRsu(current));
            }
        }
        mLastPrefetchLeadMs = (mFloodSentAt > omnetpp::SimTime::ZERO)
            ? (omnetpp::simTime() - mFloodSentAt).dbl() * 1000.0 : -1.0;
        if (mLastPrefetchLeadMs >= 0.0) {
            emit(mPrefetchLeadTimeSignal, mLastPrefetchLeadMs);
        }
        mHandoverFromRsu = current;
        const double distM = mPredictor.distanceToRsu(target);
        mRequestSentAt = omnetpp::simTime();
        mLastRetryAt = mRequestSentAt;
        if (mBroker) {
            mBroker->recordHandoverRequest(mName, mRequestSentAt.dbl(), mHandoverFromRsu, target, distM);
        }
        EV_INFO << mName << ": [Baseline 3 Naive Flood] entering " << target
                << " zone (dist=" << distM << " m) -> Forwarding_Request (flood_lead=" << mLastPrefetchLeadMs << " ms)\n";
        mAgent->handover().requestForwardingTo(target);
        return;
    }

    // Retry Forwarding_Request (and re-send encrypted Handover_Predict if initial pre-fetch was lost)
    // Keep mRequestSentAt unchanged so handoverE2EDelayMs accurately captures total delay including retries.
    if (mAgent->handover().inFlight()) {
        const double sinceLastRetry = (omnetpp::simTime() - mLastRetryAt).dbl();
        const double sinceInitialReq = (omnetpp::simTime() - mRequestSentAt).dbl();
        if (sinceLastRetry >= 1.2) {
            mLastRetryAt = omnetpp::simTime();
            if (sinceInitialReq >= 2.5) {
                mAgent->handover().resendPrediction();
            }
            mAgent->handover().requestForwarding();
        }
        return;
    }

    if (!mAgent->handover().pending()) {
        return;
    }

    const std::string& target = mAgent->handover().targetRsu();
    const bool shouldRequest = !mEnableCtra
        || mPredictor.shouldExecuteHandover(mAgent->session().currentRsu(), target, mHandoverRadius);

    if (shouldRequest) {
        mLastPrefetchLeadMs = -1.0;
        if (mPrefetchReadyAt > omnetpp::SimTime::ZERO) {
            mLastPrefetchLeadMs = (omnetpp::simTime() - mPrefetchReadyAt).dbl() * 1000.0;
            emit(mPrefetchLeadTimeSignal, mLastPrefetchLeadMs);
        }
        mHandoverFromRsu = mAgent->session().currentRsu();
        const double distM = mPredictor.distanceToRsu(target);
        EV_INFO << mName << ": at (" << mPredictor.state().x << ", " << mPredictor.state().y
                << ") m (dist=" << distM << " m), Forwarding_Request to pre-fetched "
                << target << "\n";
        mRequestSentAt = omnetpp::simTime();
        mLastRetryAt = mRequestSentAt;
        if (mBroker) {
            mBroker->recordHandoverRequest(mName, mRequestSentAt.dbl(), mHandoverFromRsu, target, distM);
        }
        mAgent->handover().requestForwarding();
    }
}

void VehicleTeeService::socketDataArrived(inet::UdpSocket*, inet::Packet* packet)
{
    std::unique_ptr<inet::Packet> owned(packet);
    if (!mAgent) {
        return;
    }
    try {
        const auto chunk = packet->peekDataAsBytes();
        const Bytes wire = chunk->getBytes();
        const ProtocolMsg msg = deserialize(wire);
        if (msg.getType() == V2V_Data) {
            handleV2vData(msg);
            return;
        }
        if (msg.getDestination() == mName || msg.getDestination().empty()) {
            mAgent->indicate(msg);
            checkHandover();
        }
    } catch (const std::runtime_error& e) {
        EV_ERROR << mName << ": 5G NR UDP frame dropped: " << e.what() << "\n";
    }
}

void VehicleTeeService::socketErrorArrived(inet::UdpSocket*, inet::Indication* indication)
{
    EV_WARN << mName << ": UDP socket error indication: " << indication->getName() << "\n";
    delete indication;
}

void VehicleTeeService::socketClosed(inet::UdpSocket*)
{
}

void VehicleTeeService::handleMessage(omnetpp::cMessage* msg)
{
    if (msg == mStartTimer) {
        startBootstrap();
    } else if (msg == mBootstrapLaunchTimer) {
        launchOtBootstrap();
    } else if (msg == mRebootstrapLaunchTimer) {
        launchRebootstrap();
    } else if (msg == mReactiveForwardTimer) {
        sendReactiveForwardingRequest();
    } else if (msg == mBootstrapTimeoutTimer) {
        if (!mReady) {
            if (mIsImpostor) {
                if (mBroker) {
                    mBroker->recordImpostorBootstrapRejected();
                }
                if (mBroker && mBroker->quietTrace()) {
                    std::printf("[EVAL t=%.3fs] %s: Impostor bootstrap rejected/timed out as expected -> starting OT/V2V spoof probes\n",
                        omnetpp::simTime().dbl(), mName.c_str());
                    std::fflush(stdout);
                }
                if (!mImpostorTimer->isScheduled()) {
                    scheduleAt(omnetpp::simTime() + par("impostorAttackInterval"), mImpostorTimer);
                }
                return;
            }
            const std::string target = mRebootstrapping ? mRebootstrapTarget : par("firstRsu").stdstringValue();
            throw omnetpp::cRuntimeError(
                "%s: %s failed (timed out after %.1f s with %s; sent=%d, received=%d)",
                mName.c_str(), mRebootstrapping ? "re-bootstrap" : "bootstrap",
                par("bootstrapTimeout").doubleValue(), target.c_str(),
                mAgent ? mAgent->session().sent() : 0, mAgent ? mAgent->session().received() : 0);
        }
    } else if (msg == mDataTimer) {
        updateKinematics();
        checkPrediction();
        checkHandover();
        if (mReady) {
            sendSecureData();
        }
        scheduleAt(omnetpp::simTime() + par("dataInterval"), mDataTimer);
    } else if (msg == mV2vTimer) {
        if (mReady && !mIsImpostor) {
            sendV2vData();
        }
        scheduleAt(omnetpp::simTime() + par("v2vInterval"), mV2vTimer);
    } else if (msg == mImpostorTimer) {
        if (mIsImpostor && !mReady) {
            sendImpostorAttack();
        }
        scheduleAt(omnetpp::simTime() + par("impostorAttackInterval"), mImpostorTimer);
    } else if (!msg->isSelfMessage()) {
        mSocket.processMessage(msg);
    } else {
        delete msg;
    }
}

inet::L3Address VehicleTeeService::resolveRsuAddress(const std::string& rsuName)
{
    const auto it = mRsuAddresses.find(rsuName);
    if (it != mRsuAddresses.end()) {
        return it->second;
    }
    const inet::L3Address addr = inet::L3AddressResolver().resolve(rsuName.c_str());
    mRsuAddresses[rsuName] = addr;
    return addr;
}

double VehicleTeeService::backhaulLatencySec() const
{
    if (mBroker && mBroker->hasPar("latency")) {
        return mBroker->par("latency").doubleValue();
    }
    return 0.02;
}

void VehicleTeeService::sendRadio(const ProtocolMsg& msg)
{
    const inet::L3Address destAddr = resolveRsuAddress(msg.getDestination());
    ProtocolMsg out = msg;
    const Bytes originalWire = serialize(out);
    if (mBroker) {
        mBroker->recordVehicleTx(mName, static_cast<MessageType>(out.getType()), originalWire.size(), mLastNrServingCellId);
    }
    if (mReady) {
        if (mRadioDropRate > 0.0 && dblrand() < mRadioDropRate) {
            ++mRadioDropped;
            return;
        }
        if (mRadioCorruptRate > 0.0 && out.getType() == Secure_Data && dblrand() < mRadioCorruptRate) {
            Bytes payload = out.getPayloadBytes();
            if (!payload.empty()) {
                payload.back() ^= 0x01;
                out.setPayloadBytes(payload);
                ++mRadioCorrupted;
            }
        }
    }
    const Bytes wire = (out.getPayloadBytes() == msg.getPayloadBytes()) ? originalWire : serialize(out);
    auto* pkt = new inet::Packet(messageTypeName(out.getType()));
    pkt->insertAtBack(inet::makeShared<inet::BytesChunk>(wire));
    mSocket.sendTo(pkt, destAddr, mDestPort);
}

std::vector<std::string> VehicleTeeService::discoverLegitPeers() const
{
    std::vector<std::string> peers;
    omnetpp::cModule* sys = getSimulation()->getSystemModule();
    for (int i = 0; ; ++i) {
        omnetpp::cModule* node = sys->getSubmodule("node", i);
        if (!node) {
            break;
        }
        const std::string nodeName = node->getFullName();
        if (nodeName == mName) {
            continue;
        }
        if (omnetpp::cModule* app = node->getSubmodule("app", 0)) {
            if (!app->hasPar("isImpostor") || !app->par("isImpostor").boolValue()) {
                peers.push_back(nodeName);
            }
        }
    }
    return peers;
}

std::vector<std::string> VehicleTeeService::discoverImpostors() const
{
    std::vector<std::string> impostors;
    omnetpp::cModule* sys = getSimulation()->getSystemModule();
    for (int i = 0; ; ++i) {
        omnetpp::cModule* node = sys->getSubmodule("node", i);
        if (!node) {
            break;
        }
        if (omnetpp::cModule* app = node->getSubmodule("app", 0)) {
            if (app->hasPar("isImpostor") && app->par("isImpostor").boolValue()) {
                impostors.push_back(node->getFullName());
            }
        }
    }
    return impostors;
}

void VehicleTeeService::sendV2vData()
{
    if (!mAgent || !mAgent->session().isActivated()) {
        return;
    }
    const auto peers = discoverLegitPeers();
    if (peers.empty()) {
        return;
    }
    const std::string& peer = peers[mV2vPeerIdx % peers.size()];
    ++mV2vPeerIdx;

    SmartData d;
    d.location = static_cast<uint32_t>(std::max(0.0, positionX()));
    d.timing = static_cast<uint64_t>(omnetpp::simTime().inUnit(omnetpp::SIMTIME_NS));
    d.metadata = ++mV2vSeq;
    d.value = randomBytes(static_cast<size_t>(par("v2vDataSize").intValue()));
    d.authD = mAgent->session().traits().authD;

    const Bytes cipher = sealV2vData(d, mAgent->session().groupKey());
    if (cipher.empty()) {
        return;
    }
    if (mRadioDropRate > 0.0 && dblrand() < mRadioDropRate) {
        ++mRadioDropped;
        if (mBroker) {
            mBroker->recordV2vSent();
        }
        return;
    }

    ProtocolMsg msg;
    msg.setType(V2V_Data);
    msg.setSender(mName);
    msg.setDestination(peer);
    msg.setVehicle(mAgent->session().currentRsu()); // RSU segment tag for cross-segment isolation verification
    msg.setPayloadBytes(cipher);
    const Bytes wire = serialize(msg);

    if (mBroker) {
        mBroker->recordV2vSent();
    }

    auto* pkt = new inet::Packet("V2V_Data");
    pkt->insertAtBack(inet::makeShared<inet::BytesChunk>(wire));
    const inet::L3Address rsuAddr = resolveRsuAddress(mAgent->session().currentRsu());
    mSocket.sendTo(pkt, rsuAddr, mDestPort);

    // Wireless V2V broadcast medium: impostors overhear the V2V frame over 5G NR Uu too
    for (const std::string& imp : discoverImpostors()) {
        ProtocolMsg eavesMsg = msg;
        eavesMsg.setDestination(imp);
        auto* eavesPkt = new inet::Packet("V2V_Data");
        eavesPkt->insertAtBack(inet::makeShared<inet::BytesChunk>(serialize(eavesMsg)));
        mSocket.sendTo(eavesPkt, rsuAddr, mDestPort);
    }
}

void VehicleTeeService::handleV2vData(const ProtocolMsg& msg)
{
    if (mIsImpostor) {
        // Impostor attempts to decrypt overheard V2V frame using its own fake K_G
        const auto opened = openV2vData(getPayload(msg), mImpostorFakeKg);
        if (mBroker) {
            mBroker->recordEavesdropAttempt(opened.has_value());
        }
        return;
    }
    if (!mReady || !mAgent || !mAgent->session().isActivated() || msg.getDestination() != mName) {
        return;
    }

    const auto opened = openV2vData(getPayload(msg), mAgent->session().groupKey());
    if (mBroker && mBroker->isImpostor(msg.getSender())) {
        if (opened) {
            mBroker->recordImpostorV2vAccepted();
        } else {
            mBroker->recordImpostorV2vRejected();
        }
        return;
    }

    if (!opened) {
        // If sender and receiver are on different RSUs, K_G_i != K_G_j isolation is expected!
        if (!msg.getVehicle().empty() && msg.getVehicle() != mAgent->session().currentRsu()) {
            if (mBroker) {
                mBroker->recordV2vCrossSegment();
            }
        } else if (mBroker) {
            mBroker->recordV2vSameSegmentFailed();
        }
        return;
    }

    const int64_t rxNs = omnetpp::simTime().inUnit(omnetpp::SIMTIME_NS);
    const double latencyMs = std::max(0.0, static_cast<double>(rxNs - static_cast<int64_t>(opened->timing)) / 1e6);
    if (mBroker) {
        mBroker->recordV2vDelivered(latencyMs);
    }
}

void VehicleTeeService::sendImpostorAttack()
{
    if (!mAgent || !mBroker) {
        return;
    }
    updateKinematics();

    // Pick closest RSU across all discovered RSUs as attack target
    std::string targetRsu = par("firstRsu").stdstringValue();
    double bestDist = std::numeric_limits<double>::infinity();
    for (const auto& cand : mPredictor.candidates()) {
        const double d = mPredictor.distanceToRsu(cand.name);
        if (d < bestDist) {
            bestDist = d;
            targetRsu = cand.name;
        }
    }

    // 1. Forged OT Secure_Data to closest RSU OP-TEE TA
    SmartData forgedOt;
    forgedOt.location = static_cast<uint32_t>(std::max(0.0, positionX()));
    forgedOt.timing = static_cast<uint64_t>(omnetpp::simTime().inUnit(omnetpp::SIMTIME_NS));
    forgedOt.metadata = 666;
    forgedOt.value = randomBytes(static_cast<size_t>(par("dataSize").intValue()));
    forgedOt.authD = mAgent->session().traits().authD;
    const DataMessage sealed = sealSmartData(forgedOt, mImpostorFakeKg, mImpostorFakeKdg,
        omnetpp::simTime().inUnit(omnetpp::SIMTIME_NS));
    SecureDataPayload otPkt{ Secure_Data, sealed.sealedData, sealed.authD, sealed.otp };
    ProtocolMsg otMsg;
    otMsg.setType(Secure_Data);
    otMsg.setSender(mName);
    otMsg.setDestination(targetRsu);
    otMsg.setPayloadBytes(pack(otPkt));
    sendRadio(otMsg);

    // 2. Forged Forwarding_Request to closest RSU OP-TEE TA
    ForwardingRequestPayload fwdPkt{ Forwarding_Request, sha256(mImpostorFakeKg), Block{} };
    ProtocolMsg fwdMsg;
    fwdMsg.setType(Forwarding_Request);
    fwdMsg.setSender(mName);
    fwdMsg.setDestination(targetRsu);
    fwdMsg.setPayloadBytes(pack(fwdPkt));
    sendRadio(fwdMsg);

    // 3. Spoofed V2V_Data to each legitimate vehicle
    for (const std::string& peer : discoverLegitPeers()) {
        SmartData forgedV2v;
        forgedV2v.location = 999;
        forgedV2v.timing = static_cast<uint64_t>(omnetpp::simTime().inUnit(omnetpp::SIMTIME_NS));
        forgedV2v.metadata = 999;
        forgedV2v.value = randomBytes(static_cast<size_t>(par("v2vDataSize").intValue()));
        forgedV2v.authD = mAgent->session().traits().authD;
        const Bytes badCipher = sealV2vData(forgedV2v, mImpostorFakeKg);
        ProtocolMsg v2vMsg;
        v2vMsg.setType(V2V_Data);
        v2vMsg.setSender(mName);
        v2vMsg.setDestination(peer);
        v2vMsg.setVehicle(targetRsu);
        v2vMsg.setPayloadBytes(badCipher);
        const Bytes wire = serialize(v2vMsg);
        mBroker->recordImpostorTx(V2V_Data);
        auto* pkt = new inet::Packet("V2V_Data");
        pkt->insertAtBack(inet::makeShared<inet::BytesChunk>(wire));
        mSocket.sendTo(pkt, resolveRsuAddress(targetRsu), mDestPort);
    }
}

double VehicleTeeService::positionX() const
{
    return mPredictor.state().x;
}

void VehicleTeeService::finish()
{
    unsubscribeNrSignals();
    recordScalar("bootstrapped", mReady ? 1 : 0);
    recordScalar("secureDataSent", mSecureDataSent);
    recordScalar("ctraPredictionsSent", mPredictionsSent);
    recordScalar("prefetchesCompleted", mPrefetchesCompleted);
    recordScalar("handovers", mHandovers);
    recordScalar("nrRadioHandovers", mNrRadioHandovers);
    recordScalar("nrServingCellId", mLastNrServingCellId);
    recordScalar("radioDropped", mRadioDropped);
    recordScalar("radioCorrupted", mRadioCorrupted);
    for (const auto& [rsu, sent] : mSentTo) {
        recordScalar(("secureDataSentTo " + rsu).c_str(), sent);
    }
    if (mAgent) {
        recordScalar("protocolMessagesSent", mAgent->session().sent());
        recordScalar("protocolMessagesReceived", mAgent->session().received());
    }
    cSimpleModule::finish();
}
