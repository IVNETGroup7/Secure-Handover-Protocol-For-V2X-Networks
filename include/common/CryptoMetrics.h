#ifndef COMMON_CRYPTOMETRICS_H_
#define COMMON_CRYPTOMETRICS_H_

// Lightweight O(1)-memory Welford online latency collector for cryptographic and protocol
// operations (mean, sample/population std dev, min, max in microseconds & milliseconds).

#ifndef __OPTEE_TA__

#include <chrono>
#include <cmath>
#include <cstddef>
#include <limits>
#include <mutex>

struct LatencySummary
{
    size_t count = 0;
    double meanUs = 0.0;
    double stdUs = 0.0;
    double minUs = 0.0;
    double maxUs = 0.0;

    double meanMs() const { return meanUs / 1000.0; }
    double stdMs() const { return stdUs / 1000.0; }
    double minMs() const { return minUs / 1000.0; }
    double maxMs() const { return maxUs / 1000.0; }
};

class OnlineLatencyStat
{
    public:
        void reset()
        {
            mCount = 0;
            mMeanUs = 0.0;
            mM2Us = 0.0;
            mMinUs = std::numeric_limits<double>::infinity();
            mMaxUs = 0.0;
        }

        void addUs(double us)
        {
            if (us < 0.0) {
                us = 0.0;
            }
            ++mCount;
            const double delta = us - mMeanUs;
            mMeanUs += delta / static_cast<double>(mCount);
            const double delta2 = us - mMeanUs;
            mM2Us += delta * delta2;
            if (us < mMinUs) mMinUs = us;
            if (us > mMaxUs) mMaxUs = us;
        }

        void addMs(double ms) { addUs(ms * 1000.0); }

        LatencySummary summary() const
        {
            if (mCount == 0) {
                return {};
            }
            // Sample standard deviation (n - 1), consistent with the simulator's other latency statistics
            const double var = (mCount > 1) ? (mM2Us / static_cast<double>(mCount - 1)) : 0.0;
            return LatencySummary{
                mCount,
                mMeanUs,
                std::sqrt(var > 0.0 ? var : 0.0),
                mMinUs,
                mMaxUs
            };
        }

    private:
        size_t mCount = 0;
        double mMeanUs = 0.0;
        double mM2Us = 0.0;
        double mMinUs = std::numeric_limits<double>::infinity();
        double mMaxUs = 0.0;
};

class CryptoMetrics
{
    public:
        static CryptoMetrics& instance();

        void reset();

        void recordEcdhUs(double us);
        void recordOtpUs(double us);
        void recordAesEncryptUs(double us);
        void recordAesDecryptUs(double us);

        LatencySummary ecdh() const;
        LatencySummary otp() const;
        LatencySummary aesEncrypt() const;
        LatencySummary aesDecrypt() const;

    private:
        CryptoMetrics() = default;

        mutable std::mutex mMutex;
        OnlineLatencyStat mEcdh;
        OnlineLatencyStat mOtp;
        OnlineLatencyStat mAesEncrypt;
        OnlineLatencyStat mAesDecrypt;
};

class ScopedCryptoTimer
{
    public:
        using RecordFn = void (CryptoMetrics::*)(double);

        explicit ScopedCryptoTimer(RecordFn fn) :
            mFn(fn),
            mStart(std::chrono::steady_clock::now())
        {
        }

        ~ScopedCryptoTimer()
        {
            const double us = std::chrono::duration<double, std::micro>(
                std::chrono::steady_clock::now() - mStart).count();
            (CryptoMetrics::instance().*mFn)(us);
        }

    private:
        RecordFn mFn;
        std::chrono::steady_clock::time_point mStart;
};

#endif /* !__OPTEE_TA__ */

#endif /* COMMON_CRYPTOMETRICS_H_ */

