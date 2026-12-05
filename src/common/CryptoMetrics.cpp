#include "CryptoMetrics.h"

#ifndef __OPTEE_TA__

CryptoMetrics& CryptoMetrics::instance()
{
    static CryptoMetrics metrics;
    return metrics;
}

void CryptoMetrics::reset()
{
    std::lock_guard<std::mutex> lock(mMutex);
    mEcdh.reset();
    mOtp.reset();
    mAesEncrypt.reset();
    mAesDecrypt.reset();
}

void CryptoMetrics::recordEcdhUs(double us)
{
    std::lock_guard<std::mutex> lock(mMutex);
    mEcdh.addUs(us);
}

void CryptoMetrics::recordOtpUs(double us)
{
    std::lock_guard<std::mutex> lock(mMutex);
    mOtp.addUs(us);
}

void CryptoMetrics::recordAesEncryptUs(double us)
{
    std::lock_guard<std::mutex> lock(mMutex);
    mAesEncrypt.addUs(us);
}

void CryptoMetrics::recordAesDecryptUs(double us)
{
    std::lock_guard<std::mutex> lock(mMutex);
    mAesDecrypt.addUs(us);
}

LatencySummary CryptoMetrics::ecdh() const
{
    std::lock_guard<std::mutex> lock(mMutex);
    return mEcdh.summary();
}

LatencySummary CryptoMetrics::otp() const
{
    std::lock_guard<std::mutex> lock(mMutex);
    return mOtp.summary();
}

LatencySummary CryptoMetrics::aesEncrypt() const
{
    std::lock_guard<std::mutex> lock(mMutex);
    return mAesEncrypt.summary();
}

LatencySummary CryptoMetrics::aesDecrypt() const
{
    std::lock_guard<std::mutex> lock(mMutex);
    return mAesDecrypt.summary();
}

#endif /* !__OPTEE_TA__ */

