global-incdirs-y += ../../include/ta
global-incdirs-y += ../../include/gateway
global-incdirs-y += ../../include/common

cppflags-y += -std=c++17 -D__OPTEE_TA__

srcs-y += ../../src/ta/ta_entry.cpp
srcs-y += ../../src/ta/gateway_session.cpp
srcs-y += ../../src/ta/crypto_tee.cpp
srcs-y += ../../src/ta/codec.cpp
srcs-y += ../../src/common/SmartData.cpp
srcs-y += ../../src/common/Ascon.cpp
srcs-y += ../../src/common/Otp.cpp

