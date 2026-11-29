CFG_TEE_TA_LOG_LEVEL ?= 2

# Trusted Application UUID: 9a4c5e10-6b2f-4d8e-a1b2-c3d4e5f60718
BINARY = 9a4c5e10-6b2f-4d8e-a1b2-c3d4e5f60718

# Include paths for TA headers, shared TA ABI header, and common V2X headers
CPPFLAGS += -I../../include/ta -I../../include/gateway -I../../include/common -D__OPTEE_TA__ $(EXTRA_CPPFLAGS)

-include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk

ifeq ($(wildcard $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk), )
clean:
	@echo 'Note: $$(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk not found, skipping TA clean'
	@rm -f *.o *.d .*.cmd ../../src/ta/*.o ../../src/ta/*.d ../../src/ta/.*.cmd \
		../../src/common/*.o ../../src/common/*.d ../../src/common/.*.cmd \
		*.ta *.elf *.dmp *.map ta.lds dyn_list
endif

