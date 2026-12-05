# Secure-Handover-Protocol-For-V2X-Networks
#
# Primary focus:
#   1. In-memory OP-TEE gateway self-test (bootstrap + tampering + Secure Marshaling + Secrecy Forwarding)
#   2. Quad-RSU (4-RSU) Raspberry Pi 3 Hardware-in-the-Loop over 5G NR (rsu[0]..rsu[3] on RPi3 TrustZone; CrowNet on PC)
#   3. Virtualized OP-TEE VM workflow (self-test and virbr0 5G NR Quad-RSU HIL mirroring the RPi3 setup)
#   4. CrowNet 5G NR (OMNeT++ 6.3 + INET 4 + Artery + Simu5G) Manhattan Grid handover simulation (NR_5G)

OTP ?= ascon

.PHONY: all build run test vm vm-hil rpi3 sim sim-baseline1 sim-baseline2 sim-baseline3 sim-poornet hil-quad hil-baseline1 hil-baseline2 hil-baseline3 hil-baselines hil-poornet plot proverif verify-security clean help

all: build

build:
	$(MAKE) -C rsu-optee-gateway all

run test:
	$(MAKE) -C rsu-optee-gateway run OTP=$(OTP)

vm:
	$(MAKE) -C rsu-optee-gateway vm VM_ARGS="run OTP=$(OTP)"

vm-hil:
	$(MAKE) -C rsu-optee-gateway vm VM_ARGS="hil-quad OTP=$(OTP)"

rpi3:
	$(MAKE) -C rsu-optee-gateway rpi3 PI_IP=$(PI_IP)

sim:
	./artery-sim/run-sim.sh --rebuild --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(QUIET),--quiet) $(if $(VERBOSE),--verbose)

sim-baseline1:
	./artery-sim/run-sim.sh --rebuild --config $(if $(GUI),NR_5G_Baseline1_GUI,NR_5G_Baseline1) --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

sim-baseline2:
	./artery-sim/run-sim.sh --rebuild --config $(if $(GUI),NR_5G_Baseline2_GUI,NR_5G_Baseline2) --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

sim-baseline3:
	./artery-sim/run-sim.sh --rebuild --config $(if $(GUI),NR_5G_Baseline3_GUI,NR_5G_Baseline3) --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

sim-poornet:
	./artery-sim/run-sim.sh --rebuild --config $(if $(GUI),NR_5G_PoorNet_GUI,NR_5G_PoorNet) --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)
	./artery-sim/run-sim.sh --config NR_5G_Baseline2_PoorNet --otp "$(OTP)" $(if $(VERBOSE),--verbose)

hil-quad:
	@test -n "$(HIL_IFACE)" || { echo "error: pass HIL_IFACE=<host_nic> (e.g. make hil-quad HIL_IFACE=enp3s0)" >&2; exit 2; }
	./artery-sim/run-hil-quad.sh --rebuild --iface "$(HIL_IFACE)" --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

hil-baseline1:
	@test -n "$(HIL_IFACE)" || { echo "error: pass HIL_IFACE=<host_nic> (e.g. make hil-baseline1 HIL_IFACE=enp3s0)" >&2; exit 2; }
	./artery-sim/run-hil-baseline1.sh --rebuild --iface "$(HIL_IFACE)" --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

hil-baseline2:
	@test -n "$(HIL_IFACE)" || { echo "error: pass HIL_IFACE=<host_nic> (e.g. make hil-baseline2 HIL_IFACE=enp3s0)" >&2; exit 2; }
	./artery-sim/run-hil-baseline2.sh --rebuild --iface "$(HIL_IFACE)" --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

hil-baseline3:
	@test -n "$(HIL_IFACE)" || { echo "error: pass HIL_IFACE=<host_nic> (e.g. make hil-baseline3 HIL_IFACE=<nic>)" >&2; exit 2; }
	./artery-sim/run-hil-baseline3.sh --rebuild --iface "$(HIL_IFACE)" --otp "$(OTP)" $(if $(GUI),--gui) $(if $(CSV_PREFIX),--csv-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

hil-baselines:
	@test -n "$(HIL_IFACE)" || { echo "error: pass HIL_IFACE=<host_nic> PI_IP=<pi_ip>" >&2; exit 2; }
	@test -n "$(PI_IP)" || { echo "error: pass PI_IP=<pi_ip> HIL_IFACE=<host_nic>" >&2; exit 2; }
	./artery-sim/run-hil-baselines.sh --rebuild --iface "$(HIL_IFACE)" --pi-ip "$(PI_IP)" --otp "$(OTP)" $(if $(BASELINES),--baselines "$(BASELINES)") $(if $(RUNS),--runs "$(RUNS)") $(if $(GUI),--gui) $(if $(CSV_PREFIX),--suite-prefix "$(CSV_PREFIX)") $(if $(VERBOSE),--verbose)

hil-poornet:
	@test -n "$(HIL_IFACE)" || { echo "error: pass HIL_IFACE=<host_nic> PI_IP=<pi_ip>" >&2; exit 2; }
	@test -n "$(PI_IP)" || { echo "error: pass PI_IP=<pi_ip> HIL_IFACE=<host_nic>" >&2; exit 2; }
	./artery-sim/run-hil-baselines.sh --rebuild --iface "$(HIL_IFACE)" --pi-ip "$(PI_IP)" --otp "$(OTP)" --baselines baseline2_poornet,poornet $(if $(RUNS),--runs "$(RUNS)") $(if $(GUI),--gui) --suite-prefix "$(if $(CSV_PREFIX),$(CSV_PREFIX),results/HIL_RPi3_PoorNet-$(OTP)-$$(date +%Y%m%d-%H%M%S))" $(if $(VERBOSE),--verbose)

plot:
	@test -n "$(FILE)" || { echo "error: pass FILE=<result.csv> from artery-sim/scenario/results/ (e.g. make plot FILE=HIL_RPi3_Suite-...-comparison.csv [OUT=out.png] [FORMAT=png|pdf|svg] [QUIET=1])" >&2; exit 2; }
	python3 ./scripts/plot/plot_results.py "$(FILE)" $(if $(OUT),--out "$(OUT)") $(if $(FORMAT),--format "$(FORMAT)") $(if $(QUIET),--quiet)

proverif verify-security:
	./security/proverif/run-proverif.sh

clean:
	$(MAKE) -C rsu-optee-gateway clean
	rm -rf build artery-sim/build artery-sim/scenario/results artery-sim/scenario/*.sealed \
		artery-sim/scenario/.cmdenv-log .cmdenv-log

help:
	@echo "Targets (pass OTP=ascon or OTP=poly1305, default: ascon):"
	@echo "  make build                                Build rsu-optee-gateway ./app (HOST_SIM self-test + HIL daemon)"
	@echo "  make run [OTP=ascon|poly1305]             Run the 8-scenario OP-TEE gateway self-test"
	@echo "  make vm [OTP=ascon|poly1305]              Sync repo & run self-test in optee-arm64-vm"
	@echo "  make vm-hil [OTP=ascon|poly1305]          Run quad-RSU (rsu[0]..rsu[3]) in optee-arm64-vm (pair with HIL_IFACE=virbr0)"
	@echo "  make rpi3 [PI_IP=<ip>]                    Cross-compile & deploy .ta + ./app for Raspberry Pi 3"
	@echo "  make sim [OTP=ascon|poly1305] [GUI=1] [QUIET=1] [CSV_PREFIX=<path>]  Run CrowNet 5G NR simulation (NR_5G) + export CSVs"
	@echo "  make sim-baseline1 [OTP=ascon|poly1305] [GUI=1] [CSV_PREFIX=<path>]  Run Baseline 1 (full re-bootstrap) 5G NR simulation"
	@echo "  make sim-baseline2 [OTP=ascon|poly1305] [GUI=1] [CSV_PREFIX=<path>]  Run Baseline 2 (reactive Secrecy Forwarding) 5G NR simulation"
	@echo "  make sim-baseline3 [OTP=ascon|poly1305] [GUI=1] [CSV_PREFIX=<path>]  Run Baseline 3 (naive backhaul flooding) 5G NR simulation"
	@echo "  make sim-poornet [OTP=ascon|poly1305] [GUI=1] [CSV_PREFIX=<path>]    Run Poor-Network CTRA Delay-Hiding 5G NR simulation (Full vs. Baseline 2)"
	@echo "  make hil-quad HIL_IFACE=<nic> [OTP=...] [GUI=1] [VERBOSE=1] [CSV_PREFIX=<path>]  Run 5G NR HIL_RPi3_QuadRsu + export CSVs"
	@echo "  make hil-baseline1 HIL_IFACE=<nic> [OTP=...] [GUI=1] [CSV_PREFIX=<path>]  Run standalone Baseline 1 5G NR RPi3 HIL"
	@echo "  make hil-baseline2 HIL_IFACE=<nic> [OTP=...] [GUI=1] [CSV_PREFIX=<path>]  Run standalone Baseline 2 5G NR RPi3 HIL"
	@echo "  make hil-baseline3 HIL_IFACE=<nic> [OTP=...] [GUI=1] [CSV_PREFIX=<path>]  Run standalone Baseline 3 5G NR RPi3 HIL"
	@echo "  make hil-baselines HIL_IFACE=<nic> PI_IP=<ip> [OTP=...] [RUNS=1] [BASELINES=baseline1,baseline2,baseline3,full]  Run sequential RPi3 HIL baseline suite"
	@echo "  make hil-poornet HIL_IFACE=<nic> PI_IP=<ip> [OTP=...] [RUNS=1]            Run Poor-Network CTRA Delay-Hiding RPi3 HIL test (baseline2_poornet vs. poornet)"
	@echo "  make plot FILE=<filename.csv> [OUT=<path>] [FORMAT=png|pdf|svg] [QUIET=1]  Plot any CSV in artery-sim/scenario/results/ as a table"
	@echo "  make proverif / make verify-security      Run ProVerif formal symbolic security verification suite (6 models)"
	@echo "  make clean                                Clean build artifacts, sealed state files, and simulation results"
