GO ?= go
BIN_DIR ?= bin
FUZZTIME ?= 2s
BENCHTIME ?= 50ms

.PHONY: all build build-ivmeshd build-ivmesh build-ivmesh-control build-ivmesh-tray \
	proto vet lint test test-sim test-netverify test-e2e fuzz bench check-schemas clean

all: vet test build

proto:
	buf lint
	buf generate

vet:
	$(GO) vet ./...

lint:
	sloplint check --strictness strict --fail-on minor
	gglint run ./...

check-schemas:
	@if grep -rnE --include='*.proto' '\bmap[[:space:]]*<' api/; then \
		echo "ERROR: protobuf map fields are prohibited in ivmesh schemas"; \
		exit 1; \
	fi

test:
	$(GO) test -race -count=1 ./...

test-sim:
	$(GO) test -race -count=1 -v ./internal/control/statemachine/...
	$(GO) test -race -count=1 -v ./tests -run 'TestControlSim|TestNo|TestBuildAllBinaries'

test-netverify:
	$(GO) test -race -count=1 -v ./tests/...

test-e2e:
	$(GO) test -race -count=1 -v ./tests -run 'TestE2EMultiProcess'

fuzz:
	$(GO) test -run='^$$' -fuzz='^FuzzParseAndClampTCPMSS$$' -fuzztime=$(FUZZTIME) ./internal/dataplane/l3
	$(GO) test -run='^$$' -fuzz='^FuzzOpenFrameAndReplayWindow$$' -fuzztime=$(FUZZTIME) ./internal/crypto/envelope
	$(GO) test -run='^$$' -fuzz='^FuzzWireFrameAndCertUnmarshal$$' -fuzztime=$(FUZZTIME) ./internal/crypto/handshake
	$(GO) test -run='^$$' -fuzz='^FuzzControlCryptoOpen$$' -fuzztime=$(FUZZTIME) ./internal/crypto/controlcrypto
	$(GO) test -run='^$$' -fuzz='^FuzzKeyStoreLoadBytes$$' -fuzztime=$(FUZZTIME) ./internal/crypto/keystore
	$(GO) test -run='^$$' -fuzz='^FuzzDecapsulate$$' -fuzztime=$(FUZZTIME) ./internal/crypto/kem/sntrup1277
	$(GO) test -run='^$$' -fuzz='^FuzzDNSQueryAndResponseFilter$$' -fuzztime=$(FUZZTIME) ./internal/overlay/dns
	$(GO) test -run='^$$' -fuzz='^FuzzParseMDNSAnnouncement$$' -fuzztime=$(FUZZTIME) ./internal/overlay/pair
	$(GO) test -run='^$$' -fuzz='^FuzzMigrateHuJSONAndProxyParser$$' -fuzztime=$(FUZZTIME) ./internal/overlay/interop
	$(GO) test -run='^$$' -fuzz='^FuzzLoadYAMLAndValidate$$' -fuzztime=$(FUZZTIME) ./internal/config

bench:
	$(GO) test -bench=. -benchmem -benchtime=$(BENCHTIME) -run='^$$' \
		./internal/crypto/kem \
		./internal/crypto/sign \
		./internal/crypto/envelope \
		./internal/dataplane/l3 \
		./internal/dataplane/cryptokey \
		./internal/dataplane/acl \
		./internal/control/statemachine \
		./tests

build: build-ivmeshd build-ivmesh build-ivmesh-control build-ivmesh-tray

build-ivmeshd:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -o $(BIN_DIR)/ivmeshd ./cmd/ivmeshd

build-ivmesh:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -o $(BIN_DIR)/ivmesh ./cmd/ivmesh

build-ivmesh-control:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -o $(BIN_DIR)/ivmesh-control ./cmd/ivmesh-control

build-ivmesh-tray:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -o $(BIN_DIR)/ivmesh-tray ./cmd/ivmesh-tray

clean:
	rm -rf $(BIN_DIR)
