GO ?= go
BIN_DIR ?= bin
GO_BUILD_FLAGS := -trimpath -buildvcs=false -ldflags="-buildid="

.PHONY: all build build-ivmeshd build-ivmesh build-ivmesh-control build-ivmesh-tray \
	proto vet test test-sim test-netverify check-schemas clean

all: vet test build

proto:
	buf lint
	buf generate

vet:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 ./...

test-sim:
	$(GO) test -race -count=1 -v ./internal/control/statemachine/...
	$(GO) test -race -count=1 -v ./tests -run 'TestControlSim|TestNo|TestPrivacyBuild'

test-netverify:
	$(GO) test -race -count=1 -v ./tests/...

check-schemas:
	@if grep -rnE --include='*.proto' '\bmap[[:space:]]*<' api/; then \
		echo "ERROR: protobuf map fields are prohibited in ivmesh schemas"; \
		exit 1; \
	fi

build: build-ivmeshd build-ivmesh build-ivmesh-control build-ivmesh-tray

build-ivmeshd:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o $(BIN_DIR)/ivmeshd ./cmd/ivmeshd

build-ivmesh:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o $(BIN_DIR)/ivmesh ./cmd/ivmesh

build-ivmesh-control:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o $(BIN_DIR)/ivmesh-control ./cmd/ivmesh-control

build-ivmesh-tray:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o $(BIN_DIR)/ivmesh-tray ./cmd/ivmesh-tray

clean:
	rm -rf $(BIN_DIR)
