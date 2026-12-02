# Test entry points. RPM_REMETA_REQUIRE_TOOLS=1 turns "rpm tool not
# installed" skips into failures, so CI can't silently skip the rpm checks.
COVERDIR := $(CURDIR)/.cover
FUZZTIME ?= 60s

.PHONY: test test-short race fuzz cover fixtures compat

build:
	go build ./cmd/rpm-remeta/

test:
	RPM_REMETA_REQUIRE_TOOLS=1 go test ./...

race: # -short: the 4 GiB size test takes minutes under -race
	RPM_REMETA_REQUIRE_TOOLS=1 go test -race -short ./...

test-short: # no rpm tools needed beyond what is installed; skips the 4 GiB test
	go test -short ./...

fuzz:
	go test -run '^$$' -fuzz '^FuzzReadHeader$$' -fuzztime $(FUZZTIME) -fuzzminimizetime 0 .
	go test -run '^$$' -fuzz '^FuzzRead$$' -fuzztime $(FUZZTIME) -fuzzminimizetime 0 .

# Combined unit + functional (subprocess) coverage.
cover:
	rm -rf $(COVERDIR) && mkdir -p $(COVERDIR)
	RPM_REMETA_COVERDIR=$(COVERDIR) go test -count=1 -short -cover \
		-coverpkg=github.com/danudey/rpm-remeta/... ./... -args -test.gocoverdir=$(COVERDIR)
	go tool covdata percent -i $(COVERDIR)
	go tool covdata textfmt -i $(COVERDIR) -o $(COVERDIR)/profile.txt
	go tool cover -func=$(COVERDIR)/profile.txt | tail -1
	@echo "HTML report: go tool cover -html=$(COVERDIR)/profile.txt"

fixtures: # needs rpmbuild, rpmsign, gpg (rpm >= 6)
	testdata/generate.sh

# Check edited packages with rpm 4.x (EL8/9/10), as CI's rpm-compat job does.
# Needs docker (or set DOCKER=podman).
DOCKER ?= docker
COMPAT_IMAGES ?= almalinux:8 almalinux:9 almalinux:10
compat:
	rm -rf $(COVERDIR)/compat && mkdir -p $(COVERDIR)/compat
	go build -o $(COVERDIR)/compat-bin ./cmd/rpm-remeta
	scripts/rpm-compat/generate.sh $(COVERDIR)/compat-bin $(COVERDIR)/compat
	for img in $(COMPAT_IMAGES); do \
		$(DOCKER) run --rm --network none -v $(COVERDIR)/compat:/c:ro,Z -v $(CURDIR)/scripts/rpm-compat:/s:ro,Z $$img sh /s/verify.sh /c || exit 1; \
	done
