GNO ?= gno
GNOROOT ?= $(shell $(GNO) env GNOROOT 2>/dev/null)

.PHONY: deps test fmt local-gno

deps:
	GNOROOT=$(GNOROOT) sh ./scripts/sync-local-deps.sh

test: deps
	GNOROOT=$(GNOROOT) $(GNO) test ./...

fmt:
	$(GNO) fmt -w ./...

local-gno:
	mkdir -p .bin
	cd "$(GNOROOT)" && go build -o "$(CURDIR)/.bin/gno" ./gnovm/cmd/gno
