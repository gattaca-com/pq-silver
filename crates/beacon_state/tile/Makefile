CONSENSUS_SPECS_TEST_VERSION ?= v1.7.0-beta.4
# pq-devnet-2 vectors are only published as artifacts of a consensus-specs workflow run.
# Each preset artifact holds just `tests/<preset>/pq`, overlaid on the release above.
# Downloading artifacts needs an authenticated `gh` (CI passes GH_TOKEN).
PQ_TESTS_RUN_ID ?= 46771372083
OUTPUT_DIR := ./consensus-spec-tests
# One tarball per preset; `just test-minimal` reads the minimal one.
PRESETS := mainnet minimal
STAMP := $(OUTPUT_DIR)/.version-$(CONSENSUS_SPECS_TEST_VERSION)-presets
PQ_STAMP := $(OUTPUT_DIR)/.pq-run-$(PQ_TESTS_RUN_ID)
SPECS_API := repos/ethereum/consensus-specs/actions

.PHONY: all clean

all: $(PQ_STAMP)

clean:
	rm -rf *.tar.gz $(OUTPUT_DIR)

# The target is version-stamped, so bumping CONSENSUS_SPECS_TEST_VERSION changes
# the path make looks for and forces a re-download; a plain OUTPUT_DIR target
# would silently keep serving a stale version's fixtures.
$(STAMP):
	rm -rf $(OUTPUT_DIR)
	mkdir -p $(OUTPUT_DIR)
	for preset in $(PRESETS); do \
		curl --progress-bar --location --remote-name --show-error --retry 3 --retry-all-errors --fail \
			"https://github.com/ethereum/consensus-specs/releases/download/$(CONSENSUS_SPECS_TEST_VERSION)/$$preset.tar.gz" && \
		tar -xzf $$preset.tar.gz -C $(OUTPUT_DIR) && \
		rm -f $$preset.tar.gz || exit 1; \
	done
	touch $(STAMP)

# The run's artifacts are uploaded unzipped, so the API serves the raw tarball.
$(PQ_STAMP): $(STAMP)
	rm -f $(OUTPUT_DIR)/.pq-run-*
	for preset in $(PRESETS); do \
		id=$$(gh api "$(SPECS_API)/runs/$(PQ_TESTS_RUN_ID)/artifacts" \
			--jq ".artifacts[] | select(.name == \"$$preset.tar.gz\") | .id") && \
		test -n "$$id" && \
		gh api "$(SPECS_API)/artifacts/$$id/zip" > pq-$$preset.tar.gz && \
		rm -rf $(OUTPUT_DIR)/tests/$$preset/pq && \
		tar -xzf pq-$$preset.tar.gz -C $(OUTPUT_DIR) && \
		rm -f pq-$$preset.tar.gz || exit 1; \
	done
	touch $(PQ_STAMP)
