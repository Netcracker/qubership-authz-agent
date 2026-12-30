# Targets run one at a time, under -j too, so `make e2e` and `make parity` run
# their stages in the order they list them, and a goal list such as
# `make e2e-images e2e-restart e2e-suite` runs in the order given.
.NOTPARALLEL:

# lint: run all linters against the full tree (mirrors CI super-linter checks).
#
# Requires: golangci-lint, shellcheck, yamllint, npx (markdownlint-cli2),
#           python3, zizmor, helm, docker (for test-stand-files), hadolint,
#           kubeconform, trivy.  Install zizmor/yamllint: pip install yamllint zizmor
#           Install hadolint/kubeconform/trivy: mise install (versions in mise.toml)
# lint-go is the Go part of lint, and the pre-commit hook runs it too. It lints
# every Go module with the configuration super-linter reads, which also runs
# the ruleguard rules under tools/ruleguard (rules.go and redirect/rules.go).
# golangci-lint does not invalidate its cache when only a rule file changes:
# run `golangci-lint cache clean` after editing a rule.
# A bare make runs all of lint, not lint-go, the first rule below.
.DEFAULT_GOAL := lint
GOLANGCI_LINT := golangci-lint run -c $(CURDIR)/.github/linters/.golangci.yml

lint-go:
	@echo "[lint] Go — root module"
	$(GOLANGCI_LINT) ./...
	$(GOLANGCI_LINT) --build-tags paritytest,charttest ./components/authz-agent/...
	@echo "[lint] Go — test/parity/suite"
	cd test/parity/suite && $(GOLANGCI_LINT) ./...
	@echo "[lint] Go — test/integration/testify"
	cd test/integration/testify && $(GOLANGCI_LINT) --build-tags integration ./...
	@echo "[lint] Go — test/suitecheck"
	cd test/suitecheck && $(GOLANGCI_LINT) ./...
	@echo "[lint] Go — test/integration/pipstub"
	cd test/integration/pipstub && $(GOLANGCI_LINT) ./...
	@echo "[lint] Go — test/integration/tenantmanager"
	cd test/integration/tenantmanager && $(GOLANGCI_LINT) ./...
	@echo "[lint] Go — tools/mutationreport"
	cd tools/mutationreport && $(GOLANGCI_LINT) ./...

lint: test-stand-files lint-go
	@echo "[lint] Shell"
	find . -name '*.sh' -not -path './.git/*' | xargs shellcheck --severity=error
	@echo "[lint] YAML"
	find . \( -name '*.yml' -o -name '*.yaml' \) \
	    -not -path './.git/*' \
	    -not -path './node_modules/*' \
	    -not -path './helm-templates/*/templates/*.yaml' \
	  | xargs $${YAMLLINT_BIN:-$${HOME}/.local/bin/yamllint} -c .github/linters/.yaml-lint.yml
	@echo "[lint] Markdown"
	npx --yes markdownlint-cli2 --config .github/linters/.markdown-lint.yml "**/*.md" "#node_modules" \
	    "#apm_modules" "#.agents" "#.claude/rules" "#.claude/skills" "#.cursor/rules"
	@echo "[lint] Dockerfiles and rendered charts"
	bash test/scripts/lint-images-and-charts.sh
	@echo "[lint] GitHub Actions (zizmor)"
	$${ZIZMOR_BIN:-$${HOME}/.local/bin/zizmor} --config .github/linters/zizmor.yaml \
	    .github/workflows/*.yaml .github/workflows/*.yml
	@echo "[lint] All checks passed."

# install-hooks: point git at the bundled hooks directory.
install-hooks:
	git config core.hooksPath .githooks
	@echo "[install-hooks] pre-commit hook active (core.hooksPath=.githooks)"

# test-jayway: compare internal/jsonpath with Jayway JsonPath on the JVM.
# Needs java 17 or later and mvn; Maven resolves the Jayway jars from
# testdata/jayway/pom.xml. Set JSONPATH_COMPARISON_DIR to a checkout of
# github.com/cburgmer/json-path-comparison to run its queries too, and
# JAYWAY_SUITE_CALLS to the directory jayway-suite-calls wrote to run the
# paths and documents of Jayway's own tests.
JAYWAY_DIR := internal/jsonpath/testdata/jayway
test-jayway:
	mvn -q -B -f $(JAYWAY_DIR)/pom.xml dependency:build-classpath -Dmdep.outputFile=$(CURDIR)/$(JAYWAY_DIR)/target/classpath.txt
	test -s $(JAYWAY_DIR)/target/classpath.txt
	JAYWAY_CLASSPATH="$$(cat $(JAYWAY_DIR)/target/classpath.txt)" go test -count=1 -tags jayway -run Jayway ./internal/jsonpath/

# complexity-tests: run the tests that check how the cost of an act grows with
# the size of its input: in each package, the Test functions of its *_test.go
# files under the complexity build tag, and no other test of the package,
# which go test ./... runs already. They measure the bytes and the CPU time of
# the whole process and take minutes, so go test ./... leaves them out. The
# packages run one after another, and the target fails where any of them does.
# COMPLEXITY_TIMEOUT stops a hung test with a goroutine dump before the CI
# job's own limit kills it without one.
COMPLEXITY_TIMEOUT ?= 30m
COMPLEXITY_FILES = $(shell git grep --untracked -lw -e '^//go:build .*complexity' -- '*_test.go')
COMPLEXITY_PACKAGES = $(sort $(dir $(COMPLEXITY_FILES)))
# complexity_tests is the -run alternation of the Test functions that the
# tagged files of the package directory $(1) declare.
complexity_tests = $(shell git grep --untracked -h -o -E '^func Test[A-Za-z0-9_]+' -- \
	$(foreach f,$(COMPLEXITY_FILES),$(if $(filter $(1),$(dir $(f))),$(f))) | sed 's/^func //' | sort -u | paste -sd'|' -)
complexity-tests:
	@test -n "$(COMPLEXITY_PACKAGES)" || { echo "complexity-tests: no *_test.go file has a //go:build line with the complexity tag" >&2; exit 1; }
	@status=0; $(foreach p,$(COMPLEXITY_PACKAGES),\
	tests='$(call complexity_tests,$(p))'; \
	if [ -z "$$tests" ]; then echo "complexity-tests: no func Test in the tagged files of $(p)" >&2; status=1; \
	else echo "go test -count=1 -timeout $(COMPLEXITY_TIMEOUT) -tags complexity -run '^($$tests)$$' ./$(p)"; \
	go test -count=1 -timeout $(COMPLEXITY_TIMEOUT) -tags complexity -run "^($$tests)\$$" ./$(p) || status=1; fi;) \
	exit $$status

# fuzz-checkfilter: fuzz FuzzCheckFilter for FUZZTIME, which draws a tree from
# the fuzzer's bytes and fails where check/filter admits a row check/resource
# denies, or leaves out one that no rule of ADR-0099 leaves out. A failing input lands
# in internal/regogen/testdata/fuzz/FuzzCheckFilter, where go test runs it
# from then on. CI does not run it.
FUZZTIME ?= 1m
fuzz-checkfilter:
	go test -run '^$$' -fuzz '^FuzzCheckFilter$$' -fuzztime $(FUZZTIME) ./internal/regogen/

# jayway-suite-calls: run the tests of Jayway JsonPath with the agent in
# testdata/jayway/recorder, which writes the path and the document of every
# read they make into JAYWAY_SUITE_CALLS, replacing the calls-*.jsonl files a
# previous run left there. Set JAYWAY_SRC_DIR to a checkout of
# github.com/json-path/JsonPath at tag json-path-2.9.0. Its Gradle 7.4.2 runs
# on java 17, not on 21. A failing Jayway test does not fail the target.
jayway-suite-calls:
	test -n "$(JAYWAY_SRC_DIR)" -a -n "$(JAYWAY_SUITE_CALLS)"
	mvn -q -B -f $(JAYWAY_DIR)/recorder/pom.xml package
	rm -f "$(JAYWAY_SUITE_CALLS)"/calls-*.jsonl
	cd "$(JAYWAY_SRC_DIR)" && ./gradlew --quiet --no-daemon \
	    --init-script $(CURDIR)/$(JAYWAY_DIR)/recorder/record.gradle \
	    -PrecorderJar=$(CURDIR)/$(JAYWAY_DIR)/recorder/target/recorder.jar \
	    -PrecorderOut="$(abspath $(JAYWAY_SUITE_CALLS))" \
	    :json-path:test :json-path-assert:test

# mutation-diff: run mutago on the Go lines that the working tree changes since
# the merge base of HEAD and MUTATION_BASE, in the packages of the changed
# files, and print a report of every mutant on those lines that no test kills,
# grouped by file and line, with what to do about each. The whole report, with
# each mutant's diff, and mutago's own files go to test/artifacts/mutation/.
# The target exits 0 when mutago completed its run, whether or not a mutant
# survived, or found no built file to mutate; with mutago's exit status, or 3,
# when the run did not complete; and with 2 for its own errors. The report says
# which. File and mutator settings are in .mutago.yml, and mutago's
# version is in tools/mutago/go.mod. See "Mutation testing of a change" in
# README.md.
MUTATION_BASE ?= origin/main
# Unset, a mutant's tests may run 5 times as long as the slowest clean test run
# of the changed packages. Set, MUTATION_TIMEOUT seconds bound the clean runs
# and every mutant.
MUTATION_TIMEOUT ?=
# mutago parses the output of a plain git diff (quality-gates/mutago#353), so
# the settings that change its colors, its prefixes, or the quoting of its paths
# are overridden for the run, after any GIT_CONFIG_* entries the caller
# exported. GIT_CONFIG_PARAMETERS, which git -c exports and git reads after
# those entries, is unset. diff.external cannot be overridden this way, so the
# report names its scope when the run finds no changed line.
MUTATION_GIT_CONFIG := color.diff=false diff.mnemonicPrefix=false diff.noprefix=false \
	diff.srcPrefix=a/ diff.dstPrefix=b/ core.quotePath=false

# mutago writes its reports into the root only when the run completes, so those
# of an earlier run go first. A baseline file that does not exist keeps a
# mutago-baseline.json in the checkout from accepting a survivor. mutago runs
# from the root with go.work in effect; its own module stays out of go.work.
mutation-diff:
	@rm -f mutago-agentic.json mutago-summary.json test/artifacts/mutation/mutago-agentic.json \
	  test/artifacts/mutation/mutago-summary.json test/artifacts/mutation/mutago.log test/artifacts/mutation/report.txt; \
	mkdir -p test/artifacts/mutation; \
	n=$${GIT_CONFIG_COUNT:-0}; \
	for setting in $(MUTATION_GIT_CONFIG); do \
	  export "GIT_CONFIG_KEY_$$n=$${setting%%=*}" "GIT_CONFIG_VALUE_$$n=$${setting#*=}"; \
	  n=$$((n + 1)); \
	done; \
	export GIT_CONFIG_COUNT=$$n; \
	unset GIT_EXTERNAL_DIFF GIT_CONFIG_PARAMETERS; \
	if ! git rev-parse --verify --quiet "$(MUTATION_BASE)^{commit}" >/dev/null; then \
	  echo "mutation-diff: MUTATION_BASE=$(MUTATION_BASE) is not a commit in this clone. Fetch the remote it names, or set MUTATION_BASE to the base branch of the pull request on a remote you have fetched." >&2; \
	  exit 2; \
	fi; \
	if ! base=$$(git merge-base HEAD "$(MUTATION_BASE)"); then \
	  base="$(MUTATION_BASE)"; \
	  echo "mutation-diff: HEAD and $(MUTATION_BASE) have no merge base in this clone, so the diff starts at the tip of $(MUTATION_BASE) and takes in lines this branch did not change; in a shallow clone, run git fetch --unshallow first." >&2; \
	fi; \
	files=$$(git diff --name-only --no-color --diff-filter=d "$$base" -- '*.go' ':!:*_test.go' ':!:test/' ':!:**/testdata/**') || exit 2; \
	if [ -z "$$files" ]; then \
	  echo "mutation-diff: no Go file outside test/ changed since $$base; nothing to mutate."; \
	  exit 0; \
	fi; \
	dirs=$$(for f in $$files; do d=$${f%/*}; [ "$$d" = "$$f" ] && d=.; echo "./$$d"; done | sort -u); \
	mutago=$$(cd tools/mutago && GOWORK=off go tool -n mutago) || exit 2; \
	go build -o test/artifacts/mutation/mutation-report ./tools/mutationreport || exit 2; \
	external=$$(git config --show-scope --get diff.external); \
	echo "mutation-diff: mutating the lines changed since $$base in" $$dirs; \
	"$$mutago" --config=.mutago.yml --baseline="$$(mktemp -u)" --git-diff-lines --git-diff-base="$$base" \
	  $(if $(MUTATION_TIMEOUT),--exec-timeout=$(MUTATION_TIMEOUT),--timeout-coefficient=5) \
	  --fail-on-escaped --quiet --no-diffs --output-statuses=ex --logger-agentic-json --logger-summary-json \
	  $$dirs >test/artifacts/mutation/mutago.log 2>&1; \
	status=$$?; \
	for report in mutago-agentic.json mutago-summary.json; do \
	  if [ -f "$$report" ]; then mv -f "$$report" test/artifacts/mutation/; fi; \
	done; \
	test/artifacts/mutation/mutation-report -dir test/artifacts/mutation -base "$(MUTATION_BASE)" \
	  -merge-base "$$base" -status "$$status" -diff-external "$$external" $$files

# ── kind end-to-end ──────────────────────────────────────────────────────────
# Install the chart on a kind cluster and run the runtime suite against it.
# `make e2e` runs every step; CI calls the same targets one by one. See
# test/k8s/README.md.
KIND_CLUSTER ?= authz-e2e
E2E_NAMESPACE ?= authz-e2e
E2E_ARTIFACTS ?= test/artifacts/kind
E2E_KUBECTL := kubectl --context kind-$(KIND_CLUSTER) -n $(E2E_NAMESPACE)
E2E_HELM := helm --kube-context kind-$(KIND_CLUSTER) -n $(E2E_NAMESPACE)
# Extra arguments for the installs of the agent and authz-policy-admin charts,
# for example E2E_HELM_ARGS='--set IMAGE_PULL_POLICY=Never'. The test stand
# reads TAG and IMAGE_PULL_POLICY too, for images of its own, so it takes
# TEST_STAND_HELM_ARGS instead.
E2E_HELM_ARGS ?=
TEST_STAND_HELM_ARGS ?=
# How long `helm test` waits for each suite Job. A suite that runs longer
# raises this together with suite.activeDeadlineSeconds in its values.
E2E_SUITE_TIMEOUT ?= 15m
PARITY_SUITE_TIMEOUT ?= 15m
# How long a suite container may take to start before the suite target gives up.
SUITE_START_SECONDS ?= 180
# Where the suites send their requests: the chart's Service, which fronts the
# agent Pod.
E2E_BASE_URL ?= http://authz-agent:8080
# A suite pointed at another E2E_BASE_URL must not ask the local agent to pull
# and then assert against an agent that did not.
E2E_PULL_URL_ARGS = $(if $(call given,E2E_BASE_URL),--set suite.env.AGENT_PULL_URL=)
PARITY_AC_BASE_URL ?= http://authz-agent:8080
# A suite pointed at another PARITY_AC_BASE_URL must not ask the local agent
# to pull and then assert against an agent that did not.
PARITY_PULL_URL_ARGS = $(if $(call given,PARITY_AC_BASE_URL),--set suite.env.PARITY_AGENT_PULL_URL=)
E2E_IMAGES := authz-agent authz-policy-admin pip-stub tenant-manager \
              authz-runtime-suite authz-parity-suite
TEST_STAND_CHART := helm-templates/authz-test-stand

e2e: e2e-cluster e2e-images e2e-harness e2e-install e2e-suite

e2e-cluster:
	kind get clusters | grep -qx $(KIND_CLUSTER) || kind create cluster --name $(KIND_CLUSTER) --wait 2m

# The images of the runtime stand as local/<name>:ci, which the e2e and the
# docker-e2e targets share. Keycloak is the public image and is not built here.
# The agent is built with the paritytest tag, so the parity suite can ask it to
# load the policies instead of waiting a pull interval; the runtime suite does
# the same.
stand-images:
	docker build -t local/authz-agent:ci               --build-arg GO_BUILD_TAGS=paritytest -f build/authz-agent/Dockerfile .
	docker build -t local/authz-policy-admin:ci        -f build/authz-policy-admin/Dockerfile .
	docker build -t local/pip-stub:ci                  -f test/integration/pipstub/Dockerfile test/integration/pipstub
	docker build -t local/tenant-manager:ci            -f test/integration/tenantmanager/Dockerfile test/integration/tenantmanager
	docker build -t local/authz-runtime-suite:ci       -f test/integration/testify/Dockerfile .
# Adds the image of the parity suite and loads all six into the kind cluster.
e2e-images: stand-images
	docker build -t local/authz-parity-suite:ci        -f test/parity/suite/Dockerfile .
	kind load docker-image --name $(KIND_CLUSTER) $(addprefix local/,$(addsuffix :ci,$(E2E_IMAGES)))

# The realm and stub files the test-stand chart reads from files/: the realms
# of test/k8s/authn/ and test/k8s/parity/idp-seed/, the users of
# test/parity/suite/testdata/realm/, and the pip-stub rule files. The transfer
# image generates the same files in the same Dockerfile stage.
test-stand-files:
	rm -rf $(TEST_STAND_CHART)/files
	docker build --target chart-files --output type=local,dest=$(TEST_STAND_CHART)/files -f build/authz-agent-transfer/Dockerfile .

# Installs or upgrades the test-stand release with the helm arguments $(4).
# A dev-mode Keycloak mints new realm keys every time its container starts, and
# an agent that is already running keeps the JWKS it fetched at start, so the
# suite fails at setup.wait_for_agent. After the upgrade, an installed agent
# with a container older than the newest container of the Keycloak Deployment
# $(3) is restarted. The check reads the cluster rather than what this upgrade
# changed, so a retry after a failed upgrade that replaced Keycloak still
# restarts the agent. RFC 3339 timestamps in UTC sort as text.
# $(1) is kubectl, $(2) is helm.
define upgrade-test-stand
$(2) upgrade authz-test-stand $(TEST_STAND_CHART) $(4) --wait --timeout 10m
	started='{range .items[*]}{range .status.containerStatuses[*]}{.state.running.startedAt}{"\n"}{end}{end}'; \
	idp=$$($(1) get pods -l app=$(3) -o jsonpath="$$started" | sed '/^$$/d' | sort | tail -n 1); \
	agent=$$($(1) get pods -l name=authz-agent -o jsonpath="$$started" | sed '/^$$/d' | sort | head -n 1); \
	if [ -n "$$idp" ] && [ -n "$$agent" ] && [ "$$agent" != "$$idp" ] && \
	   [ "$$(printf '%s\n%s\n' "$$agent" "$$idp" | sort | head -n 1)" = "$$agent" ]; then \
		echo "authz-agent started at $$agent, before Keycloak got new realm keys at $$idp; restarting authz-agent."; \
		$(1) rollout restart deploy/authz-agent && $(1) rollout status deploy/authz-agent --timeout=3m; \
	fi
endef

# Non-empty when the variable $(1) was given on the command line or in the
# environment rather than taken from its default in this file.
given = $(filter command line environment override,$(origin $(1)))

# Creates the namespace $(1) unless it exists and labels it to enforce the
# restricted Pod Security Standard, before the harness installs a release in
# it. The API server then refuses a Pod of the test stand or of a chart that
# breaks the standard, and the target that installs the release fails. A Pod
# already running when the label is added keeps running until it is replaced.
# Enforce checks Pods only; warn also checks the Deployment or Job, so Helm
# prints the violation as soon as it applies the release instead of only
# waiting out --wait.
define restricted-namespace
kubectl --context kind-$(KIND_CLUSTER) get namespace $(1) >/dev/null 2>&1 || kubectl --context kind-$(KIND_CLUSTER) create namespace $(1)
kubectl --context kind-$(KIND_CLUSTER) label namespace $(1) --overwrite pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/warn=restricted
endef

# The test stand of test/k8s/test-stand-values.yaml: Keycloak with the realms
# of test/k8s/authn/, the two stubs, the tenant-manager emulator, the M2M
# client-credentials Secret the chart expects the platform to provision, and
# the runtime suite Job, which e2e-suite runs.
e2e-harness: test-stand-files
	$(call restricted-namespace,$(E2E_NAMESPACE))
	$(call upgrade-test-stand,$(E2E_KUBECTL),$(E2E_HELM),keycloak,--install -f test/k8s/test-stand-values.yaml --set-file suite.envFile=test/runtime-suite.env --set suite.env.BASE_URL=$(E2E_BASE_URL) $(E2E_PULL_URL_ARGS) $(TEST_STAND_HELM_ARGS))

# The stub first: the agent reports Ready only once it has pulled its policies,
# so its --wait would run out with no policy source to pull from. Each chart
# takes its dev resource profile, since values.yaml carries no sizing.
e2e-install:
	$(E2E_HELM) upgrade --install authz-policy-admin helm-templates/authz-policy-admin -f helm-templates/authz-policy-admin/resource-profiles/dev.yaml -f test/k8s/policy-admin-values.yaml --wait --timeout 5m $(E2E_HELM_ARGS)
	$(E2E_HELM) upgrade --install authz-agent helm-templates/authz-agent -f helm-templates/authz-agent/resource-profiles/dev.yaml -f test/k8s/values.yaml --wait --timeout 5m $(E2E_HELM_ARGS)

# `helm test` runs the suite Job of the test stand and exits with its outcome.
# Without --logs it prints no log, and --logs reads Pods only, so the target
# streams the Job's log itself.
# `kubectl logs` fails until the Job has a Pod whose container has started, so
# the loop polls until SUITE_START_SECONDS have passed since helm test began;
# --pod-running-timeout keeps one attempt from waiting the default 20 s for a
# Pod. A container that has not started by then, for example on
# ErrImageNeverPull or a Pod the Job cannot create, will not: the target prints
# the Pods and stops helm test rather than wait out its timeout. The loop also
# ends when helm test exits on its own, for example when the release is missing.
# Once the log ends, a Job that failed stops helm test too: Helm 4.0 to 4.1.0
# wait out --timeout on a failed Job, so the target reads the Job's status for
# up to a minute rather than rely on helm to notice.
# $(1) is kubectl, $(2) is helm, $(3) is the Job name, $(4) is how long helm
# waits for the Job, no shorter than its suite.activeDeadlineSeconds.
define run-suite
$(1) delete job $(3) --ignore-not-found --wait
$(2) test authz-test-stand --timeout $(4) & helm_pid=$$!; \
	deadline=$$(( $$(date +%s) + $(SUITE_START_SECONDS) )); started=; \
	while kill -0 $$helm_pid 2>/dev/null; do \
		if $(1) logs job/$(3) --pod-running-timeout=2s >/dev/null 2>&1; then started=1; break; fi; \
		if [ "$$(date +%s)" -ge "$$deadline" ]; then \
			echo "The $(3) container did not start within $(SUITE_START_SECONDS) seconds:"; \
			$(1) get pods -l job-name=$(3) -o wide; \
			kill $$helm_pid; wait $$helm_pid; exit 1; \
		fi; \
		sleep 2; \
	done; \
	if [ -n "$$started" ]; then $(1) logs -f job/$(3); else $(1) logs job/$(3) 2>/dev/null || true; fi; \
	deadline=$$(( $$(date +%s) + 60 )); \
	while kill -0 $$helm_pid 2>/dev/null && [ "$$(date +%s)" -lt "$$deadline" ]; do \
		if [ "$$($(1) get job/$(3) -o jsonpath='{.status.failed}' 2>/dev/null)" -gt 0 ] 2>/dev/null; then \
			echo "The $(3) Job failed; stopping helm test."; \
			kill $$helm_pid; wait $$helm_pid; exit 1; \
		fi; \
		sleep 2; \
	done; \
	wait $$helm_pid
endef

# The suite Job reads E2E_BASE_URL from the release values. Given explicitly,
# it is written there before the run; otherwise the run keeps the URL the
# release has.
e2e-suite: $(if $(call given,E2E_BASE_URL),test-stand-files)
ifneq ($(call given,E2E_BASE_URL),)
	$(call upgrade-test-stand,$(E2E_KUBECTL),$(E2E_HELM),keycloak,--reuse-values --set suite.env.BASE_URL=$(E2E_BASE_URL) $(E2E_PULL_URL_ARGS))
endif
	$(call run-suite,$(E2E_KUBECTL),$(E2E_HELM),runtime-suite,$(E2E_SUITE_TIMEOUT))

# `make e2e-images` rebuilds the local images under the same tags, and a
# running Pod keeps the old content: the kubelet never re-reads a tag it
# already has. Restart every Deployment that runs a local image and wait until
# it is Ready again, so the next `e2e-suite` tests the new build. Keycloak runs
# the public image; `make e2e-harness` restarts it when a realm file changes,
# and the agent with it.
E2E_LOCAL_DEPLOYMENTS := authz-agent authz-policy-admin pip-stub entitlements-mock tenant-manager
e2e-restart:
	$(E2E_KUBECTL) rollout restart $(addprefix deploy/,$(E2E_LOCAL_DEPLOYMENTS))
	for d in $(E2E_LOCAL_DEPLOYMENTS); do $(E2E_KUBECTL) rollout status deploy/$$d --timeout=3m || exit 1; done

# Everything needed to read a failed run: every container log on the node and
# the namespace events.
e2e-logs:
	mkdir -p $(E2E_ARTIFACTS)
	kind export logs --name $(KIND_CLUSTER) $(E2E_ARTIFACTS)/cluster
	$(E2E_KUBECTL) get events --sort-by=.lastTimestamp > $(E2E_ARTIFACTS)/events.txt

e2e-down:
	kind delete cluster --name $(KIND_CLUSTER)

# ── parity replay on kind ────────────────────────────────────────────────────
# The parity suite (test/parity) against the chart, in its own namespace so its
# Keycloak realms and Service names match the Compose parity stack. Shares the
# cluster and the images with the e2e targets above.
PARITY_NAMESPACE ?= authz-parity
PARITY_KUBECTL := kubectl --context kind-$(KIND_CLUSTER) -n $(PARITY_NAMESPACE)
PARITY_HELM := helm --kube-context kind-$(KIND_CLUSTER) -n $(PARITY_NAMESPACE)

parity: e2e-cluster e2e-images parity-harness parity-install parity-suite

# The test stand of test/k8s/parity/test-stand-values.yaml: Keycloak with the
# realms of test/k8s/parity/idp-seed/ and the users of
# test/parity/suite/testdata/realm/, pip-mock,
# entitlements-mock, the M2M client-credentials Secret for the parity-m2m
# client of the cloud-common realm, and the parity suite Job, which
# parity-suite runs.
parity-harness: test-stand-files
	$(call restricted-namespace,$(PARITY_NAMESPACE))
	$(call upgrade-test-stand,$(PARITY_KUBECTL),$(PARITY_HELM),idp,--install -f test/k8s/parity/test-stand-values.yaml --set suite.env.PARITY_AC_BASE_URL=$(PARITY_AC_BASE_URL) $(PARITY_PULL_URL_ARGS) $(TEST_STAND_HELM_ARGS))

# The stub first, as in e2e-install.
parity-install:
	$(PARITY_HELM) upgrade --install authz-policy-admin helm-templates/authz-policy-admin -f helm-templates/authz-policy-admin/resource-profiles/dev.yaml -f test/k8s/parity/policy-admin-values.yaml --wait --timeout 5m $(E2E_HELM_ARGS)
	$(PARITY_HELM) upgrade --install authz-agent helm-templates/authz-agent -f helm-templates/authz-agent/resource-profiles/dev.yaml -f test/k8s/parity/values.yaml --wait --timeout 5m $(E2E_HELM_ARGS)

# As e2e-suite, for PARITY_AC_BASE_URL.
parity-suite: $(if $(call given,PARITY_AC_BASE_URL),test-stand-files)
ifneq ($(call given,PARITY_AC_BASE_URL),)
	$(call upgrade-test-stand,$(PARITY_KUBECTL),$(PARITY_HELM),idp,--reuse-values --set suite.env.PARITY_AC_BASE_URL=$(PARITY_AC_BASE_URL) $(PARITY_PULL_URL_ARGS))
endif
	$(call run-suite,$(PARITY_KUBECTL),$(PARITY_HELM),parity-suite,$(PARITY_SUITE_TIMEOUT))

# The parity counterpart of e2e-restart, for the same reason.
PARITY_LOCAL_DEPLOYMENTS := authz-agent authz-policy-admin pip-mock entitlements-mock
parity-restart:
	$(PARITY_KUBECTL) rollout restart $(addprefix deploy/,$(PARITY_LOCAL_DEPLOYMENTS))
	for d in $(PARITY_LOCAL_DEPLOYMENTS); do $(PARITY_KUBECTL) rollout status deploy/$$d --timeout=3m || exit 1; done

parity-logs:
	mkdir -p $(E2E_ARTIFACTS)/parity
	kind export logs --name $(KIND_CLUSTER) $(E2E_ARTIFACTS)/parity/cluster
	$(PARITY_KUBECTL) get events --sort-by=.lastTimestamp > $(E2E_ARTIFACTS)/parity/events.txt

# ── The Docker target (ADR-0101, #239) ───────────────────────────────────

# The docker-e2e targets run the Compose example of deploy/docker with
# test/docker/compose.yaml as an override file. The override replaces the
# release image with the agent of `make stand-images`, and adds Keycloak, the
# policy source, the PIP stubs, and tenant-manager.
DOCKER_E2E := docker compose -p authz-docker-e2e -f deploy/docker/compose.yaml -f test/docker/compose.yaml
DOCKER_E2E_ARTIFACTS ?= test/artifacts/docker
# Bounds `docker compose up --wait` at the slowest healthy start (Keycloak's
# 60 retries of 5s plus the agent's 60s start_period and healthcheck retries).
DOCKER_E2E_WAIT_TIMEOUT ?= 420

# Builds the images, starts the stand, and runs the suite, as the job
# `Docker end-to-end` does. The three run one after another even under -j.
docker-e2e:
	$(MAKE) stand-images
	$(MAKE) docker-e2e-up
	$(MAKE) docker-e2e-suite

# Starts the stand afresh and waits until the agent is ready, which it is only
# once it has pulled its policies. Every container is created anew, so Keycloak
# imports the realm files as they are now and the agent loads the keys of that
# Keycloak. Because deploy/docker/compose.yaml keeps `restart: unless-stopped`,
# an agent that exits at start is restarted until DOCKER_E2E_WAIT_TIMEOUT
# expires, when Compose fails and names the service that did not become
# healthy. The credentials are those of the client of the cloud-common realm in
# test/k8s/authn. The agent and Keycloak run as UIDs that own none of the
# bind-mounted paths, so the target makes every bind-mounted host directory and
# file readable by every UID.
docker-e2e-up:
	mkdir -p test/docker/secret
	printf test-app-client >test/docker/secret/username
	printf test-app-secret >test/docker/secret/password
	chmod -R a+rX test/docker/secret test/docker/authz test/k8s/authn
	$(DOCKER_E2E) up --detach --wait --wait-timeout $(DOCKER_E2E_WAIT_TIMEOUT) --force-recreate --renew-anon-volumes

# Runs TestRuntimeSuite against the stand docker-e2e-up started, prints its log
# as it runs, and keeps the log in $(DOCKER_E2E_ARTIFACTS)/suite.log. With
# --no-deps, run neither starts nor recreates another service, so a stand that
# no longer matches the files and images it was started from keeps running as
# it is, and the agent keeps the keys of its Keycloak. The suite binary fails a
# full run on a skipped step, and its TestMain fails any run in which no step
# ran without skipping (test/suitecheck).
docker-e2e-suite:
	mkdir -p $(DOCKER_E2E_ARTIFACTS)
	{ $(DOCKER_E2E) run --rm --no-TTY --no-deps runtime-suite 2>&1; echo $$? >$(DOCKER_E2E_ARTIFACTS)/suite.status; } \
		| tee $(DOCKER_E2E_ARTIFACTS)/suite.log; \
	exit $$(cat $(DOCKER_E2E_ARTIFACTS)/suite.status)

docker-e2e-logs:
	mkdir -p $(DOCKER_E2E_ARTIFACTS)
	$(DOCKER_E2E) ps --all >$(DOCKER_E2E_ARTIFACTS)/ps.txt
	$(DOCKER_E2E) logs --no-color --timestamps >$(DOCKER_E2E_ARTIFACTS)/compose.log

docker-e2e-down:
	$(DOCKER_E2E) down --volumes --remove-orphans

.PHONY: lint install-hooks test-jayway complexity-tests fuzz-checkfilter jayway-suite-calls mutation-diff e2e e2e-cluster e2e-images test-stand-files e2e-harness e2e-install e2e-suite e2e-restart e2e-logs e2e-down parity parity-harness parity-install parity-suite parity-restart parity-logs lint-go stand-images docker-e2e docker-e2e-up docker-e2e-suite docker-e2e-logs docker-e2e-down
