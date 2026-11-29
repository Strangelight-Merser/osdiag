IMAGE := osdiag-dev
RUN = docker run --rm --privileged -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE)
# Both architectures embed the same little-endian CO-RE object.
.NOTPARALLEL:
.PHONY: build-docker build-arm64 build-amd64 test-smoke
build-docker:
	docker build -f Dockerfile.dev -t $(IMAGE) .
build-arm64 build-amd64: build-docker
	$(RUN) make dist/osdiag-linux-$(patsubst build-%,%,$@)
test-smoke: build-arm64 build-amd64
	$(RUN) make check-elf
	$(RUN) bash scripts/smoke.sh
build/vmlinux.h:
	mkdir -p build
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@
internal/collect/sched_bpfel.go: bpf/sched.bpf.c bpf/w2.h bpf/reclaim_pair.h bpf/runnable_pair.h bpf/mapping.h build/vmlinux.h internal/collect/generate.go
	go generate ./internal/collect
dist/osdiag-linux-%: internal/collect/sched_bpfel.go $(shell find cmd internal -name '*.go') go.mod go.sum internal/web/index.html
	mkdir -p dist
	git config --global --add safe.directory "$(CURDIR)" 2>/dev/null || true
	CGO_ENABLED=0 GOOS=linux GOARCH=$* go build -trimpath -o $@ ./cmd/osdiag

.PHONY: test-cpu
test-cpu: build-arm64 build-amd64
	docker run --rm --privileged --pid=host -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/test_cpu_contention.sh $(CPU_ARGS)

.PHONY: test-e2e
test-e2e: build-arm64 build-amd64
	docker run --rm --privileged --pid=host --cgroupns=private --tmpfs /tmp:size=512m -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/test_cpu_io_e2e.sh

.PHONY: test-w2
test-w2: build-arm64 build-amd64
	$(RUN) env OSDIAG_KERNEL_TEST=1 go test -count=1 -v -run TestRunnablePairTransitions ./internal/collect
	$(RUN) go test -c -o build/w2.test ./internal/collect
	docker run --rm --privileged --pid=host --cgroupns=private --memory=256m --memory-swap=256m -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash -c 'source scripts/test_w2_v2.sh; build/w2.test -test.v -test.run "^TestRecordedCauseCoverage$$"'

.PHONY: test-overhead
test-overhead: build-arm64 build-amd64
	docker run --rm --privileged --pid=host -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/bench_overhead.sh

.PHONY: check-elf
check-elf: dist/osdiag-linux-arm64 dist/osdiag-linux-amd64
	@set -eu; export LC_ALL=C; for arch in arm64 amd64; do \
		bin=dist/osdiag-linux-$$arch; \
		case $$arch in arm64) expected=AArch64;; amd64) expected='Advanced Micro Devices X86-64';; esac; \
		machine=$$(readelf -hW "$$bin" | sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p'); \
		[ "$$machine" = "$$expected" ] || { echo "$$bin: expected $$expected, got $$machine" >&2; exit 1; }; \
		segments=$$(readelf -lW "$$bin"); dynamic=$$(readelf -dW "$$bin"); \
		if echo "$$segments" | grep -Eq '^[[:space:]]*INTERP[[:space:]]' || echo "$$dynamic" | grep -Fq '(NEEDED)'; then \
			echo "$$bin requires a dynamic loader or shared library" >&2; exit 1; \
		fi; \
		echo "$$bin: $$machine, static ELF"; \
	done

.PHONY: test-external
test-external: build-arm64 build-amd64
	docker run --rm --privileged --pid=host -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/test_external_observe.sh

.PHONY: test-cgroup
test-cgroup: build-arm64 build-amd64
	docker run --rm --privileged --pid=host --cgroupns=host -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/test_cgroup_cpu.sh

.PHONY: test-matrix
test-matrix: build-arm64 build-amd64
	docker run --rm --privileged --pid=host --cgroupns=host -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/test_kernel_matrix.sh

.PHONY: test-redis
test-redis: build-arm64 build-amd64
	bash scripts/test_redis_intervention.sh

.PHONY: test-stress
test-stress: build-arm64 build-amd64
	docker run --rm --privileged --pid=host -v "$(CURDIR):/src" -v /sys/kernel/btf:/sys/kernel/btf:ro $(IMAGE) bash scripts/test_stress_recovery.sh

.PHONY: test-web-js
test-web-js: build-docker
	@mkdir -p build
	docker run --rm -v "$(CURDIR):/src" -e OSDIAG_EXPORT_JS_CASES=/src/build/web_js_cases.json $(IMAGE) go test -count=1 -v -run '^TestEmbeddedJSScoringViaNode$$' ./internal/web
	node scripts/test_web_js_scoring.mjs < build/web_js_cases.json
	@rm -f build/web_js_cases.json
