GLEAN    ?= /home/meganerd/colony-workflows/glean/.build/toolchain/bin/glean
CC       ?= gcc
CLANG    ?= clang
WASM_CC  ?= clang
NVCC     ?= nvcc
NVCC_CC  ?= clang-14
LEAN     ?= lean

CFLAGS   := -O3 -std=c11 -Wall -Wextra -Werror -Wno-unused-function -ffp-contract=off
WFLAGS   := --target=wasm32 -Oz -msimd128 -mbulk-memory -fno-builtin -nostdlib -fvisibility=hidden -ffp-contract=off -Wall -Wextra -Werror -Wno-unused-function -Wl,--strip-all
LAW_INC  := build/pcausal_scm.inc
LAW_SEAL := receipts/seal_pcausal_scm.json

.PHONY: all laws native wasm cuda cuda-sm75 lean glean-true test bench verify-asan-ubsan verify-zero-fma verify-cuda-parity check-loc clean

all: laws native wasm

laws: $(LAW_INC) $(LAW_SEAL)

$(LAW_INC) $(LAW_SEAL): law/pcausal_scm.lean
	@mkdir -p build receipts
	$(GLEAN) --law-cuda --opt --cuda-occ --seal-out $(LAW_SEAL) law/pcausal_scm.lean > $(LAW_INC)

native: bin/pcausal

bin/pcausal: $(LAW_INC) include/pcausal_abi.h src/pcausal_core.c
	@mkdir -p bin
	$(CC) $(CFLAGS) -DPCAUSAL_NATIVE_MAIN src/pcausal_core.c -o bin/pcausal.tmp && mv -f bin/pcausal.tmp bin/pcausal

wasm: wasm/pcausal.wasm

wasm/pcausal.wasm: $(LAW_INC) include/pcausal_abi.h src/pcausal_core.c
	@mkdir -p wasm
	$(WASM_CC) $(WFLAGS) -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/pcausal_core.c -o wasm/pcausal.wasm.tmp && mv -f wasm/pcausal.wasm.tmp wasm/pcausal.wasm

cuda: bin/pcausal_gpu cuda-sm75

bin/pcausal_gpu: $(LAW_INC) include/pcausal_abi.h cuda/pcausal_gpu.cu
	@mkdir -p bin
	$(NVCC) -ccbin $(NVCC_CC) -arch=sm_86 -O3 --fmad=false -I include -Xptxas=-v,--warn-on-local-memory-usage,--warn-on-spills cuda/pcausal_gpu.cu -o bin/pcausal_gpu.tmp && mv -f bin/pcausal_gpu.tmp bin/pcausal_gpu

cuda-sm75: $(LAW_INC) include/pcausal_abi.h cuda/pcausal_gpu.cu
	@mkdir -p build
	$(NVCC) -ccbin $(NVCC_CC) -arch=sm_75 -cubin -O3 --fmad=false -I include -Xptxas=-v,--warn-on-local-memory-usage,--warn-on-spills cuda/pcausal_gpu.cu -o build/pcausal_gpu_sm75.cubin

lean:
	$(LEAN) -DwarningAsError=true lean/PcausalProofs.lean

glean-true: $(LAW_INC) include/pcausal_abi.h src/pcausal_core.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wno-sign-compare -DGLEAN_TRUE -DPCAUSAL_NATIVE_MAIN src/pcausal_core.c -o build/pcausal_glean_true
	./build/pcausal_glean_true verify

verify-asan-ubsan: $(LAW_INC) include/pcausal_abi.h src/pcausal_core.c
	$(CLANG) $(CFLAGS) -fsanitize=address,undefined -fno-sanitize-recover=all -DPCAUSAL_NATIVE_MAIN src/pcausal_core.c -o bin/pcausal_asan
	./bin/pcausal_asan verify
	rm -f bin/pcausal_asan

verify-zero-fma: bin/pcausal
	@! objdump -d bin/pcausal | grep -qE '\b(v?fmadd|v?fmsub|v?fnmadd|v?fnmsub)'
	@! ldd bin/pcausal | grep -q 'libm\.so'
	@echo "CPU zero-FMA and zero-libm gates PASS"

verify-cuda-parity: bin/pcausal_gpu
	./bin/pcausal_gpu 4194304

check-loc:
	@LOC=$$(wc -l < src/pcausal_core.c); echo "pcausal_core.c LOC=$$LOC (budget <= 1100)"; test "$$LOC" -le 1100

test: laws native wasm glean-true verify-asan-ubsan verify-zero-fma check-loc
	@./bin/pcausal verify
	@node bin/pcausal.mjs verify

bench: native wasm
	@./bin/pcausal bench --ops 200000
	@node bin/pcausal.mjs bench --ops 200000

clean:
	rm -rf bin/pcausal bin/pcausal_gpu bin/pcausal_asan wasm/pcausal.wasm build
