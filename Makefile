CC       ?= gcc
CLANG    ?= clang
WASM_CC  ?= clang
NVCC     ?= nvcc
NVCC_CC  ?= clang-14
LEAN     ?= lean

CFLAGS   := -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off
WFLAGS   := --target=wasm32 -Oz -msimd128 -mbulk-memory -fno-builtin -nostdlib -fvisibility=hidden -ffp-contract=off -Wall -Wextra -Werror -Wl,--strip-all

.PHONY: all native wasm cuda lean test bench verify-asan-ubsan verify-zero-fma verify-cuda-parity check-loc clean

all: native wasm

native: bin/pcausal

bin/pcausal: include/pcausal_abi.h src/pcausal_core.c
	@mkdir -p bin
	$(CC) $(CFLAGS) -DPCAUSAL_NATIVE_MAIN src/pcausal_core.c -o bin/pcausal.tmp && mv -f bin/pcausal.tmp bin/pcausal

wasm: wasm/pcausal.wasm

wasm/pcausal.wasm: include/pcausal_abi.h src/pcausal_core.c
	@mkdir -p wasm
	$(WASM_CC) $(WFLAGS) -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/pcausal_core.c -o wasm/pcausal.wasm.tmp && mv -f wasm/pcausal.wasm.tmp wasm/pcausal.wasm

cuda: bin/pcausal_gpu

bin/pcausal_gpu: include/pcausal_abi.h cuda/pcausal_gpu.cu
	@mkdir -p bin
	$(NVCC) -ccbin $(NVCC_CC) -arch=sm_86 -O3 --fmad=false -I include -Xptxas=-v,--warn-on-local-memory-usage,--warn-on-spills cuda/pcausal_gpu.cu -o bin/pcausal_gpu.tmp && mv -f bin/pcausal_gpu.tmp bin/pcausal_gpu

lean:
	$(LEAN) -DwarningAsError=true lean/PcausalProofs.lean

verify-asan-ubsan: include/pcausal_abi.h src/pcausal_core.c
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

test: native wasm verify-asan-ubsan verify-zero-fma check-loc
	@./bin/pcausal verify
	@node bin/pcausal.mjs verify

bench: native wasm
	@./bin/pcausal bench --ops 200000
	@node bin/pcausal.mjs bench --ops 200000

clean:
	rm -f bin/pcausal bin/pcausal_gpu bin/pcausal_asan wasm/pcausal.wasm
