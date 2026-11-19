# NOVA OS build.  `make` builds build/nova.iso; `make test` boots it and checks it.

BUILD    := build
ISO      := $(BUILD)/nova.iso
KERNEL   := kernel/target/x86_64-unknown-none/release/nova-kernel
LIMINE   := vendor/limine
NOVACELL := tools/novacell/target/release/novacell

# The cell-signing key lives OUTSIDE the repository so it can never be committed.
# The kernel embeds only the public half (build/keys/cell-signing.pub).
KEY_DIR  ?= $(HOME)/.config/nova/keys
SECRET   := $(KEY_DIR)/cell-signing.key
TRUST    := $(BUILD)/keys/cell-signing.pub
LUMEN_CELLS := $(patsubst lumen-apps/%.lm,$(BUILD)/cells/%.cell,$(wildcard lumen-apps/*.lm))
CELLS    := $(patsubst cells/%,$(BUILD)/cells/%.cell,$(wildcard cells/*)) $(LUMEN_CELLS)

# Use the prebuilt bare-metal standard library if rustup has it; otherwise build
# core/alloc from source (needs the library sources in the sysroot, see docs/BUILDING.md).
SYSROOT := $(shell rustc --print sysroot)
ifeq ($(wildcard $(SYSROOT)/lib/rustlib/x86_64-unknown-none),)
CARGO_ENV   := RUSTC_BOOTSTRAP=1
CARGO_FLAGS := --locked -Zbuild-std=core,alloc,compiler_builtins -Zbuild-std-features=compiler-builtins-mem
else
CARGO_FLAGS := --locked --config .cargo/vendored.toml
endif

.PHONY: webcheck all kernel apps iso keys cells run run-headless test fonts clean wasm wasmcheck fscheck fmtcheck vtcheck claude-code

all: iso

$(NOVACELL): $(wildcard tools/novacell/src/*.rs) tools/novacell/Cargo.toml
	cd tools/novacell && cargo build -q --release --locked

# Create a development signing key on first build. Never overwrites an existing key.
$(SECRET): | $(NOVACELL)
	$(NOVACELL) keygen $(KEY_DIR)

$(TRUST): $(SECRET)
	@mkdir -p $(dir $@)
	cp $(KEY_DIR)/cell-signing.pub $@

keys: $(TRUST)

kernel: $(TRUST)
	cd kernel && NOVA_TRUST_KEY=$(abspath $(TRUST)) $(CARGO_ENV) cargo build --release $(CARGO_FLAGS)

# User programs (ring 3). Each binary named like a cell becomes that cell's app.elf.
APPS_OUT := apps/target/x86_64-unknown-none/release
apps:
	cd apps && $(CARGO_ENV) cargo build --release $(CARGO_FLAGS)

comma := ,

# WebAssembly programs (wasm-apps/). Their built modules are kept in wasm-apps/prebuilt so
# the OS builds without the WASI toolchain; `make wasm` rebuilds them (docs/BUILDING.md),
# and `make test` checks each against wasmtime.
WASM_OUT  := wasm-apps/prebuilt
WASI_RUST := RUSTC_BOOTSTRAP=1 RUSTFLAGS="-C link-arg=-lzigc -C link-arg=-lcompiler_rt"
wasm:
	cd wasm-apps && $(WASI_RUST) cargo build --release --target wasm32-wasip1 -Zbuild-std=std,panic_abort
	cd wasm-apps/fifteen && RUSTC_BOOTSTRAP=1 cargo build --release --target wasm32-unknown-unknown -Zbuild-std=core,panic_abort
	python3 -m ziglang cc --target=wasm32-wasi -O2 -s -o $(WASM_OUT)/cdemo.wasm wasm-apps/cdemo/main.c -lm
	cp wasm-apps/target/wasm32-wasip1/release/rustdemo.wasm wasm-apps/target/wasm32-wasip1/release/wasmtest.wasm $(WASM_OUT)/
	cp wasm-apps/fifteen/target/wasm32-unknown-unknown/release/fifteen.wasm $(WASM_OUT)/

# The runtime built for the host, for differential tests against wasmtime.
WASMCHECK := tools/wasmcheck/target/release/wasmcheck
wasmcheck: $(WASMCHECK)
$(WASMCHECK): $(wildcard apps/src/bin/wasm/*.rs) tools/wasmcheck/src/main.rs
	cd tools/wasmcheck && cargo build -q --release --locked

# The file-system readers built for the host, compared with The Sleuth Kit and libfsapfs.
FSCHECK := tools/fscheck/target/release/fscheck
fscheck: $(FSCHECK)
$(FSCHECK): $(wildcard apps/src/bin/fsread/*.rs) tools/fscheck/src/main.rs
	cd tools/fscheck && cargo build -q --release --locked

# The file viewer's decoders built for the host, compared with reference libraries.
VTCHECK := tools/vtcheck/target/release/vtcheck
vtcheck: $(VTCHECK)
$(VTCHECK): kernel/src/ui/vt.rs kernel/src/tty.rs tools/vtcheck/src/main.rs
	cd tools/vtcheck && cargo build -q --release --locked
FMTCHECK := tools/fmtcheck/target/release/fmtcheck
fmtcheck: $(FMTCHECK)
$(FMTCHECK): $(wildcard apps/src/bin/fview/*.rs) tools/fmtcheck/src/main.rs tools/fscheck/src/sha256.rs
	cd tools/fmtcheck && cargo build -q --release --locked

# Darwood's page engine on the host (ADR-0028): golden pages and fuzzing.
WEBCHECK := tools/webcheck/target/release/webcheck
webcheck: $(WEBCHECK)
$(WEBCHECK): $(wildcard apps/src/bin/darwood/*.rs) apps/src/bin/fview/inflate.rs kernel/src/weburl.rs tools/webcheck/src/main.rs
	cd tools/webcheck && cargo build -q --release --locked

# Lumen apps (lumen-apps/*.lm) are compiled at build time by the same compiler NOVA runs;
# the manifest's capabilities come from the source's `needs` line.
LUMENC := tools/lumen/target/release/lumen
$(LUMENC): apps/src/bin/lumenc/lumen.rs tools/lumen/src/main.rs
	cd tools/lumen && cargo build -q --release --locked
$(LUMEN_CELLS): $(BUILD)/cells/%.cell: lumen-apps/%.lm $(LUMENC) $(NOVACELL) $(TRUST)
	@rm -rf $(BUILD)/stage/$* && mkdir -p $(BUILD)/stage/$* $(dir $@)
	$(LUMENC) build $< $(BUILD)/stage/$*/app.wasm $(BUILD)/stage/$*/manifest.toml
	cp $< $(BUILD)/stage/$*/source.lm
	$(NOVACELL) pack $(BUILD)/stage/$* $@ $(SECRET)

# A cell is cells/<name>/ plus, if one exists, the app binary or Wasm module of the same name.
.SECONDEXPANSION:
$(BUILD)/cells/%.cell: $(NOVACELL) $(TRUST) apps $$(shell find cells/% -type f) $$(wildcard $(WASM_OUT)/$$*.wasm)
	@rm -rf $(BUILD)/stage/$* && mkdir -p $(BUILD)/stage/$* $(dir $@)
	cp -r cells/$*/. $(BUILD)/stage/$*/
	if [ -f $(APPS_OUT)/$* ]; then cp $(APPS_OUT)/$* $(BUILD)/stage/$*/app.elf; fi
	if [ -f $(WASM_OUT)/$*.wasm ]; then cp $(WASM_OUT)/$*.wasm $(BUILD)/stage/$*/app.wasm; fi
	if [ -f linux-apps/prebuilt/$* ]; then cp linux-apps/prebuilt/$* $(BUILD)/stage/$*/app.elf; fi
	if [ -f $(BUILD)/thirdparty/$*/app.elf ]; then cp $(BUILD)/thirdparty/$*/app.elf $(BUILD)/stage/$*/app.elf; fi
	$(NOVACELL) pack $(BUILD)/stage/$* $@ $(SECRET)

cells: $(CELLS)

$(LIMINE)/limine: $(LIMINE)/limine.c
	$(MAKE) -C $(LIMINE)

iso: kernel cells $(LIMINE)/limine
	rm -rf $(BUILD)/iso_root
	mkdir -p $(BUILD)/iso_root/boot/limine $(BUILD)/iso_root/EFI/BOOT
	cp $(KERNEL) $(BUILD)/iso_root/boot/nova-kernel
	cp $(filter-out %/node.cell %/claude.cell %/claude-test.cell,$(CELLS)) $(BUILD)/iso_root/boot/
	cp boot/limine.conf $(LIMINE)/limine-bios.sys $(LIMINE)/limine-bios-cd.bin \
	   $(LIMINE)/limine-uefi-cd.bin $(BUILD)/iso_root/boot/limine/
	cp $(LIMINE)/BOOTX64.EFI $(BUILD)/iso_root/EFI/BOOT/
	# The installer's image (ADR-0027): NOVA's own boot partition (FAT32: Limine, this
	# kernel and these cells), signed as the `install` cell and carried on the ISO.
	rm -rf $(BUILD)/esp.img $(BUILD)/stage/install && mkdir -p $(BUILD)/stage/install
	kib=$$(( ( $$(du -sk $(BUILD)/iso_root | cut -f1) * 11 / 10 + 16384 ) )); [ $$kib -ge 65536 ] || kib=65536; \
	  mkfs.fat -C -F 32 -n NOVABOOT $(BUILD)/esp.img $$kib >/dev/null
	MTOOLS_SKIP_CHECK=1 mmd -i $(BUILD)/esp.img ::/EFI ::/EFI/BOOT ::/boot ::/boot/limine
	MTOOLS_SKIP_CHECK=1 mcopy -i $(BUILD)/esp.img $(LIMINE)/BOOTX64.EFI ::/EFI/BOOT/
	MTOOLS_SKIP_CHECK=1 mcopy -i $(BUILD)/esp.img boot/limine.conf ::/boot/limine/
	MTOOLS_SKIP_CHECK=1 mcopy -i $(BUILD)/esp.img $(BUILD)/iso_root/boot/nova-kernel $(BUILD)/iso_root/boot/*.cell ::/boot/
	cp boot/install-manifest.toml $(BUILD)/stage/install/manifest.toml
	cp $(BUILD)/esp.img $(BUILD)/stage/install/esp.img
	$(NOVACELL) pack $(BUILD)/stage/install $(BUILD)/cells/install.cell $(SECRET)
	cp $(BUILD)/cells/install.cell $(BUILD)/iso_root/boot/
	sed 's|^    module_path: boot():/boot/hello.cell|    module_path: boot():/boot/install.cell\n    module_string: install\n&|' boot/limine.conf > $(BUILD)/iso_root/boot/limine/limine.conf
	xorriso -as mkisofs -quiet -R -r -J -b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(BUILD)/iso_root -o $(ISO)
	$(LIMINE)/limine bios-install $(ISO) 2>/dev/null
	@echo "built $(ISO) ($$(du -h $(ISO) | cut -f1))"
	# The big image (ADR-0022): the same system plus large Linux runtimes (Node.js) that
	# would slow every ordinary boot. Until apps can be installed onto the NOVA store.
	cp $(BUILD)/cells/node.cell $(BUILD)/iso_root/boot/
	sed 's|^    module_path: boot():/boot/hello.cell|    module_path: boot():/boot/node.cell\n    module_string: node\n&|' boot/limine.conf > $(BUILD)/iso_root/boot/limine/limine.conf
	xorriso -as mkisofs -quiet -R -r -J -b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(BUILD)/iso_root -o $(BUILD)/nova-big.iso
	$(LIMINE)/limine bios-install $(BUILD)/nova-big.iso 2>/dev/null
	@echo "built $(BUILD)/nova-big.iso ($$(du -h $(BUILD)/nova-big.iso | cut -f1))"
	# The Claude image (ADR-0025): the system plus Claude Code, only when this machine has
	# downloaded it (`make claude-code`). Claude Code is Anthropic's, all rights reserved:
	# this image is for the machine that built it and is never published.
	if [ -f $(BUILD)/thirdparty/claude/app.elf ]; then \
	  rm -f $(BUILD)/iso_root/boot/node.cell; \
	  cp $(BUILD)/cells/claude.cell $(BUILD)/cells/claude-test.cell $(BUILD)/iso_root/boot/; \
	  sed 's|^    module_path: boot():/boot/hello.cell|    module_path: boot():/boot/claude.cell\n    module_string: claude\n    module_path: boot():/boot/claude-test.cell\n    module_string: claude-test\n&|' boot/limine.conf > $(BUILD)/iso_root/boot/limine/limine.conf; \
	  xorriso -as mkisofs -quiet -R -r -J -b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(BUILD)/iso_root -o $(BUILD)/nova-claude.iso && \
	  $(LIMINE)/limine bios-install $(BUILD)/nova-claude.iso 2>/dev/null && \
	  echo "built $(BUILD)/nova-claude.iso ($$(du -h $(BUILD)/nova-claude.iso | cut -f1), local only: contains Claude Code)"; \
	fi

# Claude Code (ADR-0025), downloaded from npm at a pinned version; npm checks the package's
# integrity hash. It lands in build/ (never committed: Anthropic's licence, all rights reserved).
CLAUDE_CODE_VERSION := 2.1.326
claude-code:
	rm -rf $(BUILD)/thirdparty/claude && mkdir -p $(BUILD)/thirdparty/claude/pkg
	cd $(BUILD)/thirdparty/claude && npm pack --silent @anthropic-ai/claude-code-linux-x64@$(CLAUDE_CODE_VERSION) >/dev/null
	tar -xzf $(BUILD)/thirdparty/claude/*.tgz -C $(BUILD)/thirdparty/claude/pkg
	mv $(BUILD)/thirdparty/claude/pkg/package/claude $(BUILD)/thirdparty/claude/app.elf
	rm -rf $(BUILD)/thirdparty/claude/pkg $(BUILD)/thirdparty/claude/*.tgz
	rm -f $(BUILD)/cells/claude.cell
	@echo "Claude Code $(CLAUDE_CODE_VERSION) in $(BUILD)/thirdparty/claude/app.elf ($$(du -h $(BUILD)/thirdparty/claude/app.elf | cut -f1))"

# Interactive window (needs a display).
run: iso
	python3 tools/nova.py boot --window

# Headless boot that stays up for the agent tools.
run-headless: iso
	python3 tools/nova.py boot

# Acceptance test: boot, verify over the agent port, attack it, screenshot, exit.
test: iso $(WASMCHECK)
	python3 tools/nova.py test

fonts:
	python3 tools/mkfont.py kernel/assets/fonts

clean:
	rm -rf $(BUILD)
	cd kernel && cargo clean
	cd tools/novacell && cargo clean
	cd apps && cargo clean
	cd tools/wasmcheck && cargo clean
	cd tools/fscheck && cargo clean
	cd tools/fmtcheck && cargo clean
	cd tools/vtcheck && cargo clean
	rm -rf wasm-apps/target wasm-apps/fifteen/target

# Unmodified Linux programs (ADR-0021), built with ordinary Linux toolchains: musl (zig cc)
# and glibc (gcc), statically linked. The binaries are kept in linux-apps/prebuilt/.
linux-apps:
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxhello linux-apps/lxhello.c -lm
	gcc -static -O2 -s -o linux-apps/prebuilt/lxhello-glibc linux-apps/lxhello.c -lm
	gcc -O2 -s -o linux-apps/prebuilt/lxdyn linux-apps/lxhello.c -lm
	for t in wc seq base64 head echo cat sha256sum md5sum sort openssl; do cp /usr/bin/$$t linux-apps/prebuilt/ubuntu-$$t; done
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxsieve linux-apps/lxsieve.c
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxhostile linux-apps/lxhostile.c
	cp linux-apps/prebuilt/lxhostile linux-apps/prebuilt/lxhostile-memory
	cp linux-apps/prebuilt/lxhostile linux-apps/prebuilt/lxhostile-sigframe
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxnotes linux-apps/lxnotes.c
	cp linux-apps/prebuilt/lxnotes linux-apps/prebuilt/lxnotes-twin
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxthreads linux-apps/lxthreads.c
	cp linux-apps/prebuilt/lxthreads linux-apps/prebuilt/lxdeadlock
	gcc -O2 -s -o linux-apps/prebuilt/lxthreads-glibc linux-apps/lxthreads.c
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxnet linux-apps/lxnet.c
	gcc -O2 -s -o linux-apps/prebuilt/lxnet-glibc linux-apps/lxnet.c
	cp linux-apps/prebuilt/lxnet-glibc linux-apps/prebuilt/lxnet-limits
	gcc -O2 -s -o linux-apps/prebuilt/lxtls linux-apps/lxtls.c -lssl -lcrypto
	gcc -O2 -s -o linux-apps/prebuilt/darwood-net linux-apps/darwoodnet.c -lssl -lcrypto
	strip -o linux-apps/prebuilt/node $$(readlink -f $$(which node))
	cp linux-apps/prebuilt/lxtls linux-apps/prebuilt/lxtls-untrusted
	cp linux-apps/prebuilt/lxtls linux-apps/prebuilt/lxtls-wrongname
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxrepo linux-apps/lxrepo.c
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxsignal linux-apps/lxsignal.c
	gcc -O2 -s -o linux-apps/prebuilt/lxsignal-glibc linux-apps/lxsignal.c
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxchild linux-apps/lxchild.c
	cp linux-apps/prebuilt/lxchild cells/lxspawn/child
	gcc -O2 -s -o linux-apps/prebuilt/lxspawn linux-apps/lxspawn.c
	cp cells/linux-runtime/bin/busybox linux-apps/prebuilt/busybox
	cp linux-apps/prebuilt/lxspawn linux-apps/prebuilt/lxspawn-limits
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -o linux-apps/prebuilt/lxtty linux-apps/lxtty.c
	cp linux-apps/prebuilt/busybox linux-apps/prebuilt/sh
	cp linux-apps/prebuilt/lxtty linux-apps/prebuilt/lxtty-hostile
	cp linux-apps/prebuilt/lxchild cells/lxspawn-limits/child
	python3 -m ziglang cc --target=x86_64-linux-musl -static -O2 -s -DLUA_USE_POSIX -o linux-apps/prebuilt/lua linux-apps/lua54/onelua.c -lm
.PHONY: linux-apps
