# NOVA OS build.  `make` builds build/nova.iso; `make test` boots it and checks it.

BUILD   := build
ISO     := $(BUILD)/nova.iso
KERNEL  := kernel/target/x86_64-unknown-none/release/nova-kernel
CELL    := $(BUILD)/system.cell
LIMINE  := vendor/limine

# Use the prebuilt bare-metal standard library if rustup has it; otherwise build
# core/alloc from source (needs the library sources in the sysroot, see docs/BUILDING.md).
SYSROOT := $(shell rustc --print sysroot)
ifeq ($(wildcard $(SYSROOT)/lib/rustlib/x86_64-unknown-none),)
CARGO_ENV   := RUSTC_BOOTSTRAP=1
CARGO_FLAGS := -Zbuild-std=core,alloc,compiler_builtins -Zbuild-std-features=compiler-builtins-mem
endif

.PHONY: all kernel iso run run-headless test fonts clean

all: iso

kernel:
	cd kernel && $(CARGO_ENV) cargo build --release $(CARGO_FLAGS)

$(CELL): $(shell find cells/system -type f) tools/mkcell.py
	@mkdir -p $(BUILD)
	python3 tools/mkcell.py cells/system $@

$(LIMINE)/limine: $(LIMINE)/limine.c
	$(MAKE) -C $(LIMINE)

iso: kernel $(CELL) $(LIMINE)/limine
	rm -rf $(BUILD)/iso_root
	mkdir -p $(BUILD)/iso_root/boot/limine $(BUILD)/iso_root/EFI/BOOT
	cp $(KERNEL) $(BUILD)/iso_root/boot/nova-kernel
	cp $(CELL) $(BUILD)/iso_root/boot/system.cell
	cp boot/limine.conf $(LIMINE)/limine-bios.sys $(LIMINE)/limine-bios-cd.bin \
	   $(LIMINE)/limine-uefi-cd.bin $(BUILD)/iso_root/boot/limine/
	cp $(LIMINE)/BOOTX64.EFI $(BUILD)/iso_root/EFI/BOOT/
	xorriso -as mkisofs -quiet -R -r -J -b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(BUILD)/iso_root -o $(ISO)
	$(LIMINE)/limine bios-install $(ISO) 2>/dev/null
	@echo "built $(ISO) ($$(du -h $(ISO) | cut -f1))"

# Interactive window (needs a display).
run: iso
	python3 tools/nova.py boot --window

# Headless boot that stays up for the agent tools.
run-headless: iso
	python3 tools/nova.py boot

# Milestone acceptance test: boot, verify over the agent port, screenshot, exit.
test: iso
	python3 tools/nova.py test

fonts:
	python3 tools/mkfont.py kernel/assets/fonts

clean:
	rm -rf $(BUILD)
	cd kernel && cargo clean
