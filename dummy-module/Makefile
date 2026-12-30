# Out-of-tree build against a prepared kernel build output directory.
# CI (mode ksun-c63): make -C "$TRIAL_DIR" "${make_args[@]}" M="$PWD" modules
# Manual equivalent:
#   make -C <kernel-src> O=<kernel-out> ARCH=arm64 M="$PWD" modules
obj-m += dummy_1b.o
