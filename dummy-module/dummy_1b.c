// SPDX-License-Identifier: GPL-2.0
/*
 * Langkah 1B dummy module: proves only the load chain
 * (build -> vermagic -> MODVERSIONS CRC -> insmod -> rmmod)
 * on the booted 4.14.117-perf+ (ksun-c63) kernel.
 * Intentionally imports the smallest symbol set (printk via pr_info)
 * and implements no memory-access logic whatsoever.
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>

static int __init dummy_1b_init(void)
{
	pr_info("dummy_1b: loaded\n");
	return 0;
}

static void __exit dummy_1b_exit(void)
{
	pr_info("dummy_1b: unloaded\n");
}

module_init(dummy_1b_init);
module_exit(dummy_1b_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Kernel-Driver-rw project");
MODULE_DESCRIPTION("Langkah 1B dummy module (no memory access)");
