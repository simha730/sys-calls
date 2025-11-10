// kprobe_open_logger.c
#include <linux/module.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/ptrace.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Simha ");
MODULE_DESCRIPTION("Kprobe module that logs openat()/openat2() pathname on x86_64 (safe unload)");

static struct kprobe kp;

/*
 * NOTE: For x86_64 syscall handlers, argument registers are:
 *   arg0: di (fd)
 *   arg1: si (pathname)
 *   arg2: dx (flags)
 *   arg3: r10 (mode)
 *
 * Check Documentation/x86/ABI or inspect with:
 *   cat /proc/kallsyms | grep openat
 */

// allows module parameter override:
// sudo insmod kprobe_open_logger.ko symbol="__x64_sys_openat2"
static char *symbol = "__x64_sys_openat";
module_param(symbol, charp, 0444);
MODULE_PARM_DESC(symbol, "Kernel symbol name to kprobe (default: __x64_sys_openat)");

/* Pre-handler: called just before the probed instruction executes */
static int handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char __user *user_path = (const char __user *)regs->si;
    char *kbuf;
    long copied;
    size_t bufsz = 256;

    /* Prevent crash on NULL pathname */
    if (!user_path) {
        pr_info("[kprobe-open] pid=%d comm=%s path=<NULL> flags=0x%lx\n",
                current->pid, current->comm,
                (unsigned long)regs->dx);
        return 0;
    }

    /* GFP_NOWAIT is safer inside a kprobe handler */
    kbuf = kmalloc(bufsz, GFP_NOWAIT);
    if (!kbuf)
        return 0;

    copied = strncpy_from_user(kbuf, user_path, bufsz - 1);
    if (copied > 0) {
        kbuf[min_t(size_t, copied, bufsz - 1)] = '\0';  // ensure null terminator

        pr_info("[kprobe-open] pid=%d comm=%s path=\"%s\" flags=0x%lx\n",
                current->pid, current->comm, kbuf,
                (unsigned long)regs->dx);
    } else {
        pr_info("[kprobe-open] pid=%d comm=%s path=<user-copy-failed> flags=0x%lx\n",
                current->pid, current->comm,
                (unsigned long)regs->dx);
    }

    kfree(kbuf);
    return 0;
}

static int __init kprobe_open_init(void)
{
    int ret;

    kp.symbol_name = symbol;
    kp.pre_handler = handler_pre;

    ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("register_kprobe failed: %d for symbol %s\n",
               ret, symbol);
        return ret;
    }

    pr_info("kprobe_open_logger: registered kprobe on %s\n", symbol);
    return 0;
}

static void __exit kprobe_open_exit(void)
{
    unregister_kprobe(&kp);
    pr_info("kprobe_open_logger: unregistered kprobe from %s\n", symbol);
}

module_init(kprobe_open_init);
module_exit(kprobe_open_exit);
