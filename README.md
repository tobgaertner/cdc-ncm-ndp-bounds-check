# The missing `ndpoffset` in Linux `cdc_ncm`

**CVE-2026-23448 and CVE-2026-23447: finding the bug, fixing it upstream, and then measuring what it really does**

Tobi Gaertner, December 2026

## Summary

In February 2026 I found that the Linux `cdc_ncm` USB network driver validated the size of a device-supplied table without adding the table's position in the receive buffer. A USB device can put the table at the very end of a transfer and give it a longer entry list than the remaining bytes can hold. The driver then reads table entries from memory behind the received data.

The faulty check for the 16-bit format dates from Linux 3.8 (2013). A copy for the 32-bit format was added in 5.7 (2020). I wrote the fix, took it through review on the netdev and linux-usb lists, and it was merged in March 2026. The Linux kernel CNA assigned two CVEs.

My first report said the read could crash the kernel. Months later I put that claim to the test, with an emulated device talking to the unmodified driver on two kernels that lack the fix, and it did not hold. The read cannot leave the receive buffer's own allocation, nothing faults, and KASAN reports nothing. This write-up covers the bug, the fix and that correction, because the correction is the part I learned the most from.

| | 16-bit format (NDP16) | 32-bit format (NDP32) |
|---|---|---|
| CVE | [CVE-2026-23448](https://www.cve.org/CVERecord?id=CVE-2026-23448) | [CVE-2026-23447](https://www.cve.org/CVERecord?id=CVE-2026-23447) |
| Function | `cdc_ncm_rx_verify_ndp16()` | `cdc_ncm_rx_verify_ndp32()` |
| Introduced by | `ff06ab13a4cc`, Linux 3.8 | `0fa81b304a79`, Linux 5.7; the stable releases 4.14.317, 4.19.285 and 5.4.245 picked it up too |
| Mainline fix | [`2aa8a4fa8d5b`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=2aa8a4fa8d5b7d0e1ebcec100e1a4d80a1f4b21a) | [`77914255155e`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=77914255155e68a20aa41175edeecf8121dac391) |
| Host drivers that reach it | `cdc_ncm`, `cdc_mbim` | `huawei_cdc_ncm` only |
| First fixed releases | 6.1.188, 6.6.130, 6.12.78, 6.18.20, 6.19.10, 7.0 | same |

## The format

NCM (Network Control Model) is the USB class behind many USB Ethernet adapters, LTE modems and phone tethering. To save USB transfers, the device packs several Ethernet frames into one transfer, called an NTB. The NTB starts with a header (NTH) that gives the offset of a table (NDP). The table is a short header followed by an array of entries (DPEs), and each entry says where one frame starts and how long it is. A zero entry ends the array.

```
 one NTB = one bulk-IN transfer = skb_in->len bytes

 +-------+---------+---------+-- ... --+---------+-------+-------+-------+
 | NTH16 | frame 0 | frame 1 |         | NDP16   | DPE 0 | DPE 1 | 0 , 0 |
 |       |         |         |         | header  |       |       |       |
 +-------+---------+---------+-- ... --+---------+-------+-------+-------+
     |                                 ^             |
     +--- wNdpIndex (= ndpoffset) -----+             +--> index and length of frame 0
```

The device fills in every offset, length and count in this structure. None of them can be trusted until it has been compared with the number of bytes that actually arrived.

## The bug

`cdc_ncm_rx_verify_ndp16()` makes two checks. The first one confirms that the NDP header lies inside the received data, and it includes the offset:

```c
if ((ndpoffset + sizeof(struct usb_cdc_ncm_ndp16)) > skb_in->len) {
	...
	goto error;
}
```

The function then derives the number of entries from the `wLength` field of the NDP and checks that the header plus that many entries fit:

```c
ret = ((le16_to_cpu(ndp16->wLength) -
				sizeof(struct usb_cdc_ncm_ndp16)) /
				sizeof(struct usb_cdc_ncm_dpe16));
ret--; /* we process NDP entries except for the last one */

if ((sizeof(struct usb_cdc_ncm_ndp16) +
     ret * (sizeof(struct usb_cdc_ncm_dpe16))) > skb_in->len) {
	netif_dbg(dev, rx_err, dev->net, "Invalid nframes = %d\n", ret);
	ret = -EINVAL;
}
```

`ndpoffset` is missing from the second check. It compares the size of the table with the length of the whole NTB, as if the table started at byte 0. The comparison is only correct for a table at the start of the buffer, and a table is never there, because the NTH is.

A small example, with a 100-byte NTB:

| Value | |
|---|---|
| `skb_in->len` | 100 |
| `ndpoffset` (from `wNdpIndex`) | 80 |
| `wLength` in the NDP | 32, which gives 5 entries after the decrement |
| Check 1: `80 + 8 > 100`? | no, passes, correctly |
| Check 2: `8 + 5 * 4 > 100`? | no, passes, wrongly |
| What it should have asked: `80 + 8 + 5 * 4 > 100`? | yes, 108 > 100, reject |

The entries start at byte 88. Three of them lie inside the NTB (bytes 88 to 99). The loop in `cdc_ncm_rx_fixup()` is allowed five, so entries 3 and 4 are read from bytes 100 to 107, which the device never sent.

`cdc_ncm_rx_verify_ndp32()` was written in 2020 as a copy of the 16-bit function with wider fields, and it inherited the check. `cdc_mbim` has its own receive loop but calls the same 16-bit verify function, so MBIM modems reach it as well.

The fix adds the offset and states the table size with `struct_size_t()`:

```c
ndp_len = struct_size_t(struct usb_cdc_ncm_ndp16, dpe16, ret);
if (ndpoffset + ndp_len > skb_in->len) {
```

## How I found it

I found it with coverage-guided fuzzing of kernel drivers under QEMU system-mode emulation, using a fuzzer I built on LibAFL. No hardware is involved: the fuzzer supplies the bytes a device would send.

The harness for this target was narrow on purpose. It carried the driver's two NDP checks, ran them on fuzzer-generated NTBs held in a buffer allocated to exactly the input length, and panicked when an accepted table extended past that buffer. The crash in the fuzzer's log was that assertion firing. It is proof that the check accepts a table it should reject. It is not a memory fault in the driver, and that difference matters below.

After the fuzzer flagged it, reading the function was enough to confirm the cause. The same class of mistake had been fixed a year earlier in the neighbouring `ipheth` driver (CVE-2025-21741 and CVE-2025-21742), which parses the same NDP16 format.

## Upstream

| When | What |
|---|---|
| 2026-02-26 | v1 sent to netdev and linux-usb: one patch covering both functions |
| 2026-03-02 | Review asks for one patch per function |
| 2026-03-09 | v2, two patches, each with its own `Fixes:` tag |
| 2026-03-14 | v3, with the `From:` line matched to the sign-off |
| 2026-03-17 | Both patches committed to the networking tree |
| 2026-03-25 | Backports committed to four stable lines (6.6.130, 6.12.78, 6.18.20, 6.19.10) |
| 2026-04-03 | The kernel CNA publishes both CVE records |
| 2026-09 | 6.1.y backport (6.1.188) |

The dates for v3, the commit and the CVEs are UTC, from the public records. The others are from my own mail and can differ from the list archive by a day.

Two details I would rather state than leave for a reader to find. The NDP32 commit says "Compile-tested only", which was true when I sent it; the replay below is the run-time test it lacked. And the CVE records name nobody, because the kernel CNA's records carry no credit field. My name is on the two commits.

## What the bug actually does

My original report claimed a kernel crash, and a possible leak of heap memory. I had not shown either on the real driver. The fuzzer's assertion showed that the check was wrong, and I wrote down what an out-of-bounds read usually leads to. In November 2026 I went back and measured it.

### Setup

- Kernels: 6.18.19, the last 6.18.y release before the fix, and 5.15.226. Both unmodified, from kernel.org tarballs with verified checksums. A third build, 6.18.19 plus my two mainline commits, served as the control.
- The device: a user-space program on `raw-gadget`, attached through `dummy_hcd` inside the same QEMU guest. It answers enumeration and the NCM class requests so that the real host driver binds, then sends crafted NTBs on the bulk-IN endpoint. It has three personalities: plain NCM (binds `cdc_ncm`), a Huawei vendor interface (binds `huawei_cdc_ncm`, the only driver that selects the 32-bit format) and MBIM (binds `cdc_mbim`).
- Inputs: 47 scenarios. Tables that run off the end of the NTB by the largest amount the unfixed check allows, NTBs shorter than and equal to the negotiated receive size, tables shifted by one to three bytes so that an entry straddles the end, and receive sizes from 2048 to 65536 bytes chosen to cover every allocator path that `usbnet` uses for its receive buffers. Some scenarios first send up to 200 ordinary NTBs filled with bytes that look like valid entries, to leave stale data behind.
- Kernel configurations: production-like hardening with `init_on_alloc=1` and with `init_on_alloc=0`, `slub_debug=FZPU`, KFENCE at its shortest sample interval, page poisoning, `debug_pagealloc`, and generic KASAN.
- An instrumented build with one extra print after the entry loop, reporting the buffer geometry and the last byte the loop loaded.

The first matrix was 19 boots of 47 inputs each. A second, independent pass repeated all of them and added 33 boots with other buffer sizes, chained tables and misaligned 32-bit tables.

### Result: no fault

No oops, no panic, no warning and no sanitizer report in any configuration. KASAN was live: the same KASAN kernel reported a deliberate read past a tight 100-byte buffer that I added as a positive control.

The instrumented kernels classified where each walk ended. Out of 26,820 walks, 24,672 ended in the first bytes of the buffer's own `skb_shared_info`, 2,148 ended in its tail room, and none went beyond the buffer.

### Why

`usbnet` allocates each receive buffer at the negotiated receive size before it knows how long the next NTB will be. The allocation looks like this:

```
 one allocation
 +----------+--------------------------+---------------------+--------------------+
 | headroom | the NTB as received      | tail room           | skb_shared_info    |
 | 64 bytes | (skb_in->len bytes)      | (unused rest of the | 320 bytes; leading |
 |          |                          |  buffer + rounding) | fields are zeroed  |
 +----------+--------------------------+---------------------+--------------------+
            ^ data                     ^ data + len          ^ end of data area

            entry walk: starts inside the NTB -------------> ends here at the latest
```

Three facts bound the walk:

1. The header check (the correct one) keeps the start of the table inside the NTB, and the faulty check still limits the table size to `len`. So every entry the loop can load lies below `data + 2 * len`.
2. `skb_shared_info` sits directly behind the data area in the same allocation, and its leading fields (32 bytes in these builds) are cleared when the buffer is set up.
3. The loop stops at the first entry whose index or length is zero.

Working through every alignment, the last byte the loop can load is the 5th byte of `skb_shared_info` with 16-bit entries and the 11th with 32-bit entries. The instrumented runs measured exactly those maxima. This does not depend on the buffer size or on the allocator the buffer came from, both of which the device can influence.

Tail room and `skb_shared_info` are valid bytes of the same object. That is why KASAN has nothing to report: its red zone starts after `skb_shared_info`. Slab red zones, KFENCE guard pages and `debug_pagealloc` are silent for the same reason. I forced a 256-byte receive size so that KFENCE could sample the buffers at all; 11 of 20,000 crafted NTBs landed in a KFENCE object, with no report.

### What does happen

The bytes behind the NTB are never copied anywhere. They are only interpreted as (index, length) pairs, and each pair is range-checked against the NTB before use. A pair that passes makes the driver copy a frame from inside the NTB that the device itself just sent.

So the observable effect is that the host accepts frames the NTB does not describe:

- With zeroed memory behind the NTB, the loop ends on the first out-of-bounds entry and nothing extra is accepted. This is the common case with `init_on_alloc=1` and the default 16384-byte receive size.
- With `init_on_alloc=0` and stale entry-like bytes in the tail room, one short crafted NTB produced up to 2,045 extra frames. With a table that chains to itself the driver walks it 51 times, and one NTB produced up to 47,328 frames.
- `init_on_alloc=1` does not always mean zeroed bytes. Receive buffers of 2048 to 3712 bytes are page fragments, and the fragment allocator reuses a page without clearing it. A device that sends ordinary NTBs, disconnects and reconnects received such a buffer in some sessions. Both unfixed kernels then accepted 237 extra frames per crafted NTB with `init_on_alloc=1`. The device picks the receive size, so it can choose to be in that range.

In all of these cases the frame contents come from the NTB, which the device controls anyway. The bug gives a malicious device nothing here that it could not do with a well-formed table.

A weaker channel remains in theory. A device could learn which stale 16-bit pairs passed the range check if the host answers the resulting frames. I did not build that and do not claim it.

The control held: the patched 6.18.19 rejected every crafted NTB with `Invalid nframes` and one `rx_errors` increment, for all three drivers.

### Limits

Everything ran on x86-64 under QEMU software emulation, with `dummy_hcd` in place of a physical host controller. The buffer is allocated above the host controller, so the layout argument carries over, but that is reasoning and not a run. I did not run arm64, 6.1.y, 6.6.y, 6.12.y or 5.10.y, and did not build KMSAN, which I would expect to flag the use of uninitialised memory when `init_on_alloc=0`.

## Severity

The kernel CNA put no score on either record. NVD lists both at 7.8 (CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, as of 19 December 2026). I do not think the replay supports that. The attacker is a device on the USB bus, not a local user. Nothing is written. No crash and no disclosure was shown on the real path, and the structure of the receive buffer explains why. I would describe it as a low-severity out-of-bounds read with a physical attack vector. It was still a real bug in a parser of untrusted input, and worth the two-line fix.

## Which kernels have the fix

Checked on 19 December 2026 by reading `drivers/net/usb/cdc_ncm.c` on each stable branch.

| Line | Status |
|---|---|
| 7.0 and later | Fixed |
| 6.1, 6.6, 6.12, 6.18, 6.19 | Fixed from 6.1.188, 6.6.130, 6.12.78, 6.18.20 and 6.19.10 |
| 5.15, 5.10 | Not fixed. Both lines reached end of life with 5.15.227 and 5.10.276 (1 December 2026), and both final releases still have the old checks |
| 5.4 and older | Not fixed, end of life |

On 5.15 and older the mainline commits need rework, because `struct_size_t()` is not available there. A hand backport is small: add `ndpoffset` to both comparisons, or use `struct_size()` on the NDP pointer. A version number says little about a vendor or distribution kernel, which may carry the fix on an old base or lack it on a new one. The reliable test is the source itself:

```sh
grep -n -B4 'Invalid nframes' drivers/net/usb/cdc_ncm.c
```

Both hits must have `ndpoffset` in the comparison above them.

## What I took from it

- **An invariant violation and its consequence are two separate results.** The fuzzer proved the first. I reported the second without having run it. The fix and the commit messages were accurate; the impact line in my report was not. I now replay a finding through the real code path before I write an impact statement.
- **Sanitizers do not see reads inside an allocation.** An skb parser that reads past `skb->len` usually lands in tail room, which is valid memory. A fuzzer that relies on KASAN alone would not have flagged this bug on the real path, which may be part of why it went unnoticed since 2013. The tight buffer and the explicit post-condition in the harness are what made it visible. That pattern is worth applying to other skb parsers.
- **`init_on_alloc=1` is not a guarantee of zeroed memory** for buffers carved from page fragments. I only found that because the second pass used buffer sizes the first one had skipped.
- **Sibling code shares mistakes.** `ipheth` had the same class of bug fixed in 2025, and the 32-bit function in `cdc_ncm` was a copy of the 16-bit one. A fix in one parser is a good reason to read every other parser of the same format.

## References

- CVE records: [CVE-2026-23448](https://www.cve.org/CVERecord?id=CVE-2026-23448), [CVE-2026-23447](https://www.cve.org/CVERecord?id=CVE-2026-23447)
- Mainline fixes: [`2aa8a4fa8d5b`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=2aa8a4fa8d5b7d0e1ebcec100e1a4d80a1f4b21a) "net: usb: cdc_ncm: add ndpoffset to NDP16 nframes bounds check", [`77914255155e`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=77914255155e68a20aa41175edeecf8121dac391) "net: usb: cdc_ncm: add ndpoffset to NDP32 nframes bounds check"
- Commits that introduced the checks: `ff06ab13a4cc` "net: cdc_ncm: splitting rx_fixup for code reuse", `0fa81b304a79` "cdc_ncm: Implement the 32-bit version of NCM Transfer Block"
- Related: CVE-2025-21741 and CVE-2025-21742 in `ipheth`
- USB CDC NCM specification, revision 1.0 (the NTB layout is in chapter 3)

The replay harness (the device program, kernel configurations and the instrumentation patch) is not part of this repository. I am glad to walk through it on request.
