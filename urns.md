# URNs

Purpose: uniquely identifiable, source opaque, searchable

Having URNs for decompilation "units" provide a way for decoupled systems to refer to the
same section of code without needing a copy of that code. These are currently being used
to find duplicate functions, but could also be used to index a large corpus of machine
code. The scheme described below allows someone with MIPS machine code to create a
high entropy fingerprint which can then be used to find that same code in binary files
or possibly query a corpus of machine code for identical records.

A decompilation "unit" could be a __fragment__ of contiguous machine instructions, all of
the instructions in a __function__, all of the code in a __segment__ (containing one or more
functions), or an entire code (`.text`) __section__ of a binary.

Calculating the URN requires knowing the architecture and endianness of the binary, as
well as a copy of the binary machine code.

Searching for the URN in a binary should be possible with just the data provided in the URN.


## Version 0

### Format

    urn:decomp:<type>:<identifier>

| field | type | description |
|-------|------|-------------|
| type  | enum | the type of resource this URN describes |
| identifier | urn encoded string | a unique identifier within the the NSS namespace |

    urn:decomp:match:fingerprint:<version>:<fingerprint>

| field | type | description |
|-------|------|-------------|
| version | string | a specifier for the algorithm used to match |
| fingerprint | string | a unique identifier containing enough information to find a match based on the algorithm determined by `version` |


    urn:decomp:match:fingerprint:0:<arch>:<size>:<rkh-hash>

Version 0 uses a Rabin-Karp/Horner's Method algorithm to determine a unique value for a collection of MIPS instructions

| field | type | description |
|-------|------|-------------|
| arch | enum | A MIPS architecture as defined by [GCC](https://gcc.gnu.org/onlinedocs/gcc/MIPS-Options.html). The architecture can be suffixed with 'el' to indicate little-endian code.
| size | base-10 int | the size of the data in bytes. |
| rkh-hash | base-16 int | The value of the RKH hash. Calculation described below.  |

#### q-component:

The q-component is completely optional an should not be used to determine equivalence of two `match` URNs.

| field  | type   | description  |
|--------|--------|--------------|
| name      | string | a symbol name or other human readable identifier which is not required for matching, but may provide a naming hint |
| scope     | enum   | fragment, function, segment, or section |
| container | urn    | a URN of another resource which contains the data referenced by this URN |
| contains  | urn    | a URN of another resource contained by this URN (may occur multiple times) |

### Examples                                                                                                                            

`urn:decomp:match:fingerprint:0:r4000:224:17bed049`                                                                          

`urn:decomp:match:fingerprint:0:r3000el:112:8b4b9bb1`                                                                            

`urn:decomp:match:fingerprint:0:r3000el:128:344d1662?=name=sword&arch=mips&family=R3000GTE&origin=urn:decomp:rom:ps1:SLUS_0067`

### Calculation

Version 0 hashes are intended for MIPS machine code. They may represent code at a contiguous fragment, function, segment, or entire section level. The resulting fingerprint only specifies the size and hash.

The calculation uses a rolling hash (Horner's Rule with modulus/Rabin fingerprint) as opposed to a block based hash (e.g. MD5, SHA-family) to reduce the cost of searching for hashes in binary files.

Given a range of bytes containing binary MIPS instructions:

1. All instructions should be converted to big-endian
2. If the last instruction in the range is a `nop`, the size should be reduced until at most one `nop` is present. If the instruction immediately proceeding a terminal `nop` is not one with a branch delay slot, the size should be reduced to eliminate that `nop` as well.
3. Instructions should be masked based on the following rules:
    * All R-Type instructions are used as is
    * All J-Type instructions (`j`, `jal`) are masked using 0xFC000000
    * All other instructions should be masked using 0xFFFF0000
4. Each instruction is accumulated into a hash using Horner's method:

    $`
    \begin{matrix}
    p = 4294967296 \\
    q = 4294967279 \\
    h(a, i) = (p * a + i) \mod q \\
    fold(f, a, ()) = a \\
    rk(x) = fold(h, 0, x)
    \end{matrix}
    `$

    For example, in rust:

    ```rust
    fn horner_hash(s: u32, acc: u64, p: u64, q: u64) -> u64 {                          
        ((p * acc) + (s as u64)) % q                                                   
    }

    let acc: u64 = (offset..(offset + size))
        .step_by(4)
        .map(|i| mips::bytes_to_normalized_instruction(&bytes[i..(i + 4)], options.mips_family))
        .fold(0, |acc, masked_ins| {
            horner_hash(masked_ins, acc, options.radix, options.modulus)
        });
    ```

    __n.b.!__ The $$p$$ value (also called $$radix$$) is specifically chosen to be $$2^{32}$$. The $$q$$
    value (also $$modulus$$) is chosen to be the largest unsigned 32-bit prime number. Because the final
    operation is a `mod` on the accumulated value, the resulting has always falls into an unsigned
    32-bit value.

    This is effectively a [Fletch-64 checksum calculation](https://en.wikipedia.org/wiki/Fletcher%27s_checksum).
5. A URN is assembled by taking the unpadded $$size$$ and the calculated $$hash$$ and building a urn:

    ```
    urn:decomp:match:fingerprint:0:{arch}:{size}:{hash:x}
    ```

Finding the presence of equivalent code in a binary can be done with a linear traversal. An naive [Rabin-Karp](https://en.wikipedia.org/wiki/Rabin–Karp_algorithm) implementation is provided below, but [Knuth-Moriss-Pratt](https://en.wikipedia.org/wiki/Knuth–Morris–Pratt_algorithm) or [Boyer-Moore](https://en.wikipedia.org/wiki/Boyer–Moore_string-search_algorithm) could reduce the worst case performance.

```rust
fn find<W: Write>(
    fingerprint_hash: u64,
    size: usize,
    instructions: &[u32],
    start: usize,
    end: usize,
    radix: u64,
    modulus: u64,
) -> Option<usize> {
    let mut i = start;
    let mut count = 0;

    let mut hash: u64 = 0;
    let mut rm: u64 = 1;

    // prime the removal hash
    for _ in 0..(size - 1) {
        rm = (options.radix * rm) % options.modulus;
    }

    // seed the initial hash
    while count < size && i < end {
        hash = ((radix * hash) + instructions[i] as u64) % modulus;

        count += 1;
        i += 1;
    }

    if i >= instructions.len() {
        return None;
    }

    // until we find the hash or reach the end
    while hash != fingerprint_hash && i < end {
        // "pop" the first instruction off the hash
        hash = (hash + modulus - (rm * instructions[i - count] as u64) % modulus) % modulus;
        // "push" the next instruction into the hash
        hash = ((radix * hash) + instructions[i] as u64) % options.modulus;
        i += 1;
    }

    // cursor is at the end of the match, back it up, and scale to byte-sized offset
    if hash == fingerprint_hash {
        Some((i - count) * 4)
    } else {
        None
    }
}
```



## Considerations

The instruction masking rules are intended to be "safe" in that they won't capture position dependent information,
but more restrictive than just looking at op codes. Because several math related MIPS ops all use the `0` op code,
we found many cases where functions which would be considered different would match when just considering op codes.

Some knowledge of MIPS instructions is necessary when normalizing instructions to avoid capturing addresses of
global variables and functions. Including these values would result in nearly no matches unless the code was
placed at the same VRAM address.

Masking out operations with 16-bit immediate values may remove some relevant data, like constants. It has not been
my experience that these effect match quality. This should be addressed in a later version.