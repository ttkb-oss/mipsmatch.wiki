**tl;dr** fingerprints are unique for some range of MIPS code. standardizing the way they're
constructed can make sharing decompiled code easier. there's a way to make fixed size, content
addressable identifiers that can also be used to quickly find code in binary blobs.

# URNs for Identifying MIPS Machine Code

> [!NOTE]
>
> ```
> urn:decomp:match:fingerprint:0:8:41e00088
> ```
>
> A URN for the simplest C function (`void f(void) {}`) compiled for MIPS using your favorite compiler (yes, even that one).

The purpose of this doc is to describe an identifier that uniquely identifies machine code with
high probability, does not infringe on any IP, is easy to share, is usable as an index or map key,
and can be used to search for equivalent machine code in a binary blob without needing any additional
information. The scheme described below allows someone with MIPS machine code to create a high
entropy fingerprint which can then be used to find that same code in binary files or possibly query
a corpus of machine code for identical records.

The original purpose of this identifier was primarily to "grep" binaries for duplicate code, but
its design also allows some confidence that two ranges of code are identical without needing
access to both ranges at the same time. This makes it suitable for use as a checksum and content
address as well.

Having URNs for decompilation "units" provides a way for unrelated systems to refer to the
same fragment of machine code without needing a copy of that code. These identifiers are
currently being used to find duplicate functions and segments, but could also be used to
index decompiled code, find programs with related code, and more. It makes it simple and
cheap to group identical functions without having to ever compare the full machine code of
those functions directly with one another.

The identifier can be used for any decompilation "unit". That could be a __fragment__ of
contiguous machine instructions, all of the instructions in a __function__, all of the
code in a __segment__ (containing one or more functions), or an entire code (`.text`)
__section__ of a binary.

Searching for the URN in a binary should be possible with just the data provided in the URN,
and some assumptions about the format of the haystack binary (primarily endianness, but possibly
target architecture).

Non-goals:

* ensuring the identifier is cryptographically secure
* two differing code segments for the same architecture, and the same size are guaranteed to
  produce unique identifiers
* supporting anything other than MIPS machine code with 32-bit instructions in the version 0
* making the identifiers composable in any meaningful way
* enabling fuzzy search or near-matches

## Version 0

### Examples                                                                                                                            

`urn:decomp:match:fingerprint:0:224:17bed049`                                                                          

`urn:decomp:match:fingerprint:0:112:8b4b9bb1`                                                                            

`urn:decomp:match:fingerprint:0:128:344d1662?=name=sword&arch=mips&arch=r3000le&origin=urn:decomp:rom:ps1:SLUS_0067`

### Calculation

Version 0 hashes are intended for MIPS machine code. They may represent code at a contiguous fragment, function, segment, or entire section level. The resulting fingerprint only specifies the _size_ and _hash_.

The calculation uses a rolling hash (Horner's Rule with modulus/Rabin fingerprint) as opposed to a block based hash (e.g. MD5, SHA-family) to reduce the cost of searching for hashes in binary files. Hashes are constructed in linear time (the number of instructions to be identified), and searches for those hashes in other files can also be done in linear time (the number of possible instructions in the file).

Given a range of bytes containing binary MIPS instructions:

1. All instructions should be converted to big-endian
2. If the last instruction in the range is a `nop`, the size should be reduced until at most one `nop` is present. If the instruction immediately proceeding a terminal `nop` is not one with a branch delay slot, the size should be reduced to eliminate that `nop` as well.
3. The 32-bit encoded instruction should be masked based on the following rules:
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

    let hash = bytes                                
        .chunks(4)                                                                        
        .map(|ins| mips::bytes_to_normalized_instruction(&ins, mips_family))      
        .fold(0, |acc, masked_ins| {                                                      
            horner_hash(masked_ins, acc, radix, modulus)                  
        });                                                                               
    ```

    __n.b.!__ The $$p$$ value (also called $$radix$$) is specifically chosen to be $$2^{32}$$. The $$q$$
    value (also $$modulus$$) is chosen to be the largest unsigned 32-bit prime number. Because the final
    operation is a `mod` on the accumulated value, the resulting has always falls into an unsigned
    32-bit value.

    This is effectively a [Fletcher-64 checksum calculation](https://en.wikipedia.org/wiki/Fletcher%27s_checksum),
    however, the modulus is different.
5. A URN is assembled by taking the unpadded $$size$$ and the calculated $$hash$$ and building the identifier:

    ```
    urn:decomp:match:fingerprint:0:{size}:{hash:x}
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
    for _ in 1..size {
        rm = (radix * rm) % modulus;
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
        hash = ((radix * hash) + instructions[i] as u64) % modulus;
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


### Format

This initial version specifies a URN namespace called "decomp". This is not a registered IANA
NID, but could be if anyone besides `mipsmatch` adopts this format.

The namespace specific string consists of a "type" (of which the only valid value is currently
"match"), and an identifier relevant to that type.

    urn:decomp:<type>:<identifier>

| field | type | description |
|-------|------|-------------|
| type  | enum | the type of resource this URN describes |
| identifier | urn encoded string | a unique identifier within the the NSS namespace |

The fingerprinting namespace begins with "fingerprint" followed by an algorithm version
and the fingerprint generated by that algorithm.

    urn:decomp:match:fingerprint:<version>:<fingerprint>

| field | type | description |
|-------|------|-------------|
| version | string | a specifier for the algorithm used to match |
| fingerprint | string | a unique identifier containing enough information to find a match based on the algorithm determined by `version` |


Version 0 uses a Rabin-Karp/Horner's Method algorithm to determine a unique value for a collection of MIPS instructions. It must contain the size in bytes of the instructions used to generate the hash the hash itself.

    urn:decomp:match:fingerprint:0:<size>:<rkh-hash>


| field    | type        | description |
|----------|-------------|-------------|
| size     | base-10 int | the size of the data in bytes. |
| rkh-hash | base-16 int | The value of the RKH hash. Calculation described below. |

"rkh-hash" can consist of upper or lower case characters for values `[A-F]` (decimal 10-15).

#### q-component:

The q-component is completely optional an should not be used to determine equivalence of two `match` URNs.
These fields may used in situations where it is preferential to include this metadata with the URN as
(e.g. a URL, plain text database field, ), opposed to putting it next to the URN 

| field     | type   | description  |
|-----------|--------|--------------|
| name      | string | a symbol name or other human readable identifier which is not required for matching, but may provide a naming hint |
| arch      | enum | A MIPS architecture as defined by [GCC](https://gcc.gnu.org/onlinedocs/gcc/MIPS-Options.html). The architecture can be suffixed with 'el' to indicate little-endian code.
| scope     | enum   | fragment, function, segment, or section |
| container | urn    | a URN of another resource which contains the data referenced by this URN |
| contains  | urn    | a URN of another resource contained by this URN (may occur multiple times) |


## Considerations

### Masking

The instruction masking rules are intended to be "safe" in that they won't capture position dependent information,
but more restrictive than just looking at op codes. Because several math related MIPS ops all use the `0` op code,
we found many cases where functions which would be considered different would match when just considering op codes.

Some knowledge of MIPS instructions is necessary when normalizing instructions to avoid capturing addresses of
global variables and functions. Including these values would result in nearly no matches unless the code was
placed at the same VRAM address.

Masking out operations with 16-bit immediate values may remove some relevant data, like constants. It has not been
my experience that these effect match quality. This should be addressed in a later version. It is likely that `coddog` has a much more comprehensive implementation of instruction normalization that should be integrated.

### Existing Use

This has scheme been used since 3/2025 on the [sotn-decomp](https://github.com/Xeeynamo/sotn-decomp) project for identifying duplicated code and selecting symbols when importing new overlays. It has been used primarily on PS1 and
PSP binaries. Because it can be used to cluster "identical" functions, existing decompiled overlays are used to
determine a "best" name when starting an overlay. It is also used to identify likely source file splits in `.text`
sections.

### Hash Selection

A block-based hash function would provide a value with higher entropy and reduce the likelihood of two urns
pointing to completely different functions. Such a collision hasn't been knowingly encountered, but it is a
possibility. The hash function was chosen for its ability to quickly find matches in raw files without need for
other configuration, simplicity of implementation, portability, and good-enough entropy.

The radix and modulus for the rolling hash were chosen to not need more than 64-bits during calculation. To
eliminate the need to check for overflow, a 32-bit prime modulus was selected. A prime number was chosen to
increase entropy, but there is some research that suggests that it doesn't make a difference and is more
expensive to calculate. Fletcher 64 uses the full 32-bit range (modulus = 0xFFFFFFFF) for computing its checksum.
That has the possibility of producing more efficient machine code. Performance hasn't been an issue when
dealing with thousands of segments and thousands of functions (fingerprints for 6,200 units [sections and functions combined] calculated serially takes 250ms).

### Data in the URN

At one point the URN had the arch in it, but that seems unnecessary. The haystack binary format may not be
the same as the binary format that generated the URN, and need not be. However, it is necessary to know the
arch, or at least the endianness of any haystack before searching it to ensure its instructions are normalized
correctly.

### Additional Work

Part of the intended output of this work is producing sets of well known fingerprint URNs to aid in identifying
SDK versions and cross-game copying.

`mipsmatch` releases should include a standard set of SDK identifiers.

### Other Uses

A tool like decomp.me could use identifiers to group scratches. This might be similar to the existing Family tree,
but would also simplify finding scratches that may have been uploaded with different symbols.

An offline dump of identifiers could be used to determine which functions have already been decompiled. For
example, when I start the Beetle Adventure Racing decomp project, it would be interesting to know how many
functions have already been solved.