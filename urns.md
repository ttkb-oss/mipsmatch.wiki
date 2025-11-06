# URNs

Purpose: uniquely identifiable, source opaque, searchable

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


    urn:decomp:match:fingerprint:0:<size>:<rkh-hash>

Version 0 uses a Rabin-Karp/Horner's Method algorithm to determine a unique value for a collection of MIPS instructions

| field | type | description |
|-------|------|-------------|
| size | base-10 int | the size of the data in bytes. |
| rkh-hash | base-16 int | The value of the RKH hash. Calculation described below.  |

#### q-component:

The q-component is completely optional an should not be used to determine equivalence of two `match` URNs.

| field  | type   | description  |
|--------|--------|--------------|
| name   | string | a symbol name or other human readable identifier which is not required for matching, but may provide a naming hint |
| arch   | enum   | compiler system architecture |
| family | enum  |  |
| scope | enum | snippet, function, segment, or section |
| container | urn   | a URN of another resource which contains the data referenced by this URN
| contains | urn | a URN of another resource contained by this URN (may occur multiple times)

### Examples                                                                                                                            

`urn:decomp:match:fingerprint:0:224:17bed049`                                                                          

`urn:decomp:match:fingerprint:0:112:8b4b9bb1`                                                                            

`urn:decomp:match:fingerprint:0:128:344d1662?=name=sword&arch=mips&family=R3000GTE&origin=urn:decomp:rom:ps1:SLUS_0067`

### Calculation

Version 0 hashes are intended for MIPS machine code. They may represent code at a contiguous snippet, function, segment, or entire section level. The resulting fingerprint only specifies the size and hash.

Given a range of bytes containing binary MIPS instructions:

1. All instructions should be converted to big-endian
2. If the last instruction in the range is a `nop`, the size should be reduced until at most one `nop` is present. If the instruction immediately proceeding a terminal `nop` is not one with a branch delay slot, the size should be reduced to eliminate that `nop` as well.
3. Instructions should be masked based on the following rules:
    * All R-Type instructions are used as is
    * All J-Type instructions (`j`, `jal`) are masked using 0xFC000000
    * All other instructions should be masked using 0xFFFF0000
4. Each instruction is accumulated into a hash using Horner's method:

    $$h({x_{0…n}}) = ((radix \cdot h(x_{1…n})) + x_0) \mod modulus$$

    Where $$radix = 4294967296$$ and $$modulus = 4294967279$$.

    For example, in rust:

    ```rust
    fn horner_hash(s: u32, acc: u64, radix: u64, q: u64) -> u64 {                          
        ((radix * acc) + (s as u64)) % q                                                   
    }

    let mut acc: u64 = 0;
    for i in (offset..(offset + size)).step_by(4) {                                                      
        let masked_ins = bytes_to_normalized_instruction(&bytes[i..(i + 4)], options.mips_family);
        acc = horner_hash(masked_ins, acc, options.radix, options.modulus);                
    }
    acc
    ```                                                                                  