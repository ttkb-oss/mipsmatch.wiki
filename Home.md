`mipsmatch` is a tool for finding code in MIPS binaries.

Features:

* Can create unique fingerprints for known functions and segments from MAP and ELF files
* Finds those fingerprints in linear time in binaries
* Works with big and little endian binaries
* Fingerprints are intended to be stable and can be used as unique keys ([pending](Identifiers))