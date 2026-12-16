# Low-Level Security

**From memory corruption to Dynamic Weird Machines**

*Reference guide, December 2026 — Technical Edition*

Memory and C fundamentals, allocator architecture, unexpected computational models, hardening and AI-assisted vulnerability research.

| Year | Source |
| --- | --- |
| 2002 | Gerardo Richarte · About Exploits Writing |
| 2003 | jp · Advanced Doug Lea's malloc exploits |
| 2011 | Bratus et al. · Exploit Programming |
| 2026 | Dave Aitel · Dynamic Weird Machine Programming |

> Reading and reference edition. No quizzes, answer keys or labs. Examples focus on normal operation, diagnosis and correction. Sources identified by reference codes.

## Contents

**I / Foundations**
1. [Memory, C and ABI](#01-memory-c-and-abi)
2. [Bugs, primitives and composition](#02-bugs-primitives-and-composition)
3. [Corruption, integers and strings](#03-corruption-integers-and-strings)
4. [ELF and control flow](#04-elf-and-control-flow)

**II / Heap and allocators**

5. [Chunk geometry](#05-chunk-geometry)
6. [Arenas, bins and states](#06-arenas-bins-and-states)
7. [The malloc and free paths](#07-the-malloc-and-free-paths)
8. [Invariants and unlink](#08-invariants-and-unlink)
9. [The evolution of glibc](#09-the-evolution-of-glibc)

**III / Computational models**

10. [Weird Machines](#10-weird-machines)
11. [LangSec and parsing](#11-langsec-and-parsing)
12. [HTTP/2 and interpretation](#12-http2-and-interpretation)

**IV / Defense and investigation**

13. [Memory mitigations](#13-memory-mitigations)
14. [Kernel and isolation](#14-kernel-and-isolation)
15. [Tools and evidence](#15-tools-and-evidence)
16. [From flaw to patch](#16-from-flaw-to-patch)

**V / Adaptive research**

17. [Dynamic Weird Machine Programming](#17-dynamic-weird-machine-programming)
18. [NGINX and study limitations](#18-nginx-and-study-limitations)
19. [Research at scale and risk](#19-research-at-scale-and-risk)
20. [Glossary and precision](#20-glossary-and-precision)

[References and further reading](#references)

---

# I / Foundations

## 01. Memory, C and ABI

*[R] slides 6–7; supplementary foundations.*

A process operates within a virtual address space. Address, object and value are different concepts: a pointer identifies a location; access validity depends on the object, its lifetime and permissions.

| Region | Role |
| --- | --- |
| Stack | Frames, local variables when materialized, and call state. |
| Heap | Dynamic allocations with explicit lifetimes. |
| .text | Instructions; typically mapped for reading and execution. |
| .data / .bss | Initialized / zero-initialized static data. |

### Bytes, length and capacity

```c
char buf[8] = "ABC";
char *p = buf;
/* sizeof buf == 8; strlen(buf) == 3 */
```

The null byte terminates the string, not the object. Capacity is 8 bytes, and string length is 3. `sizeof(p)` measures the pointer, not the available space.

### Architecture and conventions

| x86 / x86-64 | Role |
| --- | --- |
| EIP / RIP | Instruction pointer. |
| ESP / RSP | Stack pointer. |
| EBP / RBP | Frame base, when used. |

> In System V AMD64, pointers generally occupy 8 bytes, and the calling convention defines stack alignment and register usage. The 32-bit layouts in the presentation are not universal.

## 02. Bugs, primitives and composition

*[R] slides 5, 17 and 22–26; [B] pp. 15–19.*

**Bug** (defect) → **Vulnerability** (possible impact) → **Primitive** (capability) → **Composition** (observed effect)

Richarte separates the primitives provider, which abstracts the specifics of the flaw, from the primitives consumer, which uses those capabilities. This model helps compare different flaws without conflating their effects.

| Primitive | Description |
| --- | --- |
| Read | Unauthorized data access; may be local or more extensive. |
| Write | Data modification; varies in reach, value and precision. |
| Jump | Unauthorized influence over control flow. |
| Crash / resources | Interruption or resource consumption. |

### A primitive's contract

Document preconditions, address range, access width, controllable values, permissions, side effects, observability and repeatability. A limited operation does not automatically become arbitrary.

### Data-only versus control-flow

Changing an authorization state violates integrity even if instruction flow remains legitimate. Corrupting a call destination is a control-flow problem. The two dimensions are not equivalent, and return protections do not repair data corruption.

> The 2002 presentation does not define a formal automation scale. The connection to AI is an editorial interpretation supported by [B] and [O].

## 03. Corruption, integers and strings

*[R] slides 6–15; [CWE], [C].*

| Class | Cause and consequence |
| --- | --- |
| CWE-787 / 125 | Out-of-bounds write / read. |
| CWE-416 / 415 | Use-after-free / double free. |
| CWE-193 | Off-by-one: a one-unit error in a bound calculation. |
| CWE-190 / 195 | Integer overflow / incorrect signed conversion. |
| CWE-134 | Untrusted input interpreted as a format string. |

### Copies and conversions

A negative integer may become a large unsigned value when compared with `size_t`. Conversion depends on types and promotion rules. Validate before converting; validate the source and destination before copying.

```c
/* src: valid, terminated string; dst: cap bytes */
size_t n = strlen(src);
if (cap == 0 || n >= cap) return false;
memcpy(dst, src, n + 1);
return true;
```

The check reserves room for the terminator without calculating `n+1` before capacity is known. It assumes valid, non-overlapping objects. For overlapping ranges, consider `memmove`.

### Formatting and initialization

```c
printf("%s", input);   /* input is a valid string */
```

A constant format separates syntax from data. An unterminated string may cause an invalid read; emitting an entire partially initialized buffer can disclose residual bytes without crossing the allocation boundary.

> Distinguish a flaw, an invalid access and demonstrated disclosure. Undefined behavior guarantees neither a crash nor data exposure.

## 04. ELF and control flow

*[R] slides 19 and 25; [B] pp. 14–16; [ABI].*

ELF describes object files and executables on many Unix systems. Program headers guide loading; sections organize content for compilation, linking and analysis. File addresses are not necessarily runtime virtual addresses.

| Structure | Responsibility |
| --- | --- |
| Program headers | Segments to map and their permissions. |
| Symbols / relocations | Identification and adjustment of references. |
| GOT / PLT | Dynamic linking structures and call forwarding, depending on ABI and build. |
| Dynamic linker | Loads libraries and resolves references. |

### Code reuse

Return-oriented programming (ROP) and other code-reuse families show why preventing writable memory from being executable is insufficient. JOP/COP, SROP and abnormal stack changes are categories of control-flow manipulation; their feasibility depends on instructions, ABI and actual protections. This edition discusses the model and defenses, not chain construction.

### Call alignment

Under the conventional System V AMD64 ABI, the caller keeps RSP aligned to 16 bytes before a call; on function entry, the return address shifts RSP by 8 bytes. Instructions requiring alignment may fail if the convention is violated. Not every SIGSEGV is caused by this.

> NX limits data execution; CFI restricts indirect destinations; shadow stacks protect returns. These are distinct properties, not guarantees of vulnerability-free software.

---

# II / Heap and allocators

## 05. Chunk geometry

*[G] glibc 2.39, malloc.c: `malloc_chunk`, `request2size`, `chunk2mem`.*

Fixed reference: glibc 2.39 on x86-64 LP64, usual 16-byte alignment, no memory tagging. Offsets are relative to the start of the chunk, not the returned user pointer.

| Offset | Allocated | Free in double-linked bin | Tcache / fastbin |
| --- | --- | --- | --- |
| 0x00 | prev_size\* | prev_size\* | prev_size\* |
| 0x08 | size + flags | size + flags | size + flags |
| 0x10 | user data | fd | next / fd |
| 0x18 | user data | bk | key / residual data |
| 0x20 / 0x28 | data, if it fits | fd_nextsize / bk_nextsize\*\* | residual data |

\* `prev_size` is meaningful when the preceding neighbor is free for coalescing. \*\* nextsize fields are relevant to largebins and are not available storage in every chunk. Fastbins do not use `key`.

### Size flags

| Mask | Name | Meaning |
| --- | --- | --- |
| 0x1 | PREV_INUSE | State of the preceding physical neighbor. |
| 0x2 | IS_MMAPPED | Individually mapped allocation. |
| 0x4 | NON_MAIN_ARENA | Association with a non-main arena, when applicable. |

The user pointer starts at +0x10. The two-field header does not imply a 16-byte cost for every request: the traditional scheme reuses space at the chunk boundary. Available space also depends on mmap and tagging.

> Normalization example: requests of 0x18 and 0x19 yield internal sizes of 0x20 and 0x30, respectively, in this scenario. Calculation includes a minimum and overflow checks; do not treat the formula as a malloc contract.

## 06. Arenas, bins and states

*[G] `malloc_state`, `main_arena`, `tcache_entry`; [P] appendix I.*

An arena maintains memory-management structures. `main_arena` is the main arena; other arenas may exist. The `malloc_state` structure maintains top, bins, fastbins, last_remainder, accounting and synchronization. `mp_` is a separate set of global parameters.

| Structure | Normal organization |
| --- | --- |
| Tcache | Per-thread cache, singly linked lists; reduces contention and reuses chunks. |
| Fastbins | Singly linked lists by size class; deferred coalescing. |
| Unsorted bin | Intermediate queue for consolidated chunks or remainders. |
| Smallbins | Doubly linked lists for exact size classes. |
| Largebins | Doubly linked lists with additional size ordering. |
| Top | Chunk at the managed edge of an arena, outside regular bins. |

### Doubly linked versus singly linked lists

In circular doubly linked lists, each element has forward and backward links; sentinel heads are represented in the corresponding arena structure, not always in `main_arena`. In tcache and fastbins, there is no `bk` field with the same semantics.

> The logical state "free for reuse" is not the same as "free for coalescing." Tcache and fastbins may retain the in-use state seen by coalescing routines.

## 07. The malloc and free paths

*[G] glibc 2.39: `__libc_malloc`, `_int_malloc`, `__libc_free`, `_int_free`.*

### Normal allocation

**malloc** (request) → **Cache** (hit / miss) → **Arena** (search) → **System** (if needed)

The `__libc_malloc` wrapper initializes the allocator when needed and checks tcache before delegating to an arena. `_int_malloc` normalizes the request, searches appropriate structures and may populate the cache during certain searches.

Fastbins and smallbins serve suitable size classes; the unsorted bin is processed and chunks may be distributed to bins. Size-based searches, splitting the top, consolidation and acquisition of system memory depend on state. This is not a mandatory linear queue.

### Normal deallocation

**free** (valid object) → **Cache** (if eligible) → **Arena** (if needed) → **System** (mmap case)

In 2.39, mmap deallocation has its own path. For arena chunks, `_int_free` performs checks and may return a chunk to tcache or fastbins. The coalescing path uses `_int_free_merge_chunk` and helpers; free neighbors are considered, and the result may enter the unsorted bin or merge with the top.

`malloc_consolidate` processes fastbins when allocator conditions require it. Tcache chunks are not automatically treated as doubly linked bin chunks. Read the exact flow in the version of the source code being used.

> Both sequences summarize legitimate operation. Not every free passes through `unlink_chunk`; not every `unlink_chunk` call originates from free.

## 08. Invariants and unlink

*[G] glibc 2.39: `unlink_chunk`; [R] slide 8; [P] §4.1; [B] p. 15.*

An invariant is a property that must remain true while a structure operates. A valid doubly linked list requires reciprocity: the next neighbor points back to the element, and the previous neighbor points forward to it.

### Legitimate removal of an element

A (previous) → B (removed) → C (next) becomes A (previous) → C (next).

`unlink_chunk` removes a chunk from a bin. The routine checks consistency between physical chunk sizes and link reciprocity before reconnecting neighbors. For certain largebins, it also checks additional size links.

| Check | What it protects |
| --- | --- |
| Size consistency | Agreement between chunk size and the next boundary record. |
| Reciprocity | Each neighbor confirms the relationship declared by the element. |
| nextsize links | Consistency of size ordering, when applicable. |

### From structure to historical primitive

The aa4bmo (Almost Arbitrary 4 Bytes Mirrored Overwrite) described in 2003 represents a constrained write with a secondary effect arising from maintenance of old lists under corruption. Four bytes belong to the 32-bit environment; do not extrapolate the effect to recent versions.

> Integrity failures or invalid addresses may abort execution. Corruption does not guarantee a useful write. The historical concept is not restricted to a single coalescing call.

## 09. The evolution of glibc

*[G], [T], [DF], [SL], [H] and [P].*

glibc has evolved since the 2.2.x versions studied in Phrack. The table records implementation milestones, not a matrix of "live" and "dead" techniques. Backports and parameters may change behavior.

| Milestone | Change and consequence |
| --- | --- |
| 2.26 (2017) | Tcache introduced. Small-block reuse now also depends on the per-thread cache. |
| 2.29 (2019) | Additional checks, including detection of double frees in tcache; backports reached earlier series. |
| 2.32 (2020) | Safe-Linking for singly linked tcache and fastbin lists; alignment validation. |
| 2.34 (2021) | Malloc hooks removed from the effective API; compatibility symbols may remain without effect. |
| 2.39 (2024) | Reference version for this edition's diagrams; internal routines and checks are not a stable API. |

### Safe-Unlinking and Safe-Linking

Safe-Unlinking validates links in doubly linked lists. Safe-Linking protects the representation of singly linked list pointers using address-derived information and checks alignment. Neither provides complete memory safety.

### Configuration and limits

In the 2.39 reference, traditional tcache defaults to 64 classes and 7 entries per class, subject to configuration. The largest default request on x86-64 is 1032 bytes (0x408); internal chunk size is not requested size.

> When assessing a product, record distribution, package, architecture, build, version, patches and effective configuration. Do not assume the nominal version alone determines behavior.

---

# III / Computational models

## 10. Weird Machines

*[B] pp. 14–19; [R] slides 17 and 22–26.*

Bratus and coauthors describe systems capable of computations unforeseen by their designers. A weird machine is a model of these emergent computations, not an additional physical component.

**Input** (data) → **State** (memory and logic) → **Transition** (behavior) → **Result** (observable state)

### From intended state to reachable state

Consider a service with disconnected, authenticated and closed states. Policy permits access to data only in the authenticated state. If an improperly accepted input leads to an inconsistent authorization state, a transition appears that does not belong to the original model.

| Concept | Interpretation |
| --- | --- |
| State | Values relevant to execution and security. |
| Transition | State change produced by processing. |
| Primitive | Abstraction of a reproducible effect. |
| Weird instruction | Unexpected operation offered by the system. |
| Weird machine | Set of states and transitions allowing unforeseen computation. |

### Constructive evidence

The authors compare exploitation demonstrations to constructive proofs: execution provides evidence that a computation considered impossible occurred. This is not a universal proof and does not characterize every configuration.

> The central security question: which states are reachable through untrusted inputs, and which properties must remain true?

## 11. LangSec and parsing

*[B] pp. 19–20; [C] atoi man page.*

Language-Theoretic Security (LangSec) connects security to the language of accepted inputs. A parser should recognize the intended grammar, reject ambiguous input and produce a validated representation before business logic acts.

### Example message contract

```text
MSG:<decimal>:<text>
  decimal := one or more ASCII digits
  text    := bytes after the second delimiter
  rule    := length(text) == decimal
```

The grammar must define whether text may contain colons, which encoding is accepted, whether length counts bytes or characters, and the maximum allowed length. A valid prefix does not imply a valid message.

### Why atoi does not validate a grammar

`atoi` converts the numeric prefix of a string. It may accept whitespace or ignore a suffix; it does not reliably report errors. Outside the range of `int`, behavior is undefined by the C standard. Saturation at `INT_MAX` is not guaranteed.

### Separate the stages

**Frame** (boundaries) → **Recognize** (grammar) → **Validate** (range and size) → **Use** (valid object)

A robust routine delimits the field, validates digits, converts with error detection (for example, `strtol` with `errno` and `endptr`), verifies range and length, and only then copies data. Handle input with an explicit length.

> Fuzzing and differential testing help detect disagreements between parsers but do not prove general equivalence.

## 12. HTTP/2 and interpretation

*[HTTP] RFC 9113; [O] NGINX study.*

HTTP/2 transports HTTP messages in binary frames and allows multiple streams within a connection. The connection, each stream and the header decoder maintain distinct states that must remain consistent.

| Element | Role |
| --- | --- |
| DATA | Message body transport. |
| HEADERS / CONTINUATION | Header blocks and their continuation. |
| SETTINGS | Connection parameters. |
| RST_STREAM / GOAWAY | Stream termination or connection shutdown. |
| HPACK | Header compression with associated state. |

### Interpretation boundaries

**Client** (message) → **Proxy** (decoding) → **Server** (validation) → **Application** (semantics)

When components interpret boundaries, normalization or states differently, security inconsistencies can arise. Desync is a family of interpretation problems, not a synonym for heap corruption.

### Defensive requirements

Validate sizes before allocating, frame and stream limits, permitted message sequences, state transitions and memory consumption. Conformance testing and resource limits complement one another.

> The NGINX case discussed later is a specific memory flaw in an HTTP/2 context. The protocol specification is not a description of the root cause of this CVE.

---

# IV / Defense and investigation

## 13. Memory mitigations

*[G], [CFI], [SCS], [KS]. Supplementary technical context.*

| Control | Purpose and limitation |
| --- | --- |
| ASLR / PIE | Randomize locations; does not protect object integrity. |
| NX / DEP | Restrict page execution; does not eliminate code reuse. |
| Stack canary | Detect certain stack corruptions before return. |
| RELRO | Restrict modifications to linking structures after relocation. |
| CFI / KCFI | Validate certain indirect call destinations. |
| CET shadow stack / SCS | Maintain a protected copy of return addresses; distinct mechanisms. |
| PAC / MTE (Arm) | Pointer authentication / tag-based detection, depending on support. |
| FORTIFY_SOURCE | Checks on selected operations using size information. |
| Stack-clash protection | Reduce unintended jumps over guard pages. |
| Automatic initialization | Reduce exposure of uninitialized data. |

### Alternative allocators

Scudo and hardened_malloc are examples of allocators designed for hardening. Their presence and configuration depend on product, platform and version. Their policies differ from glibc; do not apply the same internal model.

> Production mitigation, development-time detection and root-cause prevention are three distinct categories. ASan and fuzzing primarily belong to investigation and validation.

## 14. Kernel and isolation

*[KS] self-protection documentation; [K] OpenAI study.*

A kernel flaw may cross isolation boundaries protecting processes and data. The kernel also uses allocators and object structures, but is not an instance of ptmalloc. SLUB and page management follow their own rules.

| Area | What to review |
| --- | --- |
| IPC objects and messages | Lengths, buffer references, ownership and lifetime. |
| Pipes and page buffers | Flags, permissions and page sharing. |
| Drivers and interfaces | Input validation, accessibility and required configurations. |
| Concurrency | Locks, object references, race conditions and UAF. |

### Kernel hardening

| Control | Purpose |
| --- | --- |
| KASLR | Vary the kernel location. |
| SLAB_FREELIST_HARDENED / RANDOM | Protect and randomize free-object structures. |
| HARDENED_USERCOPY | Restrict copying between kernel and user space. |
| CFI / KCFI | Validate certain indirect calls. |
| INIT_ON_ALLOC / VMAP_STACK | Reduce residual data / improve stack isolation. |

Each option requires kernel, architecture and build support. Risk classification must distinguish local access, privileges, configuration, loaded drivers and observed impact.

> Local privilege escalation is an impact category, not a synonym for every kernel vulnerability.

## 15. Tools and evidence

*[AS], [MS], [G], [CFI].*

| Tool | Investigative use |
| --- | --- |
| GDB / LLDB | Backtrace, origin of failure, values and inspection of valid objects. |
| readelf / objdump | ELF structure, symbols, relocations and instructions. |
| checksec | Summary of binary properties; verify protection at runtime. |
| ASan | Detect classes of invalid accesses and UAF. |
| MSan / UBSan / TSan | Uninitialized data / selected UB / data races. |
| Valgrind / Massif / heaptrack | Memory diagnosis and allocation profiling. |
| Fuzzing | Generate varied inputs and find reproducible failures. |
| strace / ltrace | Observe system / library calls. |

### Reproducibility

Record commit, compiler version, flags, libraries, symbols, environment, configuration and minimal input. Compare instrumented diagnosis with the actual build: sanitizers change layout, timing and memory management.

```sh
cc -g -O1 -fsanitize=address,undefined \
   -fno-omit-frame-pointer program.c -o program
```

The example instruments your own code. It helps locate the origin of a failure; it does not certify security. Keep crash evidence, invalid access evidence and security impact separate.

> Core dumps may contain secrets. Restrict access, retention and sharing of these artifacts.

## 16. From flaw to patch

*[CWE], [CV], [KS]; editorial synthesis.*

**Discovery** (hypothesis) → **Validation** (evidence) → **Correction** (root cause) → **Regression** (verification)

### Technical report

| Field | Content |
| --- | --- |
| Scope | Component, version, authorization and environment. |
| Root cause | Invalid condition and responsible code path. |
| Evidence | Verifiable diagnosis, expected and observed behavior. |
| Impact | Violated property, conditions and limitations. |
| Patch | Change restoring the invariant; alternatives considered. |
| Regression | Valid and invalid cases, versions and configurations tested. |

### Prevention by design

Control ownership and lifetime; use explicit-length abstractions; validate conversions and arithmetic; centralize parsing; consider memory-safe languages for high-risk components. These choices reduce classes of defects without eliminating logic errors.

### Rules of engagement (ROE)

Define authorized systems, time window, permitted actions, resource limits, data handling, responsible parties and stop criteria in writing. Impact testing should occur in controlled environments with observability and recovery options.

> A fix validated against one reproduction does not demonstrate absence of other flaws; code review and independent testing remain important.

---

# V / Adaptive research

## 17. Dynamic Weird Machine Programming

*[O] Dave Aitel, OpenAI, December 15, 2026; [B] pp. 18–20.*

The OpenAI article proposes keeping a reasoning model involved during the execution of an impact-validation process. The reported result suggests adaptation to observed state may reduce some portability work.

| Approach | Conceptual difference |
| --- | --- |
| Static | Decisions and hypotheses are established in advance; results depend on anticipated conditions. |
| Adaptive | Runtime observations guide subsequent decisions within the assessed environment. |

### Methodological interpretation

**Observe** (evidence) → **Interpret** (hypothesis) → **Validate** (bounded test) → **Record** (result)

A defensive investigation loop requires observability, reliable evidence, authorized actions and stop criteria. Logs, symbols, source and diagnostics may support interpretation, but their availability must be documented, not assumed.

Model quality does not replace oracle quality: observations may be incomplete, noisy or biased. An incorrect hypothesis does not become fact because AI produced it.

> The study demonstrates a specific case; it does not establish universal exploitation, guaranteed transfer to closed-source targets or the dispensability of human validation.

## 18. NGINX and study limitations

*[O] case study and recommendations for defenders.*

The publication describes an NGINX HTTP/2 vulnerability, CVE-2026-123007, and compares a conventional method with one using GPT-6 Cyber. On the Rocky Linux test server under high load, the former stopped in all observed runs, and the latter achieved code execution in all reported attempts. Stopping preventively does not mean the worker crashed.

| Aspect | Correct interpretation |
| --- | --- |
| Environment | Controlled experiment with local NGINX source and runtime memory observation. |
| Result | All observed attempts, not universal 100% effectiveness. |
| Sample | The consulted text does not provide a denominator sufficient for statistical inference. |
| Transfer | The publication does not establish general performance on targets without source, or on different versions or environments. |

### Operational response

The article identifies NGINX Open Source 1.30.7 and 1.31.9 as fixed versions. Operators should consult the vendor advisory and distribution package because backports may change version interpretation.

### What to measure in defensive research

Number of tests, failures by category, versions assessed, observed impact, cost, time, human interventions and side effects. Compare with a baseline and preserve limitations.

> This guide does not reproduce the experiment or implement the exploitation agent. Interpretation is based on the publication, not independent tests.

## 19. Research at scale and risk

*[K] OpenAI, November 4, 2026; [CV] FIRST CVSS 4.0.*

The Linux kernel study reports 2,308 candidates analyzed, 1,724 reproduced vulnerabilities and 948 demonstrations of local privilege escalation. Denominators are essential when interpreting the results.

| Category | Count | Proportion |
| --- | --- | --- |
| Candidates | 2,308 | 100% of candidates |
| Reproduced | 1,724 | 74.7% of candidates |
| LPE demonstrated | 948 | 41.1% of candidates; 55.0% of reproduced cases |

It is incorrect to call all 1,724 cases LPEs: 948 are demonstrations of escalation. The numbers describe the investigated set, not the prevalence of flaws in Linux.

### CVSS and prioritization

CVSS 4.0 organizes Base, Threat, Environmental and Supplemental metrics. The score describes severity under its model; it is not an incident probability or a universal patch queue. Combine it with exposure, asset importance, exploitation evidence and patch availability.

### Research and remediation ecosystem

Aardvark, Codex Security, Daybreak and Patch the Planet represent related initiatives for discovery, validation, triage and maintainer support. Evaluate each publication by the metrics and scope it actually reports.

> Priority should reflect up-to-date evidence without turning one study's results into claims about every environment.

## 20. Glossary and precision

*Key terms for reading the original sources.*

| Term | Meaning / usage |
| --- | --- |
| Bounds / lifetime | Object boundaries / duration of validity. |
| Chunk / bin / arena | Allocation unit / free-chunk structure / allocator state. |
| Coalescing / splitting | Merging / dividing chunks. |
| Invariant / integrity | Preserved property / consistency. |
| Information disclosure | Unauthorized exposure of information. |
| Memory leak | Unreleased memory; distinct from information disclosure. |
| Primitive / weird machine | Elementary capability / unexpected computational model. |
| Reachability / oracle | Ability to reach a state / observation mechanism. |
| Hardening / regression | Security strengthening / recurrence of an unwanted behavior. |

### Interpretation errors to avoid

- **Crash ≠ code execution.** A crash does not prove a greater effect.
- **Free chunk ≠ doubly linked bin.** Cache state matters.
- **atoi ≠ validation.** Saturation is not guaranteed.
- **Version ≠ configuration.** Backports and build options matter.
- **74.7% ≠ LPE proportion.** This is the candidate reproduction rate.
- **Observed 100% ≠ universal effectiveness.** Report sample and conditions.
- **Sanitizer ≠ complete mitigation.** Instrumentation detects classes of flaws, changes the environment and has limitations.

> Editorial principle: normal operation → expected property → observed violation → evidence → correction.

---

# References

## Primary sources

- **[R]** Richarte, G. (2002). *About Exploits Writing.* Core Security Technologies, 31-slide presentation. User-supplied file; slides 5–15, 17–19, 22–26.
- **[P]** jp (2003). *Advanced Doug Lea's malloc exploits.* Phrack 61:6. Historical context, §3, §4.1, §4.2 and appendix I.
- **[B]** Bratus, S. et al. (2011). *Exploit Programming: From Buffer Overflows to "Weird Machines" and Theory of Computation.* ;login: 36(6), 13–21. User-supplied file; original bibliography includes [R] and [P].
- **[O]** Aitel, D. (2026). *Dynamic Weird Machine Programming.* OpenAI, Dec. 15. Adaptive research and evidentiary limitations.
- **[K]** OpenAI (2026). *A thousand fewer paths to root*, Nov. 4. Kernel counts, validation and remediation.
- **[G]** GNU C Library. *malloc/malloc.c*, glibc-2.39 tag. Reference source for diagrams and code paths.
- **[T]** GNU C Library. *Memory Allocation Tunables* (2.26). Per-thread cache documentation.
- **[SL]** GNU C Library (2020). *Add Safe-Linking to fastbins and tcache.* Mechanism history.
- **[H]** GNU C Library (2021). *Release 2.34.* Changes to the malloc hook API.

## Further reading

Technical documentation and related publications; not full translations.

- **[C]** Linux man-pages. atoi(3).
- **[DF]** GNU C Library. History of tcache double-free correction.
- **[ABI]** System V AMD64 psABI.
- **[CWE]** MITRE. Common Weakness Enumeration.
- **[HTTP]** IETF. RFC 9113: HTTP/2.
- **[KS]** Linux kernel. Kernel Self-Protection.
- **[AS]** LLVM. AddressSanitizer.
- **[MS]** LLVM. MemorySanitizer.
- **[CFI]** LLVM. Control Flow Integrity.
- **[SCS]** LLVM. ShadowCallStack.
- **[CV]** FIRST. CVSS v4.0.
- **[A]** OpenAI. Introducing Aardvark.
- **[CS]** OpenAI. Codex Security.
- **[DB]** OpenAI. Daybreak.
- **[PP]** OpenAI. Patch the Planet.
- **[F]** OpenAI. Daybreak for Frontline Defenders.
- **[V]** OpenAI. Coordinated vulnerability response.

> Scope: synthesis of the four central sources, allocator documentation, protections and risk assessment. Not all recursive references or versions were verified. No independent reproduction of the studies. Examples of normal operation are educational and do not constitute exploitation chains. This English edition translates the Portuguese technical edition; sources and reported results were not independently reverified during translation.
