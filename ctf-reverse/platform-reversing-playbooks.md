# Platform and Binary Reversing Playbooks

Platform-oriented reversing workflows for CTF binaries and real-world samples.
The goal is always the same: recover the algorithm, input format, comparison,
or keygen path with the least tooling that settles the question.

## Platform Reversing: Triage Before Deep Diving

- Run `file`, `checksec`/`rabin2 -I`, `strings -n 5`, `readelf -h/-S/-s` or
  `pefile`/`Dependencies`; identify architecture, protections, and runtime.
- Execute in a sandbox and capture behavior: arguments, network, file/registry
  access, prompts, and crash points.
- Search for success/failure strings, flag format, encoded constants, and
  suspicious comparisons; xref them in disassembly.
- Choose route: source-level (.NET/Java/Android), native (Ghidra/IDA), dynamic
  (gdb/x64dbg/Frida), or emulation/unicorn for small routines.
- Keep notes: addresses, renamed functions, discovered structs, and input/
  output examples.

## Platform Reversing: Ghidra Workflow

- Create a project, import with correct language/compiler, analyze with
  default analyzers, then inspect entry/main and xrefs to imported functions.
- Start from `entry`/`main` or a known string; use `Search > For Strings`,
  xrefs, and decompiler window to reconstruct logic.
- Define types/structs and rename variables/functions as meaning emerges;
  use comments for hypotheses and "definition/usage" to trace data flow.
- For C++ classes, use RTTI/vtable names to recover class methods; for Go,
  use `redress`/Ghidra Go plugins to restore symbols/types; for Rust, locate
  `main` and inspect `core::fmt`/`Result` patterns.
- Patch in memory/file for debugging only on copies; use Ghidra's debugger or
  export to gdb/x64dbg with symbols.
- Verify by reimplementing the recovered check in Python and matching outputs
  for multiple inputs.

## Platform Reversing: Native ELF and PE

- ELF: check PIE/NX/RELRO/canary, dynamic symbols (`readelf -s`, `nm -D`),
  PLT/GOT, constructors (`.init_array`), and stripped binary recovery.
- PE: inspect PE headers, imports/exports, resources, TLS callbacks, and
  section entries; use `rabin2 -zz` for strings and `pefile` for structure.
- Locate `main` via libc `__libc_start_main` argument in gdb; for MSVC/PE,
  look at `mainCRTStartup`/WinMain.
- Dynamic tracing: `ltrace`/`strace`, gdb breakpoints on `strcmp`/`memcmp`/
  `strncmp`, x64dbg on Windows; watch arguments and memory at comparison.
- If anti-debug is present, patch `IsDebuggerPresent`/`ptrace` checks in a copy
  or use ScyllaHide.
- Common CTF patterns: XOR/add/sub obfuscation, S-boxes, rolling hashes,
  RC4, matrix operations, and VM dispatch loops; extract constants and rebuild
  the algorithm in Python.

## Platform Reversing: Go Binaries

- Use `go version -m binary` and `strings` to find module paths, build info,
  and function names; `rabin2 -zz` or `redress` recovers Go metadata.
- In Ghidra install a GoReSym/Ghidra Golang analyzer or use `redress -src`;
  restore function names and types to make decompilation readable.
- Go calling convention passes args on stack; slice/string/interface layouts
  matter when reading decompiler output.
- Look for `main.main`, `os.Args`, flag parsing, goroutines/channels, and
  standard crypto/encoding packages (`encoding/base64`, `crypto/aes`).
- Strip/symbol-less binaries still contain pclntab; recover names before
  manual analysis.

## Platform Reversing: Rust Binaries

- Release builds strip symbols but contain panic strings, source file paths,
  and crate names; `strings` frequently identifies libraries/crypto usage.
- Find `main` via `rustc` entry patterns (e.g., call from
  `lang_start_internal`), then follow closure/iterator chains.
- Recognize `Result`/`Option`, slices (`ptr,len`), `String`, and trait-object
  vtables; use Ghidra Rust demangler or `rabin2 -s` on legacy symbols.
- Crypto often comes from crates (`aes`, `chacha20`, `sha2`, `rsa`); identify
  by constants (S-boxes, IVs) and reimplement in Python.
- For obfuscated Rust, focus on observable I/O and memory comparisons; dynamic
  tracing may be faster than reading monomorphized generics.

## Platform Reversing: .NET and Java

- .NET: `dnSpy`/ILSpy decompile to C#; inspect assembly metadata, resources,
  embedded DLLs, and string encryption. Use `de4dot` for obfuscators; debug at
  runtime with dnSpy breakpoints.
- Look for `Assembly.Load`, `Activator.CreateInstance`, reflection, P/Invoke,
  and `Convert.FromBase64String`; dump dynamically loaded assemblies.
- Java/JAR: `jd-gui`, `CFR`, or `fernflower`; inspect manifest, dependencies,
  serialization, and custom classloaders. Run with `java -jar` and break in
  JDB/IntelliJ for checks.
- Android: `jadx` for Java/Kotlin, `apktool` for resources/smali, native `.so`
  via Ghidra. Inspect `AndroidManifest.xml`, exported components, and API calls.
- Unity games: `AssetRipper`/`Il2CppDumper`/`il2cpp` inspection; recover
  `Assembly-CSharp.dll` or `global-metadata.dat` and dump methods.
- Verify by reconstructing validation logic and running a keygen/checker.

## Platform Reversing: Dynamic Instrumentation and Frida

- Start with debugger breakpoints on comparison/verification functions and
  memory dumps of buffers before/after transforms.
- Frida basics: enumerate modules/exports, hook native functions, intercept
  Java methods, and dump memory; use `frida-trace` for quick call grabbing.
- Android: hook `String.equals`, crypto `Cipher.doFinal`, `System.loadLibrary`,
  root/emulator checks; bypass pinning with `objection` in authorized scope.
- iOS: `objection`/`frida` on jailbroken device or simulator for keychain,
  class/method enumeration, and SSL pinning bypass.
- Dump decrypted strings/keys at runtime rather than statically reversing
  heavy obfuscation; log inputs/outputs and rebuild the algorithm.
- Keep hooks minimal and reproducible; record script and offsets used.

## Platform Reversing: Firmware and Embedded

- Identify firmware images (`file`, `binwalk`, entropy), extract file systems
  (`binwalk -e`, `unsquashfs`, `jefferson`, `ubi_reader`).
- Analyze init scripts, web servers, hardcoded credentials/keys, private
  certificates, update mechanisms, and debug services.
- For kernel/U-Boot images, unwrap headers/uImage/FIT and locate load
  addresses; use QEMU for the matching architecture.
- Emulate MIPS/ARM binaries with `qemu-user` and a matching sysroot;
  stub missing hardware calls when needed.
- UEFI: parse firmware volumes (`UEFITool`, `chipsec`), locate DXE drivers
  and bootkit persistence hooks; inspect variable/NVRAM handlers.
- Rootkits: compare kernel modules/SSDT/IAT hooks, inspect `sys_call_table`
  and DKOM; use memory forensics in a lab.

## Platform Reversing: Ransomware and Crypto Routines

- Locate file-walk logic, extension filtering, key generation, encryption
  loop, and key storage; determine symmetric algorithm (AES/ChaCha20) and mode.
- Identify per-file key wrapping (RSA/ECC), IV/nonce handling, and any
  hardcoded/weak PRNG seeds.
- Check for intermittent encryption (partial blocks), multi-threaded chunks,
  and file footer/key-material formats.
- Recover keys from memory dumps or process state if encryption is still
  running; use `volatility`/Ghidra scripts to search for key schedules.
- Validate decryption on a copy with the recovered algorithm; document exact
  parameters (key/nonce/tag/layout).

## Platform Reversing: VMs, Packers, and Anti-Analysis

- Recognize VM obfuscators: bytecode array + dispatcher loop + handler table;
  lift handler semantics into a Python interpreter rather than reading the
  dispatcher repeatedly.
- Packed samples: dump OEP image from memory, reconstruct imports, and scan
  for next-stage code; use x64dbg Scylla or a custom dumper.
- Anti-debug/anti-VM: enumerate checks first (PEB flags, timing, CPUID,
  registry, process names), then patch or emulate them in a copy.
- Control-flow flattening: recover the state variable and switch cases, or
  use symbolic execution (angr) on small functions.
- Symbolic execution: model input bytes, add constraints for success path,
  and solve with z3; keep branch count manageable or use concolic tracing.

## Platform Reversing: Reporting the Recovered Logic

- State file/platform, protections, entry point, and key functions/addresses.
- Explain the algorithm and input format (length, charset, transformation,
  comparison) with examples.
- Provide a solver/keygen script and verify it against the original binary.
- List remaining uncertainties or anti-analysis limitations truthfully.
