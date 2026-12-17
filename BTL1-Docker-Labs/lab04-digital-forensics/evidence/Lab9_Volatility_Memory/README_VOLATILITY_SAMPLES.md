# Lab 9 — Volatility 2 / Volatility 3 / Volatility Workbench Memory Dumps

Real Windows RAM dumps are 256 MB – 2 GB compressed, so download any of these FREE official public memory images right into this folder:

1. **CyberDefenders — Reveal (FREE, Volatility 3):** `https://cyberdefenders.org/blueteam-ctf-challenges/reveal/`
2. **CyberDefenders — DumpMe (FREE, Volatility 2/3):** `https://cyberdefenders.org/blueteam-ctf-challenges/dumpme/`
3. **Volatility Foundation Official Public Memory Samples (Cridex / Stuxnet / Zeus):** `https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples`

Once saved here (e.g., `cridex.vmem` or `192-168-1-10.raw`), run inside `btl1-lab04-dfir`:
```bash
vol -f /evidence/Lab9_Volatility_Memory/<dump> windows.info
vol -f /evidence/Lab9_Volatility_Memory/<dump> windows.pstree
vol -f /evidence/Lab9_Volatility_Memory/<dump> windows.cmdline
vol -f /evidence/Lab9_Volatility_Memory/<dump> windows.netscan
vol -f /evidence/Lab9_Volatility_Memory/<dump> windows.malfind
```
