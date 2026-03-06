# PoC-TlsCallback-injector

This PoC allows injecting a custom DLL via a TLS callback from a specified DLL. 
It recreates the target process with the CREATE_SUSPENDED flag, injects the DLL and shellcode, and then resumes the process.

Example usage: https://www.youtube.com/watch?v=t9nz-Wtr_8c
