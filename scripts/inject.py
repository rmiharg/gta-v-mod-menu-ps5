#!/usr/bin/env python3
"""
SPRX Injector — PC-side backup.
Connects to ps5debug-NG over the network and injects blob.bin into GTA V.
Usage: python3 inject.py <PS5_IP> [blob.bin] [blob_syms.txt]
"""
import sys, struct, socket, time, os

MAGIC       = 0xFFAABBCC
PORT        = 744
SUCCESS     = 0x80000000  # unswapped
RVA_RUN     = 0x0305B8E0
STOLEN      = 14
ORIG_BYTES  = bytes.fromhex("488D8754010000488905023BD302")

CMD_PROC_LIST    = 0xBDAA0001
CMD_PROC_READ    = 0xBDAA0002
CMD_PROC_WRITE   = 0xBDAA0003
CMD_PROC_MAPS    = 0xBDAA0004
CMD_PROC_ALLOC   = 0xBDAA000B
CMD_PROC_PROTECT = 0xBDAA0008

def bswap32(v): return struct.unpack(">I", struct.pack("<I", v))[0]
def ok(s): return bswap32(s) == SUCCESS

class Dbg:
    def __init__(self, host):
        self.s = socket.create_connection((host, PORT), timeout=10)
    def _send(self, data):
        self.s.sendall(data)
    def _recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk: raise ConnectionError("lost connection")
            buf += chunk
        return buf
    def cmd(self, op, data=b""):
        self._send(struct.pack("<III", MAGIC, op, len(data)) + data)
    def reply(self):
        r = self._recv(8)
        status, dlen = struct.unpack("<II", r)
        return status, bswap32(dlen)
    def proc_list(self):
        self.cmd(CMD_PROC_LIST)
        st, dlen = self.reply()
        assert ok(st), f"PROC_LIST fail: {st:#x}"
        data = self._recv(dlen)
        entries = []
        for i in range(dlen // 36):
            name = data[i*36:i*36+32].split(b"\x00")[0].decode()
            pid  = struct.unpack_from("<I", data, i*36+32)[0]
            entries.append((name, pid))
        return entries
    def gta_pid(self):
        for name, pid in self.proc_list():
            if "eboot.bin" in name: return pid
        return None
    def maps(self, pid):
        self.cmd(CMD_PROC_MAPS, struct.pack("<I", pid))
        st, dlen = self.reply()
        assert ok(st), f"PROC_MAPS fail: {st:#x}"
        data = self._recv(dlen)
        entries = []
        for i in range(dlen // 58):
            name  = data[i*58:i*58+32].split(b"\x00")[0].decode()
            start, end, off = struct.unpack_from("<QQQ", data, i*58+32)
            prot = struct.unpack_from("<H", data, i*58+56)[0]
            entries.append((name, start, end, off, prot))
        return entries
    def exe_base(self, pid):
        for name, start, end, off, prot in self.maps(pid):
            if "executable" in name and (prot & 4): return start
        return None
    def read(self, pid, addr, length):
        self.cmd(CMD_PROC_READ, struct.pack("<IQI", pid, addr, length))
        st, dlen = self.reply()
        assert ok(st), f"READ fail at {addr:#x}: {st:#x}"
        return self._recv(dlen)[:length]
    def write(self, pid, addr, data):
        self.cmd(CMD_PROC_WRITE, struct.pack("<IQI", pid, addr, len(data)))
        st, _ = self.reply()
        assert ok(st), f"WRITE header fail: {st:#x}"
        self._send(data)
        st, _ = self.reply()
        assert ok(st), f"WRITE data fail: {st:#x}"
    def alloc(self, pid, size):
        self.cmd(CMD_PROC_ALLOC, struct.pack("<II", pid, size))
        st, dlen = self.reply()
        assert ok(st), f"ALLOC fail: {st:#x}"
        return struct.unpack("<Q", self._recv(8))[0]
    def protect(self, pid, addr, length, prot):
        self.cmd(CMD_PROC_PROTECT, struct.pack("<IQII", pid, addr, length, prot))
        st, _ = self.reply()
        return ok(st)

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <PS5_IP> [blob.bin] [blob_syms.txt]")
        sys.exit(1)

    host      = sys.argv[1]
    blob_path = sys.argv[2] if len(sys.argv) > 2 else "build/blob.bin"
    syms_path = sys.argv[3] if len(sys.argv) > 3 else "build/blob_syms.txt"

    blob = open(blob_path, "rb").read()
    print(f"blob: {len(blob)} bytes")

    # Parse symbols
    syms = {}
    for line in open(syms_path):
        parts = line.strip().split()
        if len(parts) >= 2:
            syms[parts[0]] = int(parts[1], 16)
    hook_run_off   = syms.get("hook_run", 0)
    g_origRun_off  = syms.get("g_origRun", 0)
    g_hits_off     = syms.get("g_hits", 0)
    print(f"hook_run: 0x{hook_run_off:x}, g_origRun: 0x{g_origRun_off:x}, g_hits: 0x{g_hits_off:x}")

    d = Dbg(host)
    print("connected to ps5debug")

    pid = d.gta_pid()
    assert pid, "GTA V not found"
    print(f"GTA V pid: {pid}")

    base = d.exe_base(pid)
    assert base, "executable base not found"
    print(f"base: {base:#x}")

    run_addr = base + RVA_RUN
    cur = d.read(pid, run_addr, STOLEN)

    # If already hooked, restore first
    if cur[0] == 0xFF and cur[1] == 0x25:
        print("already hooked — restoring prologue")
        d.protect(pid, run_addr & ~0xFFF, 0x1000, 7)
        d.write(pid, run_addr, ORIG_BYTES)
        cur = d.read(pid, run_addr, STOLEN)

    assert cur == ORIG_BYTES, f"prologue mismatch: {cur.hex()} vs {ORIG_BYTES.hex()}"
    print("prologue verified")

    alloc_size = len(blob) + 0x200
    cave = d.alloc(pid, alloc_size)
    print(f"allocated: {cave:#x} ({alloc_size} bytes)")

    d.write(pid, cave, blob)
    verify = d.read(pid, cave, min(256, len(blob)))
    assert verify == blob[:len(verify)], "blob verification failed"
    print("blob written and verified")

    # Build trampoline
    tramp_addr = (cave + len(blob) + 15) & ~15
    disp32 = struct.unpack_from("<i", ORIG_BYTES, 10)[0]
    abs_dest = (run_addr + 14) + disp32

    tramp = bytearray()
    tramp += ORIG_BYTES[:7]                                    # LEA
    tramp += b"\x49\xBB" + struct.pack("<Q", abs_dest)        # movabs r11, abs_dest
    tramp += b"\x49\x89\x03"                                  # mov [r11], rax
    tramp += b"\xFF\x25\x00\x00\x00\x00"                      # jmp [rip+0]
    tramp += struct.pack("<Q", run_addr + STOLEN)              # target

    d.write(pid, tramp_addr, bytes(tramp))
    print(f"trampoline at {tramp_addr:#x}")

    # Write trampoline into g_origRun
    d.write(pid, cave + g_origRun_off, struct.pack("<Q", tramp_addr))

    # Protect
    d.protect(pid, cave & ~0xFFF, (alloc_size + 0xFFF) & ~0xFFF, 7)
    d.protect(pid, run_addr & ~0xFFF, 0x1000, 7)

    # Patch prologue
    patch = b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", cave + hook_run_off)
    d.write(pid, run_addr, patch)
    print("prologue patched — hook live")

    # Monitor g_hits
    if g_hits_off:
        print("monitoring g_hits for 8 seconds...")
        for _ in range(8):
            time.sleep(1)
            hits = struct.unpack("<Q", d.read(pid, cave + g_hits_off, 8))[0]
            print(f"  g_hits = {hits}")
            if hits > 0:
                print("hook confirmed alive!")
                break
        else:
            print("WARNING: g_hits did not increment — hook may not be active")

    print("done — open menu with R1 + R2")

if __name__ == "__main__":
    main()
