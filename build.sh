#!/bin/bash
set -e

SDK="${PS5_PAYLOAD_SDK:-/opt/ps5-payload-dev}"
CC="${SDK}/bin/prospero-clang++"
OBJCOPY="${SDK}/bin/llvm-objcopy"
LD="${SDK}/bin/ld.lld"

CFLAGS="-std=c++17 -O2 -Wall \
  --target=x86_64-sie-ps5 \
  -fno-exceptions -fno-rtti -ffreestanding -fno-builtin \
  -fno-stack-protector -fno-plt -fvisibility=hidden \
  -fno-asynchronous-unwind-tables -mno-red-zone \
  -fno-zero-initialized-in-bss \
  -Iinclude"

echo "=== Building blob ==="

# Compile blob
${CC} ${CFLAGS} -c src/blob.cpp -o build/blob.o

# Link flat binary
${LD} -T blob.ld -o build/blob.elf build/blob.o

# Check for relocations — fatal if any exist
if ${OBJCOPY} --dump-section .rela.dyn=/dev/null build/blob.elf 2>/dev/null; then
    echo "ERROR: blob has relocations — cannot be position-independent"
    exit 1
fi
if ${SDK}/bin/llvm-readelf -r build/blob.elf 2>/dev/null | grep -q 'R_X86_64'; then
    echo "ERROR: blob has leftover relocations"
    exit 1
fi

# Extract raw binary
${OBJCOPY} -O binary build/blob.elf build/blob.bin
echo "blob.bin: $(wc -c < build/blob.bin) bytes"

# Extract symbol offsets for injector
${SDK}/bin/llvm-nm build/blob.elf | while read addr type name; do
    echo "$name $addr"
done > build/blob_syms.txt

# Parse hook_run and g_origRun offsets
HOOK_RUN_OFF=$(grep ' hook_run$' build/blob_syms.txt | awk '{print $2}' | sed 's/^0*//' )
G_ORIG_RUN_OFF=$(grep ' g_origRun$' build/blob_syms.txt | awk '{print $2}' | sed 's/^0*//' )

if [ -z "$HOOK_RUN_OFF" ] || [ -z "$G_ORIG_RUN_OFF" ]; then
    echo "ERROR: cannot find hook_run or g_origRun symbols in blob"
    exit 1
fi

echo "hook_run offset:   0x${HOOK_RUN_OFF}"
echo "g_origRun offset:  0x${G_ORIG_RUN_OFF}"

echo "=== Building injector ELF ==="

# Embed blob.bin as a binary object
${OBJCOPY} -I binary -O elf64-x86-64 -B i386:x86-64 \
    --rename-section .data=.rodata,alloc,load,readonly,data,contents \
    build/blob.bin build/blob_embed.o

# Compile injector with blob offsets
${CC} ${CFLAGS} \
    -DBLOB_HOOK_RUN_OFF=0x${HOOK_RUN_OFF} \
    -DBLOB_G_ORIG_RUN_OFF=0x${G_ORIG_RUN_OFF} \
    -c src/injector.cpp -o build/injector.o

# Link injector ELF (standard ps5-payload-dev link, not flat binary)
${CC} --target=x86_64-sie-ps5 \
    -o build/sprx_injector.elf \
    build/injector.o build/blob_embed.o \
    -lSceLibcInternal -lkernel

echo "=== Done ==="
echo "Output: build/sprx_injector.elf"
echo "Load this ELF through PLK Payload Manager."
echo "Make sure ps5debug-NG is running and GTA V is at the main menu."
ls -la build/sprx_injector.elf build/blob.bin
