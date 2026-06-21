/*
 * Reproduction for GHSA-874w-m2v2-mj64
 * Heap buffer over-read in ChspLoader::load (src/hsp.cpp)
 *
 * Vulnerability:
 *   The RLE decompression loop accesses cmp[i+1] on every iteration:
 *
 *     for(i = 0, j = 0; i < filesize; j += cmp[i], i += 2)
 *         memset(org + j, cmp[i + 1], ...);
 *
 *   The cmp buffer has exactly `filesize` bytes (indices 0..filesize-1).
 *   When filesize is odd, the last iteration has i = filesize-1, and
 *   cmp[i+1] = cmp[filesize] reads one byte past the heap allocation.
 *
 * How to run:
 *   cd repro && ./run_repro.sh
 *
 * Expected output:
 *   AddressSanitizer reports a heap-buffer-overflow READ of size 1
 *   in ChspLoader::load at src/hsp.cpp (the memset line).
 */

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>

// Minimal stub for Copl (the OPL emulator interface)
class Copl {
public:
    enum ChipType { TYPE_OPL2, TYPE_OPL3, TYPE_DUAL_OPL2 };
    int currChip;
    ChipType currType;
    Copl() : currChip(0), currType(TYPE_OPL2) {}
    virtual ~Copl() {}
    virtual void write(int reg, int val) {}
    virtual void init() {}
};

// Minimal binistream stub that reads from an in-memory buffer
class binistream {
    const uint8_t *data;
    size_t len;
    size_t pos;
public:
    binistream(const uint8_t *d, size_t l) : data(d), len(l), pos(0) {}
    int readInt(int bytes) {
        int val = 0;
        for (int i = 0; i < bytes && pos < len; i++)
            val |= (data[pos++] << (8 * i));
        return val;
    }
    void seek(long p) { pos = p; }
    long getPos() { return pos; }
};

/*
 * Extracted vulnerable code from src/hsp.cpp, simplified to remove
 * the CFileProvider indirection.  This is the exact same logic.
 */
static bool load_hsp_vulnerable(const uint8_t *file_data, size_t file_len)
{
    if (file_len < 2) return false;

    // First 2 bytes = orgsize (little-endian), rest = compressed data
    unsigned long orgsize = file_data[0] | (file_data[1] << 8);
    if (orgsize > 59187) return false;

    // The "filesize" in the original code is the number of compressed
    // bytes AFTER the 2-byte orgsize header.
    unsigned long filesize = file_len - 2;
    const uint8_t *compressed = file_data + 2;

    // Allocate cmp with exactly filesize bytes — indices 0..filesize-1
    unsigned char *cmp = new unsigned char[filesize];
    memcpy(cmp, compressed, filesize);

    unsigned char *org = new unsigned char[orgsize];

    unsigned long i, j;
    // VULNERABLE LOOP: when filesize is odd, last iteration has
    // i = filesize-1, and cmp[i+1] reads past the buffer.
    for (i = 0, j = 0; i < filesize; j += cmp[i], i += 2) {
        if (j >= orgsize) break;
        memset(org + j, cmp[i + 1], j + cmp[i] < orgsize ? cmp[i] : orgsize - j - 1);
    }

    delete[] cmp;
    delete[] org;
    return true;
}

/*
 * Fixed version: loop condition changed from `i < filesize` to
 * `i + 1 < filesize` so that both cmp[i] and cmp[i+1] are always
 * within bounds.
 */
static bool load_hsp_fixed(const uint8_t *file_data, size_t file_len)
{
    if (file_len < 2) return false;

    unsigned long orgsize = file_data[0] | (file_data[1] << 8);
    if (orgsize > 59187) return false;

    unsigned long filesize = file_len - 2;
    const uint8_t *compressed = file_data + 2;

    unsigned char *cmp = new unsigned char[filesize];
    memcpy(cmp, compressed, filesize);

    unsigned char *org = new unsigned char[orgsize];

    unsigned long i, j;
    // FIXED LOOP: i + 1 < filesize ensures cmp[i+1] is always in bounds
    for (i = 0, j = 0; i + 1 < filesize; j += cmp[i], i += 2) {
        if (j >= orgsize) break;
        memset(org + j, cmp[i + 1], j + cmp[i] < orgsize ? cmp[i] : orgsize - j - 1);
    }

    delete[] cmp;
    delete[] org;
    return true;
}

/*
 * Build a minimal .hsp file with an ODD number of compressed bytes
 * so the RLE loop triggers the off-by-one heap over-read.
 *
 * File layout (all little-endian):
 *   [0..1]  orgsize  = decompressed size (must be >= 128*12+51 = 1587,
 *           but for triggering the bug any value > 0 works)
 *   [2..]   compressed RLE pairs, with total count being ODD
 *
 * Each RLE pair is (count, byte): fill `count` copies of `byte`.
 * We make the compressed stream 3 bytes long (odd), so the loop
 * iterates with i=0 (ok: reads cmp[0],cmp[1]) then i=2 (bug:
 * reads cmp[2] ok, but cmp[3] is OUT OF BOUNDS — only 3 bytes allocated).
 */
int main()
{
    printf("=== GHSA-874w-m2v2-mj64 Reproduction ===\n");
    printf("Heap buffer over-read in ChspLoader::load (src/hsp.cpp)\n\n");

    // orgsize = 2000 (large enough to not trip the early exit)
    // compressed data = 3 bytes (ODD count triggers the bug)
    //   byte 0: count = 10 (fill 10 bytes)
    //   byte 1: value = 0x41 ('A')
    //   byte 2: count = 5  (fill 5 bytes — but cmp[3] doesn't exist!)
    uint8_t file_data[] = {
        0xD0, 0x07,   // orgsize = 2000 (little-endian)
        0x0A,         // RLE pair 1: count = 10
        0x41,         // RLE pair 1: value = 'A'
        0x05,         // RLE pair 2: count = 5 — cmp[i+1] will over-read!
    };

    printf("File size: %zu bytes\n", sizeof(file_data));
    printf("Compressed data size (filesize): %zu bytes (ODD)\n",
           sizeof(file_data) - 2);
    printf("--- Triggering VULNERABLE RLE decompression loop ---\n\n");
    load_hsp_vulnerable(file_data, sizeof(file_data));

    printf("\n--- Triggering FIXED RLE decompression loop ---\n\n");
    load_hsp_fixed(file_data, sizeof(file_data));

    printf("\nFixed version completed without over-read.\n");
    printf("If no ASan error appeared for the vulnerable version, recompile with:\n");
    printf("  g++ -fsanitize=address -fno-omit-frame-pointer -g "
           "-o repro_hsp_overread repro_hsp_overread.cpp\n");

    return 0;
}
