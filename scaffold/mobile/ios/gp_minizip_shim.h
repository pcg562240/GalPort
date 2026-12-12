/*
 * gp_minizip_shim.h — Self-contained <zlib.h>-backed minizip64 subset for GPArchive & GPSaveBackup.
 *
 * Used automatically when external <minizip/unzip.h> is not present in the SDK, enabling
 * ports/ios/Archive.m and GameData.m to build out-of-the-box on both iOS and macOS Foundation
 * with full Central Directory / ZIP64 parsing, AES-CTR custom zlib_filefunc64_def streaming,
 * UTF-8 GPBF (0x0800) writing, and strict per-entry CRC32 verification.
 */
#ifndef GP_MINIZIP_SHIM_H
#define GP_MINIZIP_SHIM_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#ifndef ZCALLBACK
#define ZCALLBACK
#endif

typedef uint64_t ZPOS64_T;

#define ZLIB_FILEFUNC_SEEK_CUR (1)
#define ZLIB_FILEFUNC_SEEK_END (2)
#define ZLIB_FILEFUNC_SEEK_SET (0)

#define ZLIB_FILEFUNC_MODE_READ            (1)
#define ZLIB_FILEFUNC_MODE_WRITE           (2)
#define ZLIB_FILEFUNC_MODE_READWRITEFILTER (3)

typedef voidpf   (ZCALLBACK *open64_file_func)(voidpf opaque, const void *filename, int mode);
typedef uLong    (ZCALLBACK *read_file_func)(voidpf opaque, voidpf stream, void *buf, uLong size);
typedef uLong    (ZCALLBACK *write_file_func)(voidpf opaque, voidpf stream, const void *buf, uLong size);
typedef ZPOS64_T (ZCALLBACK *tell64_file_func)(voidpf opaque, voidpf stream);
typedef long     (ZCALLBACK *seek64_file_func)(voidpf opaque, voidpf stream, ZPOS64_T offset, int origin);
typedef int      (ZCALLBACK *close_file_func)(voidpf opaque, voidpf stream);
typedef int      (ZCALLBACK *testerror_file_func)(voidpf opaque, voidpf stream);

typedef struct zlib_filefunc64_def_s {
    open64_file_func    zopen64_file;
    read_file_func      zread_file;
    write_file_func     zwrite_file;
    tell64_file_func    ztell64_file;
    seek64_file_func    zseek64_file;
    close_file_func     zclose_file;
    testerror_file_func zerror_file;
    voidpf              opaque;
} zlib_filefunc64_def;

#define UNZ_OK                  (0)
#define UNZ_END_OF_LIST_OF_FILE (-100)
#define UNZ_ERRNO               (Z_ERRNO)
#define UNZ_EOF                 (0)
#define UNZ_PARAMERROR          (-102)
#define UNZ_BADZIPFILE          (-103)
#define UNZ_INTERNALERROR       (-104)
#define UNZ_CRCERROR            (-105)

#define ZIP_OK                  (0)
#define APPEND_STATUS_CREATE      (0)
#define APPEND_STATUS_CREATEAFTER (1)
#define APPEND_STATUS_ADDINZIP    (2)
#define ZIP_ERRNO               (Z_ERRNO)
#define ZIP_PARAMERROR          (-102)
#define ZIP_INTERNALERROR       (-104)

typedef void *unzFile;
typedef void *zipFile;

typedef struct unz_file_info64_s {
    uLong    version;
    uLong    version_needed;
    uLong    flag;
    uLong    compression_method;
    uLong    dosDate;
    uLong    crc;
    ZPOS64_T compressed_size;
    ZPOS64_T uncompressed_size;
    uLong    size_filename;
    uLong    size_file_extra;
    uLong    size_file_comment;
    uLong    disk_num_start;
    uLong    internal_fa;
    uLong    external_fa;
} unz_file_info64;

typedef struct unz64_file_pos_s {
    ZPOS64_T pos_in_zip_directory;
    ZPOS64_T num_of_file;
} unz64_file_pos;

typedef struct zip_fileinfo_s {
    uLong tmz_date_unused;
    uLong dosDate;
    uLong internal_fa;
    uLong external_fa;
} zip_fileinfo;

static inline uint16_t gp_mz_u16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static inline uint32_t gp_mz_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t gp_mz_u64(const uint8_t *p) {
    return (uint64_t)gp_mz_u32(p) | ((uint64_t)gp_mz_u32(p + 4) << 32);
}
static inline void gp_mz_w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void gp_mz_w32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* Default stdio filefuncs */
static voidpf ZCALLBACK gp_stdio_open64(voidpf op, const void *fn, int mode) {
    (void)op;
    const char *m = ((mode & ZLIB_FILEFUNC_MODE_READWRITEFILTER) == ZLIB_FILEFUNC_MODE_READ) ? "rb" : "wb";
    return fopen((const char *)fn, m);
}
static uLong ZCALLBACK gp_stdio_read(voidpf op, voidpf st, void *buf, uLong sz) {
    (void)op; return (uLong)fread(buf, 1, (size_t)sz, (FILE *)st);
}
static uLong ZCALLBACK gp_stdio_write(voidpf op, voidpf st, const void *buf, uLong sz) {
    (void)op; return (uLong)fwrite(buf, 1, (size_t)sz, (FILE *)st);
}
static ZPOS64_T ZCALLBACK gp_stdio_tell64(voidpf op, voidpf st) {
    (void)op; off_t p = ftello((FILE *)st); return p < 0 ? (ZPOS64_T)-1 : (ZPOS64_T)p;
}
static long ZCALLBACK gp_stdio_seek64(voidpf op, voidpf st, ZPOS64_T off, int orig) {
    (void)op;
    int whence = (orig == ZLIB_FILEFUNC_SEEK_CUR) ? SEEK_CUR : (orig == ZLIB_FILEFUNC_SEEK_END ? SEEK_END : SEEK_SET);
    return fseeko((FILE *)st, (off_t)off, whence) == 0 ? 0 : -1;
}
static int ZCALLBACK gp_stdio_close(voidpf op, voidpf st) { (void)op; return fclose((FILE *)st); }
static int ZCALLBACK gp_stdio_error(voidpf op, voidpf st) { (void)op; return ferror((FILE *)st); }

typedef struct {
    zlib_filefunc64_def io;
    voidpf stream;
    uint64_t cd_offset;
    uint64_t cd_size;
    uint64_t total_entries;
    uint64_t cur_cd_pos;
    uint64_t cur_index;
    unz_file_info64 cur_info;
    uint64_t cur_local_hdr_off;
    int entry_open;
    z_stream zst;
    int zst_inited;
    uint64_t comp_rem;
    uint64_t uncomp_rem;
    uLong running_crc;
    uint8_t inbuf[32768];
} gp_unz_state_t;

static int gp_unz_parse_current_cd(gp_unz_state_t *s) {
    if (s->cur_index >= s->total_entries || s->cur_cd_pos >= s->cd_offset + s->cd_size)
        return UNZ_END_OF_LIST_OF_FILE;
    if (s->io.zseek64_file(s->io.opaque, s->stream, s->cur_cd_pos, ZLIB_FILEFUNC_SEEK_SET) != 0)
        return UNZ_BADZIPFILE;
    uint8_t hdr[46];
    if (s->io.zread_file(s->io.opaque, s->stream, hdr, 46) != 46 || gp_mz_u32(hdr) != 0x02014B50u)
        return UNZ_BADZIPFILE;

    memset(&s->cur_info, 0, sizeof s->cur_info);
    s->cur_info.version            = gp_mz_u16(hdr + 4);
    s->cur_info.version_needed     = gp_mz_u16(hdr + 6);
    s->cur_info.flag               = gp_mz_u16(hdr + 8);
    s->cur_info.compression_method = gp_mz_u16(hdr + 10);
    s->cur_info.dosDate            = gp_mz_u32(hdr + 12);
    s->cur_info.crc                = gp_mz_u32(hdr + 16);
    s->cur_info.compressed_size    = gp_mz_u32(hdr + 20);
    s->cur_info.uncompressed_size  = gp_mz_u32(hdr + 24);
    s->cur_info.size_filename      = gp_mz_u16(hdr + 28);
    s->cur_info.size_file_extra    = gp_mz_u16(hdr + 30);
    s->cur_info.size_file_comment  = gp_mz_u16(hdr + 32);
    s->cur_info.disk_num_start     = gp_mz_u16(hdr + 34);
    s->cur_info.internal_fa        = gp_mz_u16(hdr + 36);
    s->cur_info.external_fa        = gp_mz_u32(hdr + 38);
    s->cur_local_hdr_off           = gp_mz_u32(hdr + 42);

    if (s->cur_info.size_file_extra > 0 &&
        (s->cur_info.uncompressed_size == 0xFFFFFFFFull ||
         s->cur_info.compressed_size == 0xFFFFFFFFull ||
         s->cur_local_hdr_off == 0xFFFFFFFFull)) {
        if (s->io.zseek64_file(s->io.opaque, s->stream, s->cur_cd_pos + 46 + s->cur_info.size_filename, ZLIB_FILEFUNC_SEEK_SET) == 0) {
            uint8_t ex[512];
            uLong to_read = s->cur_info.size_file_extra < sizeof(ex) ? s->cur_info.size_file_extra : (uLong)sizeof(ex);
            if (s->io.zread_file(s->io.opaque, s->stream, ex, to_read) == to_read) {
                uLong p = 0;
                while (p + 4 <= to_read) {
                    uint16_t tag = gp_mz_u16(ex + p), sz = gp_mz_u16(ex + p + 2);
                    p += 4;
                    if (p + sz > to_read) break;
                    if (tag == 0x0001u) {
                        uLong q = p;
                        if (s->cur_info.uncompressed_size == 0xFFFFFFFFull && q + 8 <= p + sz) {
                            s->cur_info.uncompressed_size = gp_mz_u64(ex + q); q += 8;
                        }
                        if (s->cur_info.compressed_size == 0xFFFFFFFFull && q + 8 <= p + sz) {
                            s->cur_info.compressed_size = gp_mz_u64(ex + q); q += 8;
                        }
                        if (s->cur_local_hdr_off == 0xFFFFFFFFull && q + 8 <= p + sz) {
                            s->cur_local_hdr_off = gp_mz_u64(ex + q); q += 8;
                        }
                        break;
                    }
                    p += sz;
                }
            }
        }
    }
    return UNZ_OK;
}

static inline unzFile unzOpen2_64(const void *path, zlib_filefunc64_def *pzlib) {
    zlib_filefunc64_def io;
    if (pzlib) io = *pzlib;
    else {
        memset(&io, 0, sizeof io);
        io.zopen64_file = gp_stdio_open64;
        io.zread_file   = gp_stdio_read;
        io.zwrite_file  = gp_stdio_write;
        io.ztell64_file = gp_stdio_tell64;
        io.zseek64_file = gp_stdio_seek64;
        io.zclose_file  = gp_stdio_close;
        io.zerror_file  = gp_stdio_error;
    }
    voidpf st = io.zopen64_file(io.opaque, path, ZLIB_FILEFUNC_MODE_READ);
    if (!st) return NULL;
    if (io.zseek64_file(io.opaque, st, 0, ZLIB_FILEFUNC_SEEK_END) != 0) {
        io.zclose_file(io.opaque, st);
        return NULL;
    }
    ZPOS64_T fsize = io.ztell64_file(io.opaque, st);
    if (fsize == (ZPOS64_T)-1 || fsize < 22) {
        io.zclose_file(io.opaque, st);
        return NULL;
    }
    uint64_t search = fsize < 65557ull ? fsize : 65557ull;
    uint8_t *tail = (uint8_t *)malloc((size_t)search);
    if (!tail) { io.zclose_file(io.opaque, st); return NULL; }
    if (io.zseek64_file(io.opaque, st, fsize - search, ZLIB_FILEFUNC_SEEK_SET) != 0 ||
        io.zread_file(io.opaque, st, tail, (uLong)search) != (uLong)search) {
        free(tail); io.zclose_file(io.opaque, st); return NULL;
    }
    int64_t eocd_rel = -1;
    for (int64_t i = (int64_t)search - 22; i >= 0; i--) {
        if (gp_mz_u32(tail + i) == 0x06054B50u) { eocd_rel = i; break; }
    }
    if (eocd_rel < 0) { free(tail); io.zclose_file(io.opaque, st); return NULL; }

    uint64_t total_entries = gp_mz_u16(tail + eocd_rel + 10);
    uint64_t cd_size       = gp_mz_u32(tail + eocd_rel + 12);
    uint64_t cd_off        = gp_mz_u32(tail + eocd_rel + 16);

    /* ZIP64 EOCD Locator (20 bytes right before EOCD) */
    if (eocd_rel >= 20 && gp_mz_u32(tail + eocd_rel - 20) == 0x07064B50u) {
        uint64_t eocd64_off = gp_mz_u64(tail + eocd_rel - 12);
        uint8_t e64[56];
        if (io.zseek64_file(io.opaque, st, eocd64_off, ZLIB_FILEFUNC_SEEK_SET) == 0 &&
            io.zread_file(io.opaque, st, e64, 56) == 56 &&
            gp_mz_u32(e64) == 0x06064B50u) {
            total_entries = gp_mz_u64(e64 + 32);
            cd_size       = gp_mz_u64(e64 + 40);
            cd_off        = gp_mz_u64(e64 + 48);
        }
    }
    free(tail);
    if (cd_off > fsize || cd_size > fsize - cd_off) {
        io.zclose_file(io.opaque, st);
        return NULL;
    }
    gp_unz_state_t *s = (gp_unz_state_t *)calloc(1, sizeof *s);
    if (!s) { io.zclose_file(io.opaque, st); return NULL; }
    s->io = io;
    s->stream = st;
    s->cd_offset = cd_off;
    s->cd_size = cd_size;
    s->total_entries = total_entries;
    s->cur_cd_pos = cd_off;
    s->cur_index = 0;
    (void)gp_unz_parse_current_cd(s);
    return (unzFile)s;
}

static inline unzFile unzOpen64(const void *path) { return unzOpen2_64(path, NULL); }

static inline int unzCloseCurrentFile(unzFile file) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s || !s->entry_open) return UNZ_PARAMERROR;
    if (s->zst_inited) { inflateEnd(&s->zst); s->zst_inited = 0; }
    s->entry_open = 0;
    if (s->uncomp_rem == 0 && (uint32_t)s->running_crc != (uint32_t)s->cur_info.crc)
        return UNZ_CRCERROR;
    return UNZ_OK;
}

static inline int unzClose(unzFile file) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s) return UNZ_PARAMERROR;
    if (s->entry_open) (void)unzCloseCurrentFile(file);
    int rc = s->io.zclose_file(s->io.opaque, s->stream);
    free(s);
    return rc == 0 ? UNZ_OK : UNZ_ERRNO;
}

static inline int unzGoToFirstFile(unzFile file) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s) return UNZ_PARAMERROR;
    if (s->entry_open) (void)unzCloseCurrentFile(file);
    s->cur_cd_pos = s->cd_offset;
    s->cur_index = 0;
    return gp_unz_parse_current_cd(s);
}

static inline int unzGoToNextFile(unzFile file) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s) return UNZ_PARAMERROR;
    if (s->entry_open) (void)unzCloseCurrentFile(file);
    if (s->cur_index + 1 >= s->total_entries) return UNZ_END_OF_LIST_OF_FILE;
    s->cur_cd_pos += 46ull + s->cur_info.size_filename + s->cur_info.size_file_extra + s->cur_info.size_file_comment;
    s->cur_index++;
    return gp_unz_parse_current_cd(s);
}

static inline int unzGetCurrentFileInfo64(unzFile file, unz_file_info64 *pinfo,
                                          char *szFileName, uLong fileNameBufferSize,
                                          void *extraField, uLong extraFieldBufferSize,
                                          char *szComment, uLong commentBufferSize) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s) return UNZ_PARAMERROR;
    if (pinfo) *pinfo = s->cur_info;
    if (s->io.zseek64_file(s->io.opaque, s->stream, s->cur_cd_pos + 46ull, ZLIB_FILEFUNC_SEEK_SET) != 0)
        return UNZ_BADZIPFILE;
    if (szFileName && fileNameBufferSize > 0) {
        uLong n = s->cur_info.size_filename < fileNameBufferSize ? s->cur_info.size_filename : fileNameBufferSize;
        if (n > 0 && s->io.zread_file(s->io.opaque, s->stream, szFileName, n) != n) return UNZ_BADZIPFILE;
        if (n < fileNameBufferSize) szFileName[n] = '\0';
        if (s->cur_info.size_filename > n)
            (void)s->io.zseek64_file(s->io.opaque, s->stream, s->cur_info.size_filename - n, ZLIB_FILEFUNC_SEEK_CUR);
    } else if (s->cur_info.size_filename > 0) {
        (void)s->io.zseek64_file(s->io.opaque, s->stream, s->cur_info.size_filename, ZLIB_FILEFUNC_SEEK_CUR);
    }
    if (extraField && extraFieldBufferSize > 0 && s->cur_info.size_file_extra > 0) {
        uLong n = s->cur_info.size_file_extra < extraFieldBufferSize ? s->cur_info.size_file_extra : extraFieldBufferSize;
        if (s->io.zread_file(s->io.opaque, s->stream, extraField, n) != n) return UNZ_BADZIPFILE;
        if (s->cur_info.size_file_extra > n)
            (void)s->io.zseek64_file(s->io.opaque, s->stream, s->cur_info.size_file_extra - n, ZLIB_FILEFUNC_SEEK_CUR);
    }
    if (szComment && commentBufferSize > 0 && s->cur_info.size_file_comment > 0) {
        uLong n = s->cur_info.size_file_comment < commentBufferSize ? s->cur_info.size_file_comment : commentBufferSize;
        if (s->io.zread_file(s->io.opaque, s->stream, szComment, n) != n) return UNZ_BADZIPFILE;
        if (n < commentBufferSize) szComment[n] = '\0';
    }
    return UNZ_OK;
}

static inline int unzGetFilePos64(unzFile file, unz64_file_pos *pos) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s || !pos) return UNZ_PARAMERROR;
    pos->pos_in_zip_directory = s->cur_cd_pos;
    pos->num_of_file = s->cur_index;
    return UNZ_OK;
}

static inline int unzGoToFilePos64(unzFile file, const unz64_file_pos *pos) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s || !pos) return UNZ_PARAMERROR;
    if (s->entry_open) (void)unzCloseCurrentFile(file);
    s->cur_cd_pos = pos->pos_in_zip_directory;
    s->cur_index = pos->num_of_file;
    return gp_unz_parse_current_cd(s);
}

static inline int unzOpenCurrentFile(unzFile file) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s) return UNZ_PARAMERROR;
    if (s->entry_open) (void)unzCloseCurrentFile(file);
    if (s->cur_info.compression_method != 0 && s->cur_info.compression_method != Z_DEFLATED)
        return UNZ_BADZIPFILE;
    if (s->io.zseek64_file(s->io.opaque, s->stream, s->cur_local_hdr_off, ZLIB_FILEFUNC_SEEK_SET) != 0)
        return UNZ_BADZIPFILE;
    uint8_t lfh[30];
    if (s->io.zread_file(s->io.opaque, s->stream, lfh, 30) != 30 || gp_mz_u32(lfh) != 0x04034B50u)
        return UNZ_BADZIPFILE;
    uint64_t skip = (uint64_t)gp_mz_u16(lfh + 26) + (uint64_t)gp_mz_u16(lfh + 28);
    if (s->io.zseek64_file(s->io.opaque, s->stream, skip, ZLIB_FILEFUNC_SEEK_CUR) != 0)
        return UNZ_BADZIPFILE;
    if (s->cur_info.compression_method == Z_DEFLATED) {
        memset(&s->zst, 0, sizeof s->zst);
        if (inflateInit2(&s->zst, -MAX_WBITS) != Z_OK) return UNZ_INTERNALERROR;
        s->zst_inited = 1;
    }
    s->comp_rem = s->cur_info.compressed_size;
    s->uncomp_rem = s->cur_info.uncompressed_size;
    s->running_crc = crc32(0L, Z_NULL, 0);
    s->entry_open = 1;
    return UNZ_OK;
}

static inline int unzReadCurrentFile(unzFile file, voidp buf, unsigned len) {
    gp_unz_state_t *s = (gp_unz_state_t *)file;
    if (!s || !s->entry_open || !buf) return UNZ_PARAMERROR;
    if (len == 0 || s->uncomp_rem == 0) return 0;

    if (s->cur_info.compression_method == 0) {
        uint64_t to_read = len < s->uncomp_rem ? len : s->uncomp_rem;
        if (to_read > s->comp_rem) return UNZ_BADZIPFILE;
        uLong got = s->io.zread_file(s->io.opaque, s->stream, buf, (uLong)to_read);
        if (got == 0) return s->io.zerror_file(s->io.opaque, s->stream) ? UNZ_ERRNO : UNZ_BADZIPFILE;
        s->comp_rem -= got;
        s->uncomp_rem -= got;
        s->running_crc = crc32(s->running_crc, (const Bytef *)buf, (uInt)got);
        return (int)got;
    }

    s->zst.next_out = (Bytef *)buf;
    s->zst.avail_out = (uInt)(len < s->uncomp_rem ? len : s->uncomp_rem);
    uInt start_out = s->zst.avail_out;
    while (s->zst.avail_out > 0) {
        if (s->zst.avail_in == 0 && s->comp_rem > 0) {
            uLong chunk = s->comp_rem < sizeof(s->inbuf) ? (uLong)s->comp_rem : (uLong)sizeof(s->inbuf);
            uLong got = s->io.zread_file(s->io.opaque, s->stream, s->inbuf, chunk);
            if (got == 0) return UNZ_BADZIPFILE;
            s->comp_rem -= got;
            s->zst.next_in = s->inbuf;
            s->zst.avail_in = (uInt)got;
        }
        int zrc = inflate(&s->zst, Z_SYNC_FLUSH);
        if (zrc == Z_STREAM_END) break;
        if (zrc != Z_OK) return UNZ_BADZIPFILE;
        if (s->zst.avail_in == 0 && s->comp_rem == 0 && s->zst.avail_out == start_out)
            return UNZ_BADZIPFILE;
    }
    uInt produced = start_out - s->zst.avail_out;
    s->uncomp_rem -= produced;
    if (produced > 0) s->running_crc = crc32(s->running_crc, (const Bytef *)buf, produced);
    return (int)produced;
}

/* ---- Minimal ZIP writer (UTF-8 GPBF 0x0800, Deflate/Store) ---- */
typedef struct {
    char *name;
    uint16_t method;
    uint32_t crc;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t lfh_offset;
} gp_zip_cd_item_t;

typedef struct {
    FILE *fp;
    gp_zip_cd_item_t *items;
    size_t count, cap;
    int file_open;
    gp_zip_cd_item_t cur;
    z_stream zst;
    int zst_inited;
    uint8_t outbuf[32768];
} gp_zip_state_t;

static inline zipFile zipOpen64(const void *pathname, int append) {
    (void)append;
    FILE *fp = fopen((const char *)pathname, "wb");
    if (!fp) return NULL;
    gp_zip_state_t *z = (gp_zip_state_t *)calloc(1, sizeof *z);
    if (!z) { fclose(fp); return NULL; }
    z->fp = fp;
    return (zipFile)z;
}

static inline int zipOpenNewFileInZip64(zipFile file, const char *filename,
                                        const zip_fileinfo *zipfi,
                                        const void *extrafield_local, unsigned size_extrafield_local,
                                        const void *extrafield_global, unsigned size_extrafield_global,
                                        const char *comment, int method, int level, int zip64) {
    (void)zipfi; (void)extrafield_local; (void)size_extrafield_local;
    (void)extrafield_global; (void)size_extrafield_global; (void)comment; (void)zip64;
    gp_zip_state_t *z = (gp_zip_state_t *)file;
    if (!z || z->file_open || !filename) return ZIP_PARAMERROR;
    size_t nlen = strlen(filename);
    if (nlen == 0 || nlen > 65535) return ZIP_PARAMERROR;

    off_t off = ftello(z->fp);
    if (off < 0 || (uint64_t)off > 0xFFFFFFFEull) return ZIP_ERRNO;

    memset(&z->cur, 0, sizeof z->cur);
    z->cur.name = strdup(filename);
    if (!z->cur.name) return ZIP_INTERNALERROR;
    z->cur.method = (uint16_t)(method == Z_DEFLATED ? Z_DEFLATED : 0);
    z->cur.lfh_offset = (uint32_t)off;
    z->cur.crc = (uint32_t)crc32(0L, Z_NULL, 0);

    uint8_t lfh[30] = {0};
    gp_mz_w32(lfh + 0, 0x04034B50u);
    gp_mz_w16(lfh + 4, 20);
    gp_mz_w16(lfh + 6, 0x0800u); /* UTF-8 filename flag */
    gp_mz_w16(lfh + 8, z->cur.method);
    gp_mz_w16(lfh + 26, (uint16_t)nlen);
    if (fwrite(lfh, 1, 30, z->fp) != 30 || fwrite(filename, 1, nlen, z->fp) != nlen) {
        free(z->cur.name); z->cur.name = NULL; return ZIP_ERRNO;
    }
    if (z->cur.method == Z_DEFLATED) {
        memset(&z->zst, 0, sizeof z->zst);
        if (deflateInit2(&z->zst, level > 0 ? level : Z_DEFAULT_COMPRESSION,
                         Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            free(z->cur.name); z->cur.name = NULL; return ZIP_INTERNALERROR;
        }
        z->zst_inited = 1;
    }
    z->file_open = 1;
    return ZIP_OK;
}

static inline int zipWriteInFileInZip(zipFile file, const void *buf, unsigned len) {
    gp_zip_state_t *z = (gp_zip_state_t *)file;
    if (!z || !z->file_open) return ZIP_PARAMERROR;
    if (len == 0) return ZIP_OK;
    z->cur.crc = (uint32_t)crc32(z->cur.crc, (const Bytef *)buf, len);
    z->cur.uncomp_size += len;
    if (z->cur.method == 0) {
        if (fwrite(buf, 1, len, z->fp) != len) return ZIP_ERRNO;
        z->cur.comp_size += len;
        return ZIP_OK;
    }
    z->zst.next_in = (Bytef *)(uintptr_t)buf;
    z->zst.avail_in = len;
    while (z->zst.avail_in > 0) {
        z->zst.next_out = z->outbuf;
        z->zst.avail_out = sizeof(z->outbuf);
        if (deflate(&z->zst, Z_NO_FLUSH) != Z_OK) return ZIP_INTERNALERROR;
        size_t have = sizeof(z->outbuf) - z->zst.avail_out;
        if (have > 0) {
            if (fwrite(z->outbuf, 1, have, z->fp) != have) return ZIP_ERRNO;
            z->cur.comp_size += (uint32_t)have;
        }
    }
    return ZIP_OK;
}

static inline int zipCloseFileInZip(zipFile file) {
    gp_zip_state_t *z = (gp_zip_state_t *)file;
    if (!z || !z->file_open) return ZIP_PARAMERROR;
    if (z->zst_inited) {
        int zrc = Z_OK;
        while (zrc == Z_OK) {
            z->zst.next_out = z->outbuf;
            z->zst.avail_out = sizeof(z->outbuf);
            zrc = deflate(&z->zst, Z_FINISH);
            if (zrc != Z_OK && zrc != Z_STREAM_END) { deflateEnd(&z->zst); z->zst_inited = 0; return ZIP_INTERNALERROR; }
            size_t have = sizeof(z->outbuf) - z->zst.avail_out;
            if (have > 0) {
                if (fwrite(z->outbuf, 1, have, z->fp) != have) { deflateEnd(&z->zst); z->zst_inited = 0; return ZIP_ERRNO; }
                z->cur.comp_size += (uint32_t)have;
            }
        }
        deflateEnd(&z->zst);
        z->zst_inited = 0;
    }
    off_t end_pos = ftello(z->fp);
    if (end_pos < 0 || fseeko(z->fp, (off_t)z->cur.lfh_offset + 14, SEEK_SET) != 0) return ZIP_ERRNO;
    uint8_t patch[12];
    gp_mz_w32(patch + 0, z->cur.crc);
    gp_mz_w32(patch + 4, z->cur.comp_size);
    gp_mz_w32(patch + 8, z->cur.uncomp_size);
    if (fwrite(patch, 1, 12, z->fp) != 12 || fseeko(z->fp, end_pos, SEEK_SET) != 0) return ZIP_ERRNO;

    if (z->count == z->cap) {
        size_t ncap = z->cap ? z->cap * 2 : 32;
        gp_zip_cd_item_t *ni = (gp_zip_cd_item_t *)realloc(z->items, ncap * sizeof(*ni));
        if (!ni) return ZIP_INTERNALERROR;
        z->items = ni;
        z->cap = ncap;
    }
    z->items[z->count++] = z->cur;
    memset(&z->cur, 0, sizeof z->cur);
    z->file_open = 0;
    return ZIP_OK;
}

static inline int zipClose(zipFile file, const char *global_comment) {
    (void)global_comment;
    gp_zip_state_t *z = (gp_zip_state_t *)file;
    if (!z) return ZIP_PARAMERROR;
    int rc = ZIP_OK;
    if (z->file_open) rc = zipCloseFileInZip(file);
    off_t cd_start = ftello(z->fp);
    if (cd_start < 0) rc = ZIP_ERRNO;
    for (size_t i = 0; i < z->count && rc == ZIP_OK; i++) {
        gp_zip_cd_item_t *it = &z->items[i];
        size_t nlen = strlen(it->name);
        uint8_t cdh[46] = {0};
        gp_mz_w32(cdh + 0, 0x02014B50u);
        gp_mz_w16(cdh + 4, 20);
        gp_mz_w16(cdh + 6, 20);
        gp_mz_w16(cdh + 8, 0x0800u);
        gp_mz_w16(cdh + 10, it->method);
        gp_mz_w32(cdh + 16, it->crc);
        gp_mz_w32(cdh + 20, it->comp_size);
        gp_mz_w32(cdh + 24, it->uncomp_size);
        gp_mz_w16(cdh + 28, (uint16_t)nlen);
        gp_mz_w32(cdh + 42, it->lfh_offset);
        if (fwrite(cdh, 1, 46, z->fp) != 46 || fwrite(it->name, 1, nlen, z->fp) != nlen)
            rc = ZIP_ERRNO;
    }
    off_t cd_end = ftello(z->fp);
    if (rc == ZIP_OK && cd_end >= cd_start) {
        uint8_t eocd[22] = {0};
        gp_mz_w32(eocd + 0, 0x06054B50u);
        gp_mz_w16(eocd + 8, (uint16_t)z->count);
        gp_mz_w16(eocd + 10, (uint16_t)z->count);
        gp_mz_w32(eocd + 12, (uint32_t)(cd_end - cd_start));
        gp_mz_w32(eocd + 16, (uint32_t)cd_start);
        if (fwrite(eocd, 1, 22, z->fp) != 22) rc = ZIP_ERRNO;
    }
    if (fflush(z->fp) != 0) rc = ZIP_ERRNO;
    if (fclose(z->fp) != 0) rc = ZIP_ERRNO;
    for (size_t i = 0; i < z->count; i++) free(z->items[i].name);
    free(z->items);
    free(z->cur.name);
    free(z);
    return rc;
}

#endif /* GP_MINIZIP_SHIM_H */
