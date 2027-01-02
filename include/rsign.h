// The C API of rsign: signing iOS apps, reading and writing IPAs, load commands, OCSP.
//
// Strings are UTF-8 and NUL-terminated. A `char *` that is returned is freed with rsign_free_string.
// `err` receives a message of at most `err_len` bytes, NUL included; it may be NULL.
// Every function may be called from any thread. Most of the work happens on threads of its own.
// Nothing else may change an app while a function works on it: that is noticed mostly, but not always.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Progress from 0 to 1. Called from any thread, but never from two at once.
typedef void (*rsign_progress_fn)(void *ctx, double progress);

// MARK: Signing

/// Signs `app` (an .app folder, or a single Mach-O file) in place, from scratch.
/// `p12`: certificate and private key; or only the key, as PEM or DER, if the profile has the
/// certificate. `entitlements`: a plist to use instead of the profile's, or NULL. `remove_provision`: leave the
/// profile out of the app. `threads`: 0 for every core.
/// `err`: the reason on failure. On success an account of times, then what was not signed and what
/// iOS will refuse, if there is anything.
bool rsign_sign(const char *app, const char *prov, const char *p12, const char *password,
				const char *entitlements, bool remove_provision, uint32_t threads,
				char *err, size_t err_len);
/// Checks everything a signed app (or Mach-O file) states about itself: file hashes, code pages,
/// CMS signatures.
/// Returns a report; `ok` says whether all is right.
char *rsign_verify(const char *app, bool *ok);
/// The entitlements an executable is signed with, as an XML plist. NULL if there are none.
char *rsign_entitlements(const char *exe);
/// Does this password open the p12? True as well if it has none.
bool rsign_p12_check(const char *path, const char *password);

// MARK: IPA

/// Unpacks an IPA into `dest`. Refuses paths that lead out of it, and checks every CRC.
/// `err`: the reason on failure, an account of times on success.
bool rsign_extract_ipa(const char *ipa, const char *dest, rsign_progress_fn cb, void *ctx, char *err, size_t err_len);
/// Writes the IPA of `app` to `out`. `level` 0: stored, 1 to 9: deflated.
bool rsign_write_ipa(const char *app, const char *out, int32_t level, rsign_progress_fn cb, void *ctx);
/// Lays out the stored IPA of `app` without writing it, to be read with rsign_read_ipa (by an HTTP
/// server, say). `crc_bytes`: bytes that had to be read for that. NULL on failure. Freed with rsign_free_ipa.
void *rsign_plan_ipa(const char *app, uint64_t *size, uint64_t *crc_bytes);
/// Copies up to `len` bytes at `offset` into `buf`. Returns how many (0 at the end), or -1.
/// Several threads may read at once.
int64_t rsign_read_ipa(const void *plan, uint64_t offset, uint8_t *buf, uint64_t len);
void rsign_free_ipa(void *plan);
/// Times of the last rsign_plan_ipa or rsign_write_ipa at level 0, or why the last one of either failed.
char *rsign_last_timing(void);
/// Does the IPA hold exactly this app folder? Returns a report.
char *rsign_ipa_matches(const char *ipa, const char *app, bool *ok);

// MARK: Dylibs an executable loads

/// One per line, for every slice. NULL if it isn't a Mach-O file.
char *rsign_list_dylibs(const char *exe);
/// Adds one to every slice, or makes the one that is there weak or strong. False if there is no room.
bool rsign_inject_dylib(const char *exe, const char *dylib, bool weak);
bool rsign_remove_dylibs(const char *exe, const char *const *names, size_t count);
/// False, and nothing is changed, if no slice loads `old_path`, or one has no room for `new_path`.
bool rsign_change_dylib_path(const char *exe, const char *old_path, const char *new_path);

// MARK: Is the certificate revoked?

/// The question to send to `url`. Both, and `request`, are valid until rsign_ocsp_free.
/// `expires`: when the certificate does, in seconds since 1970, or INT64_MIN. NULL on failure.
void *rsign_ocsp_request(const char *prov, const char *p12, const char *password,
						 const char **url, const uint8_t **request, size_t *request_len, int64_t *expires,
						 char *err, size_t err_len);
/// Reads the reply: 0 good, 1 revoked, 2 unknown; -1 error, -2 an error after which `expires` is
/// still worth showing.
int32_t rsign_ocsp_status(const void *handle, const uint8_t *reply, size_t len, char *err, size_t err_len);
void rsign_ocsp_free(void *handle);

// MARK: Other

/// Everything below `dir`, folders too, links not followed: relative paths, one per line. NULL if
/// a folder can't be read, or a name has a newline in it or is not UTF-8.
char *rsign_list_files(const char *dir);
void rsign_free_string(char *s);

#ifdef __cplusplus
}
#endif
