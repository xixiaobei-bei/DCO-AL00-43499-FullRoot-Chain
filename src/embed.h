#ifndef DCO_EMBED_H
#define DCO_EMBED_H

/* Extract all embedded runtime artifacts into the given workdir.
 * Returns 0 on success, -1 on failure. Idempotent: an already-extracted
 * file with the correct size is left untouched. */
int embed_extract(const char *workdir);

/* Print a short summary of embedded assets to stderr. */
void embed_info(void);

#endif
