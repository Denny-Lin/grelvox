/* What text.c and json.c share */
#ifndef OUTPUT_H
#define OUTPUT_H

#include "../rules.h"

enum word { W_CERTAIN, W_LIKELY, W_INFERRED, W_MAYBE, W_FIXED, WORDS_N };

int word_of(const struct said *said, size_t fix);
bool is_judged(const struct said *said);
const char *package_of(const struct said *said);
void day(char *to, size_t size, double time, bool exact);
const char *link_of(const struct said *said);
bool is_empty(const struct host *host);
bool knows_port(const struct verdict *v, int port);

#endif
