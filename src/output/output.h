/* What text.c and json.c share */
#ifndef OUTPUT_H
#define OUTPUT_H

#include "../systems.h"

enum word { W_CERTAIN, W_LIKELY, W_INFERRED, W_MAYBE, W_FIXED, WORDS_N };

int word_of(const struct verdict *verdict, size_t fix);
bool is_judged(const struct verdict *verdict);
const char *package_of(const struct verdict *verdict);
void day(char *to, size_t size, double time, bool exact);
void print_outdated(FILE *to, const struct report *report, double now);
const char *link_of(const struct verdict *verdict);
bool is_empty(const struct host *host);
bool knows_port(const struct report *report, int port);

#endif
