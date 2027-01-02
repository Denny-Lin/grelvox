# make            builds grelvox
# make check      compares the questions with the ones of the lab, and what both read from src/systems/; with DATA=patches.json
#                 also looks at servers on this computer, and with ANSWERS="raw.json ..." judges them and compares with lab/see.py
# make SAFE=1     builds with checks of every memory access, for tests (after make clean)

PREFIX = /usr/local
LIBS = libpcre2-8 openssl libcurl zlib
INCLUDES = $(shell pkg-config --cflags $(LIBS))
LINKS = $(shell pkg-config --libs $(LIBS))
CFLAGS = -O2 -g
WARN = -Wall -Wextra -Wshadow -Wconversion -Wstrict-prototypes -Wformat=2
HARD = -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
ifdef SAFE
CFLAGS = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Wno-format-truncation
HARD =
LDFLAGS = -fsanitize=address,undefined
endif
ALL_CFLAGS = -std=c11 -D_GNU_SOURCE -D_DARWIN_C_SOURCE $(WARN) $(HARD) $(INCLUDES) $(CFLAGS)
ALL_LIBS = $(LINKS) -lpthread -lm

OBJECTS = src/answers.o src/ask/ask.o src/ask/directory.o src/ask/dns.o src/ask/library.o src/ask/mail.o src/ask/mosquitto.o src/ask/question.o src/ask/rsync.o src/ask/smb.o src/ask/watch.o src/ask/web.o src/data.o src/dates.o src/json.o src/kernel.o src/library.o src/missing.o src/names.o src/net.o src/out.o src/ports.o src/report.o src/rules.o src/see.o src/shown.o src/signs.o src/system.o src/text.o src/updated.o src/util.o

grelvox: src/main.o $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(ALL_LIBS)

tests/questions: tests/questions.o $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(ALL_LIBS)

tests/replay.o: src/net.c

tests/replay: tests/replay.o $(filter-out src/net.o,$(OBJECTS))
	$(CC) $(LDFLAGS) -o $@ $^ $(ALL_LIBS)

check: grelvox tests/dump tests/questions tests/replay
	for script in .github/*.sh data/*.sh lab/*.sh lab/host/*.sh tests/*.sh; do bash -n $$script || exit 1; done
	python3 tests/releases.py tests/dump
	python3 tests/questions.py tests/questions
	tests/replay
ifdef DATA
	python3 lab/test_see.py $(DATA) tests/cases.json
	python3 tests/same.py tests/dump $(DATA) tests/cases.json
	python3 tests/net.py ./grelvox $(DATA)
	python3 tests/attack.py ./grelvox $(DATA)
endif
ifdef ANSWERS
	python3 tests/same.py tests/dump $(DATA) $(ANSWERS)
	python3 -I tests/mix.py tests/mixed.json $(ANSWERS)
	python3 tests/same.py tests/dump $(DATA) tests/mixed.json
	tests/replay $(ANSWERS)
endif

install: grelvox
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	install -m 755 grelvox $(DESTDIR)$(PREFIX)/bin/
	install -m 644 docs/grelvox.1 $(DESTDIR)$(PREFIX)/share/man/man1/

tests/dump: tests/dump.o $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(ALL_LIBS)

%.o: %.c src/grelvox.h src/ask/ask.h src/judge.h src/out.h src/rules.h $(wildcard src/systems/*.h)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

clean:
	rm -f grelvox tests/dump tests/questions tests/replay tests/cases.json tests/mixed.json src/*.o tests/*.o

.PHONY: check clean install
